"""API de SentinelSOC.

Autenticación (tokens en variables de entorno, nunca en archivos del repo):
- SENTINELSOC_INGEST_TOKEN: solo para enviar logs.
- SENTINELSOC_ANALYSTS: "nombre=token,nombre2=token2". La identidad de quien aprueba sale del token, no del cuerpo.
Lecturas: abiertas en la red del laboratorio (el compose solo publica en 127.0.0.1).
"""
from __future__ import annotations

import hmac
import os
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from sentinelsoc import attack
from sentinelsoc.assistant import LocalProvider, OpenAICompatibleProvider, investigate
from sentinelsoc.engine import Detector
from sentinelsoc.soar import Guardrails, load_playbooks

from .db import Action, Alert, AlertEvent, Audit, Block, DisabledUser, Event, Investigation, Ticket, make_session_factory
from .service import SOC, DuplicateAction, audit, aware, load_threat_intel, now

ROOT = Path(os.environ.get("SENTINELSOC_HOME", Path(__file__).resolve().parents[2]))
STATUSES = ("new", "investigating", "true_positive", "false_positive", "closed", "merged")


class IngestIn(BaseModel):
    source: Literal["linux_auth", "nginx"]
    lines: list[str] = Field(max_length=20000)
    year: int | None = Field(default=None, ge=2000, le=2100)


class StatusIn(BaseModel):
    status: Literal["investigating", "true_positive", "false_positive", "closed"]
    reason: str = Field(min_length=1, max_length=2000)


class ProposeIn(BaseModel):
    action: Literal["enrich_ip", "create_ticket", "notify", "block_ip", "disable_user"]
    target: str | None = Field(default=None, max_length=200)
    params: dict = Field(default_factory=dict)


class DecisionIn(BaseModel):
    approve: bool
    reason: str = Field(min_length=1, max_length=2000)


class RevertIn(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


def secret(name: str) -> str:
    """Lee un secreto de la variable NAME o del archivo indicado en NAME_FILE (patrón de Docker secrets)."""
    if os.environ.get(name):
        return os.environ[name]
    path = os.environ.get(f"{name}_FILE")
    if path and Path(path).exists():
        return Path(path).read_text(encoding="utf-8").strip()
    return ""


def _parse_analysts(raw: str) -> dict[str, str]:
    out = {}
    for pair in filter(None, (p.strip() for p in raw.split(","))):
        name, _, tok = pair.partition("=")
        if name and len(tok) >= 16:
            out[tok] = name.strip()
    return out


def make_provider():
    # docker compose pasa "" cuando la variable no está en .env: se trata igual que si no existiera.
    url = os.environ.get("SENTINELSOC_LLM_URL", "").strip()
    if url:
        return OpenAICompatibleProvider(url, os.environ.get("SENTINELSOC_LLM_MODEL", "").strip() or "llama3.1:8b",
                                        os.environ.get("SENTINELSOC_LLM_API_KEY", "").strip() or None,
                                        timeout=float(os.environ.get("SENTINELSOC_LLM_TIMEOUT", "").strip() or 300),
                                        max_prompt_chars=int(os.environ.get("SENTINELSOC_LLM_MAX_PROMPT_CHARS", "").strip()
                                                             or 9000))
    return LocalProvider()


def create_app(database_url: str | None = None, provider=None) -> FastAPI:
    Session = make_session_factory(database_url)
    detector = Detector(ROOT / "rules")
    guard = Guardrails(
        allowlist=[c for c in os.environ.get("SENTINELSOC_ALLOWLIST", "").split(",") if c.strip()] or None)
    soc = SOC(detector, load_playbooks(ROOT / "playbooks"), guard,
              load_threat_intel(os.environ.get("SENTINELSOC_THREAT_INTEL", ROOT / "lab" / "threat-intel.csv")))
    provider = provider or make_provider()
    four_eyes = os.environ.get("SENTINELSOC_FOUR_EYES", "") == "1"
    app = FastAPI(title="SentinelSOC", version="0.1.0")
    app.state.soc, app.state.Session = soc, Session

    def db():
        with Session() as s:
            yield s

    def ingest_auth(authorization: str = Header(default="")):
        expected = secret("SENTINELSOC_INGEST_TOKEN")
        if not expected:
            raise HTTPException(503, "SENTINELSOC_INGEST_TOKEN no está configurado")
        if not hmac.compare_digest(authorization.removeprefix("Bearer ").encode(), expected.encode()):
            raise HTTPException(401, "token inválido")

    def analyst(authorization: str = Header(default="")) -> str:
        analysts = _parse_analysts(secret("SENTINELSOC_ANALYSTS"))
        if not analysts:
            raise HTTPException(503, "SENTINELSOC_ANALYSTS no está configurado")
        given = authorization.removeprefix("Bearer ").encode()
        for tok, name in analysts.items():
            if hmac.compare_digest(given, tok.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    def get_alert(s, alert_id: int) -> Alert:
        a = s.get(Alert, alert_id)
        if not a:
            raise HTTPException(404, "alerta no encontrada")
        return a

    def get_action(s, action_id: int) -> Action:
        a = s.get(Action, action_id)
        if not a:
            raise HTTPException(404, "acción no encontrada")
        return a

    @app.get("/api/health")
    def health(s=Depends(db)):
        return {"status": "ok", "events": s.scalar(select(func.count(Event.id))),
                "rules": len(detector.rules) + len(detector.correlations), "assistant": provider.name}

    @app.get("/api/whoami")
    def whoami(name: str = Depends(analyst)):
        return {"analyst": name}

    @app.post("/api/ingest", dependencies=[Depends(ingest_auth)])
    def ingest(body: IngestIn, s=Depends(db)):
        res = soc.ingest(s, body.source, body.lines, body.year)
        return res

    @app.get("/api/rules")
    def rules():
        out = []
        for r in [*detector.rules, *detector.correlations]:
            out.append({"name": r.name, "title": r.title, "level": r.level, "kind": "correlación" if hasattr(r, "timespan") else "regla",
                        "techniques": [attack.describe(t) for t in r.techniques], "description": r.description})
        return out

    @app.get("/api/alerts")
    def alerts(status: str | None = None, level: str | None = None, include_merged: bool = False, s=Depends(db)):
        q = select(Alert).order_by(Alert.first_seen.desc())
        if status:
            q = q.where(Alert.status == status)
        elif not include_merged:
            q = q.where(Alert.status != "merged")
        if level:
            q = q.where(Alert.level == level)
        rows = list(s.scalars(q))
        counts = dict(s.execute(select(AlertEvent.alert_id, func.count()).group_by(AlertEvent.alert_id)).all())
        pend = dict(s.execute(select(Action.alert_id, func.count()).where(Action.status == "pending_approval")
                              .group_by(Action.alert_id)).all())
        return [_alert(a) | {"events": counts.get(a.id, 0), "pending_actions": pend.get(a.id, 0)} for a in rows]

    @app.get("/api/alerts/{alert_id}")
    def alert_detail(alert_id: int, s=Depends(db)):
        a = get_alert(s, alert_id)
        evs = list(s.scalars(select(Event).join(AlertEvent, AlertEvent.event_id == Event.id)
                             .where(AlertEvent.alert_id == a.id).order_by(Event.ts)))
        acts = list(s.scalars(select(Action).where(Action.alert_id == a.id).order_by(Action.id)))
        invs = list(s.scalars(select(Investigation).where(Investigation.alert_id == a.id).order_by(Investigation.id.desc())))
        log = list(s.scalars(select(Audit).where(Audit.alert_id == a.id).order_by(Audit.id)))
        children = list(s.scalars(select(Alert).where(Alert.parent_id == a.id)))
        return _alert(a) | {
            "techniques_detail": [attack.describe(t) for t in a.techniques],
            "events": [_event(e) for e in evs], "actions": [_action(x) for x in acts],
            "investigations": [_inv(i) for i in invs], "audit": [_audit(x) for x in log],
            "merged_alerts": [_alert(c) for c in children]}

    @app.post("/api/alerts/{alert_id}/status")
    def set_status(alert_id: int, body: StatusIn, who: str = Depends(analyst), s=Depends(db)):
        a = get_alert(s, alert_id)
        old, a.status = a.status, body.status
        audit(s, who, "alert_status", a.id, old=old, new=body.status, reason=body.reason)
        s.commit()
        return _alert(a)

    @app.post("/api/alerts/{alert_id}/actions", status_code=201)
    def propose(alert_id: int, body: ProposeIn, who: str = Depends(analyst), s=Depends(db)):
        a = get_alert(s, alert_id)
        try:
            act = soc.propose(s, a, body.action, body.target, body.params, actor=who)
        except DuplicateAction as e:
            s.commit()  # queda en la bitácora
            raise HTTPException(409, str(e)) from e
        s.commit()
        return _action(act)

    @app.post("/api/actions/{action_id}/decision")
    def decide(action_id: int, body: DecisionIn, who: str = Depends(analyst), s=Depends(db)):
        act = get_action(s, action_id)
        try:
            soc.decide(s, act, who, body.approve, body.reason, four_eyes=four_eyes)
        except PermissionError as e:
            s.commit()  # guarda una posible expiración
            raise HTTPException(409, str(e)) from e
        s.commit()
        return _action(act)

    @app.post("/api/actions/{action_id}/revert")
    def revert(action_id: int, body: RevertIn, who: str = Depends(analyst), s=Depends(db)):
        act = get_action(s, action_id)
        try:
            soc.revert(s, act, who, body.reason)
        except PermissionError as e:
            raise HTTPException(409, str(e)) from e
        s.commit()
        return _action(act)

    @app.get("/api/actions")
    def actions(status: str | None = None, s=Depends(db)):
        q = select(Action).order_by(Action.id.desc())
        if status:
            q = q.where(Action.status == status)
        return [_action(a) for a in s.scalars(q.limit(500))]

    @app.post("/api/alerts/{alert_id}/investigate", status_code=201)
    def investigate_alert(alert_id: int, who: str = Depends(analyst), s=Depends(db)):
        a = get_alert(s, alert_id)
        own = list(s.scalars(select(Event).join(AlertEvent, AlertEvent.event_id == Event.id)
                             .where(AlertEvent.alert_id == a.id).order_by(Event.ts)))
        ips = a.entities.get("source.ip") or []
        users = a.entities.get("user.name") or []
        lo, hi = aware(a.first_seen) - timedelta(hours=1), aware(a.last_seen) + timedelta(hours=2)
        conds = [Event.source_ip.in_(ips)] if ips else []
        conds += [Event.user_name.in_(users)] if users else []
        related = list(s.scalars(select(Event).where(or_(*conds), Event.ts >= lo, Event.ts <= hi)
                                 .order_by(Event.ts).limit(300))) if conds else []
        seen, evidence = set(), []
        for e in own + related:  # primero los de la alerta; luego lo relacionado, sin repetir
            if e.id not in seen:
                seen.add(e.id)
                evidence.append(e.data)
        audit(s, who, "assistant_requested", a.id, provider=provider.name, evidence=len(evidence))
        res = investigate(provider, _alert(a), evidence)
        inv = Investigation(alert_id=a.id, requested_by=who, created_at=now(), provider=res.provider, model=res.model,
                            evidence_ids=res.evidence_ids, prompt_sha256=res.prompt_sha256, output=res.output(),
                            rejected_claims=res.rejected)
        s.add(inv)
        s.flush()
        for c in res.accepted:
            if c.kind == "action":
                try:
                    soc.propose(s, a, c.action, c.target, {}, actor=f"asistente (pedido por {who})", always_ask=True,
                                note=f"investigación #{inv.id}: {c.reason} · evidencia {', '.join(c.evidence[:3])}")
                except DuplicateAction:
                    pass  # ya registrado en la bitácora como action_skipped_duplicate
        audit(s, "asistente", "assistant_answered", a.id, investigation=inv.id, accepted=len(res.accepted),
              rejected=len(res.rejected), omitted_events=res.omitted_events, prompt_sha256=res.prompt_sha256)
        s.commit()
        return _inv(inv)

    @app.get("/api/events")
    def events(ip: str | None = None, user: str | None = None, action: str | None = None,
               limit: int = Query(200, le=1000), s=Depends(db)):
        q = select(Event).order_by(Event.ts.desc())
        if ip:
            q = q.where(Event.source_ip == ip)
        if user:
            q = q.where(Event.user_name == user)
        if action:
            q = q.where(Event.action == action)
        return [_event(e) for e in s.scalars(q.limit(limit))]

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        live = list(s.scalars(select(Alert).where(Alert.status != "merged")))
        tech = Counter(t for a in live for t in a.techniques)
        matrix = []
        for tid, name in attack.TACTICS:
            techs = [attack.describe(t) | {"alerts": n} for t, n in tech.items() if attack.describe(t)["tactic"] == tid]
            if techs:
                matrix.append({"tactic": tid, "name": name, "techniques": sorted(techs, key=lambda x: -x["alerts"])})
        by_hour = Counter()
        for a in live:
            by_hour[(aware(a.first_seen).replace(minute=0, second=0, microsecond=0).isoformat(), a.level)] += 1
        return {
            "events": s.scalar(select(func.count(Event.id))),
            "events_by_dataset": dict(s.execute(select(Event.dataset, func.count()).group_by(Event.dataset)).all()),
            "alerts_by_level": dict(Counter(a.level for a in live)),
            "alerts_by_status": dict(Counter(a.status for a in live)),
            "pending_approvals": s.scalar(select(func.count(Action.id)).where(Action.status == "pending_approval")),
            "blocked_ips": [{"ip": b.ip, "until": aware(b.until).isoformat(), "reason": b.reason}
                            for b in s.scalars(select(Block)) if aware(b.until) > now()],
            "disabled_users": [{"user": u.user, "reason": u.reason} for u in s.scalars(select(DisabledUser))],
            "tickets": s.scalar(select(func.count(Ticket.id))),
            "attack_matrix": matrix,
            "timeline": [{"hour": h, "level": lv, "alerts": n} for (h, lv), n in sorted(by_hour.items())],
        }

    @app.get("/api/audit")
    def audit_log(limit: int = Query(200, le=2000), s=Depends(db)):
        return [_audit(x) for x in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(limit))]

    return app


def _alert(a: Alert) -> dict:
    return {"id": a.id, "rule": a.rule, "title": a.title, "level": a.level, "status": a.status,
            "techniques": a.techniques, "entities": a.entities, "first_seen": aware(a.first_seen).isoformat(),
            "last_seen": aware(a.last_seen).isoformat(), "parent_id": a.parent_id}


def _event(e: Event) -> dict:
    return {"id": e.id, "ts": aware(e.ts).isoformat(), "dataset": e.dataset, "action": e.action, "outcome": e.outcome,
            "source_ip": e.source_ip, "user": e.user_name, "original": e.data.get("event.original", "")}


def _action(a: Action) -> dict:
    iso = lambda d: aware(d).isoformat() if d else None  # noqa: E731
    return {"id": a.id, "alert_id": a.alert_id, "action": a.action, "target": a.target, "params": a.params,
            "requires_approval": a.requires_approval, "playbook": a.playbook, "status": a.status, "note": a.note,
            "proposed_by": a.proposed_by, "decided_by": a.decided_by, "decision_reason": a.decision_reason,
            "created_at": iso(a.created_at), "decided_at": iso(a.decided_at), "executed_at": iso(a.executed_at),
            "result": a.result}


def _inv(i: Investigation) -> dict:
    return {"id": i.id, "alert_id": i.alert_id, "requested_by": i.requested_by, "created_at": aware(i.created_at).isoformat(),
            "provider": i.provider, "model": i.model, "evidence_count": len(i.evidence_ids),
            "prompt_sha256": i.prompt_sha256, "output": i.output, "rejected": i.rejected_claims}


def _audit(x: Audit) -> dict:
    return {"id": x.id, "ts": aware(x.ts).isoformat(), "actor": x.actor, "kind": x.kind, "alert_id": x.alert_id,
            "action_id": x.action_id, "detail": x.detail}

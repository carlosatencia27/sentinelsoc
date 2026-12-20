"""Lógica del SOC: ingesta → enriquecimiento → detección → alertas → playbooks → acciones (con aprobación)."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from sentinelsoc.engine import Detector
from sentinelsoc.parsers import parse_lines
from sentinelsoc.soar import ACTIONS, Guardrails, GuardrailError, Playbook, parse_duration, plan

from .db import Action, Alert, AlertEvent, Audit, Block, DisabledUser, Event, Ticket

APPROVAL_TTL = timedelta(hours=24)


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def audit(s: Session, actor: str, kind: str, alert_id=None, action_id=None, **detail):
    s.add(Audit(ts=now(), actor=actor, kind=kind, alert_id=alert_id, action_id=action_id, detail=detail))


class DuplicateAction(ValueError):
    pass


class SOC:
    def __init__(self, detector: Detector, playbooks: list[Playbook], guard: Guardrails,
                 threat_intel: dict[str, str] | None = None):
        self.detector, self.playbooks, self.guard = detector, playbooks, guard
        self.threat_intel = threat_intel or {}

    # ---------------- ingesta ----------------
    def ingest(self, s: Session, source: str, lines: list[str], year: int | None = None) -> dict:
        parsed = parse_lines(source, lines, year)
        ids = [e["event.id"] for e in parsed]
        existing = set(s.scalars(select(Event.id).where(Event.id.in_(ids)))) if ids else set()
        new = [e for e in parsed if e["event.id"] not in existing]
        if not new:
            return {"received": len(parsed), "new_events": 0, "unparsed": 0, "new_alerts": 0, "updated_alerts": 0}
        t_min = min(datetime.fromisoformat(e["@timestamp"]) for e in new)
        t_max = max(datetime.fromisoformat(e["@timestamp"]) for e in new)

        known = {(u, ip) for u, ip in s.execute(select(Event.user_name, Event.source_ip).where(and_(
            Event.action == "ssh_login", Event.outcome == "success", Event.ts < t_min)))}
        self.detector.enrich(new, known)
        for e in new:
            s.add(Event(id=e["event.id"], ts=datetime.fromisoformat(e["@timestamp"]), dataset=e["event.dataset"],
                        action=e.get("event.action", "other"), outcome=e.get("event.outcome"),
                        source_ip=e.get("source.ip"), user_name=e.get("user.name"), host_name=e.get("host.name"),
                        data=e))
        s.flush()

        window = list(s.scalars(select(Event).where(and_(
            Event.ts >= t_min - self.detector.max_window, Event.ts <= t_max + self.detector.max_window))))
        drafts = self.detector.detect([w.data for w in window])
        # Solo cuenta lo que involucra eventos nuevos: la ventana puede cortar una ráfaga vieja por la mitad.
        new_ids = {e["event.id"] for e in new}
        drafts = [d for d in drafts if new_ids.intersection(d.event_ids)]
        created, updated = self._upsert_alerts(s, drafts)
        s.commit()
        return {"received": len(parsed), "new_events": len(new),
                "unparsed": sum(e.get("event.action") == "unparsed" for e in new),
                "new_alerts": created, "updated_alerts": updated}

    def _upsert_alerts(self, s: Session, drafts) -> tuple[int, int]:
        created = updated = 0
        for d in drafts:
            a = s.scalar(select(Alert).where(Alert.dedupe_key == d.dedupe_key))
            if a is None:  # la misma historia vista con otra ventana: comparte eventos con una alerta de la regla
                a = s.scalar(select(Alert).join(AlertEvent, AlertEvent.alert_id == Alert.id).where(
                    Alert.rule == d.rule, AlertEvent.event_id.in_(d.event_ids)).limit(1))
            if a is None:
                a = Alert(dedupe_key=d.dedupe_key, rule=d.rule, title=d.title, level=d.level, techniques=d.techniques,
                          entities=d.entities, first_seen=d.first_seen, last_seen=d.last_seen, status="new",
                          created_at=now())
                s.add(a)
                s.flush()
                created += 1
                audit(s, "detector", "alert_created", a.id, rule=d.rule, level=d.level)
                self._link(s, a, d.event_ids)
                self._merge_children(s, a)
                self._run_playbooks(s, a)
            else:
                new_ids = self._link(s, a, d.event_ids)
                if new_ids:
                    a.last_seen = max(aware(a.last_seen), d.last_seen)
                    a.first_seen = min(aware(a.first_seen), d.first_seen)
                    a.entities = {k: sorted(set(a.entities.get(k, [])) | set(v)) for k, v in d.entities.items()}
                    updated += 1
        return created, updated

    def _link(self, s: Session, a: Alert, event_ids: list[str]) -> int:
        have = set(s.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == a.id)))
        add = [i for i in dict.fromkeys(event_ids) if i not in have]
        s.add_all(AlertEvent(alert_id=a.id, event_id=i) for i in add)
        return len(add)

    def _merge_children(self, s: Session, parent: Alert):
        """Si una correlación más grave contiene a una alerta previa (p. ej. la fuerza bruta), la absorbe."""
        mine = set(s.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == parent.id)))
        consumed = {r for c in self.detector.correlations if c.name == parent.rule for r in c.rules}
        for child in s.scalars(select(Alert).where(Alert.rule.in_(consumed), Alert.id != parent.id,
                                                   Alert.parent_id.is_(None))):
            theirs = set(s.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == child.id)))
            if theirs and theirs <= mine:
                child.parent_id, child.status = parent.id, "merged"
                audit(s, "detector", "alert_merged", child.id, into=parent.id)

    # ---------------- respuesta ----------------
    def duplicate_of(self, s: Session, a: Alert, action: str, target: str | None) -> str | None:
        """Evita proponer dos veces lo mismo (varias alertas del mismo atacante, varias investigaciones…)."""
        if action in ("block_ip", "disable_user"):
            pend = s.scalar(select(Action).where(Action.action == action, Action.target == target,
                                                 Action.status == "pending_approval").limit(1))
            if pend:
                return f"ya hay una propuesta pendiente igual (#{pend.id}, alerta #{pend.alert_id})"
            if action == "block_ip" and (b := s.get(Block, target)) and aware(b.until) > now():
                return "la IP ya está bloqueada"
            if action == "disable_user" and s.get(DisabledUser, target):
                return "la cuenta ya está deshabilitada"
            return None
        same = s.scalar(select(Action).where(Action.alert_id == a.id, Action.action == action, Action.target == target,
                                             Action.status.in_(("pending_approval", "executed"))).limit(1))
        return f"ya se hizo para esta alerta (#{same.id})" if same else None

    def _run_playbooks(self, s: Session, a: Alert):
        for p in plan(a.rule, a.level, a.entities, self.playbooks, self.guard):
            if p.status != "blocked_by_guardrail" and (dup := self.duplicate_of(s, a, p.action, p.target)):
                audit(s, f"playbook:{p.playbook}", "action_skipped_duplicate", a.id, action=p.action, target=p.target,
                      why=dup)
                continue
            act = Action(alert_id=a.id, action=p.action, target=p.target, params=p.params,
                         requires_approval=p.requires_approval, playbook=p.playbook, status=p.status, note=p.note,
                         created_at=now())
            s.add(act)
            s.flush()
            audit(s, f"playbook:{p.playbook}", "action_proposed", a.id, act.id, action=p.action, target=p.target,
                  status=p.status, note=p.note)
            if p.status == "auto":
                self.execute(s, act, actor=f"playbook:{p.playbook}")

    def propose(self, s: Session, a: Alert, action: str, target: str | None, params: dict, actor: str,
                always_ask: bool = False, note: str = "") -> Action:
        """Usado por personas y por el asistente de IA: solo PROPONE. Las de alto impacto (y TODAS las del
        asistente, con always_ask) quedan pendientes de una persona."""
        if action not in ACTIONS:
            raise ValueError(f"acción desconocida: {action}")
        if (dup := self.duplicate_of(s, a, action, target)):
            audit(s, actor, "action_skipped_duplicate", a.id, action=action, target=target, why=dup)
            raise DuplicateAction(dup)
        needs = ACTIONS[action]["approval"] or always_ask
        status = "pending_approval" if needs else "auto"
        try:
            self.guard.check(action, target, params)
        except GuardrailError as e:
            status, note = "blocked_by_guardrail", str(e)
        act = Action(alert_id=a.id, action=action, target=target, params=params,
                     requires_approval=needs, playbook="manual", status=status, note=note,
                     proposed_by=actor, created_at=now())
        s.add(act)
        s.flush()
        audit(s, actor, "action_proposed", a.id, act.id, action=action, target=target, status=status, note=note)
        if status == "auto":
            self.execute(s, act, actor=actor)
        return act

    def decide(self, s: Session, act: Action, analyst: str, approve: bool, reason: str,
               four_eyes: bool = False) -> Action:
        if four_eyes and approve and act.proposed_by == analyst:
            raise PermissionError("regla de cuatro ojos: quien propone no puede aprobar su propia acción")
        if act.status == "pending_approval" and now() - aware(act.created_at) > APPROVAL_TTL:
            act.status = "expired"
            audit(s, "system", "action_expired", act.alert_id, act.id)
        if act.status != "pending_approval":
            raise PermissionError(f"la acción está en estado '{act.status}', no se puede decidir")
        if not reason.strip():
            raise ValueError("toda decisión necesita un motivo")
        act.decided_by, act.decided_at, act.decision_reason = analyst, now(), reason.strip()
        if not approve:
            act.status = "rejected"
            audit(s, analyst, "action_rejected", act.alert_id, act.id, reason=reason)
            return act
        try:
            self.guard.check(act.action, act.target, act.params)  # se revisa otra vez al ejecutar
        except GuardrailError as e:
            act.status, act.note = "blocked_by_guardrail", str(e)
            audit(s, analyst, "action_blocked_by_guardrail", act.alert_id, act.id, note=str(e))
            return act
        act.status = "approved"
        audit(s, analyst, "action_approved", act.alert_id, act.id, reason=reason)
        self.execute(s, act, actor=analyst)
        return act

    def execute(self, s: Session, act: Action, actor: str):
        alert = s.get(Alert, act.alert_id)
        try:
            result = getattr(self, f"_do_{act.action}")(s, act, alert)
            act.status, act.executed_at, act.result = "executed", now(), result
            audit(s, actor, "action_executed", act.alert_id, act.id, action=act.action, target=act.target, result=result)
        except Exception as e:  # noqa: BLE001 - se registra cualquier falla del adaptador
            act.status, act.result = "failed", {"error": str(e)}
            audit(s, actor, "action_failed", act.alert_id, act.id, error=str(e))

    def revert(self, s: Session, act: Action, analyst: str, reason: str) -> Action:
        if act.status != "executed" or act.action not in ("block_ip", "disable_user"):
            raise PermissionError("solo se revierte un bloqueo o una deshabilitación ya ejecutados")
        if act.action == "block_ip":
            b = s.get(Block, act.target)
            if b:
                s.delete(b)
        else:
            u = s.get(DisabledUser, act.target)
            if u:
                s.delete(u)
        act.status = "reverted"
        audit(s, analyst, "action_reverted", act.alert_id, act.id, reason=reason)
        return act

    # --- adaptadores del laboratorio (en producción serían el firewall, el directorio, el ticketing…) ---
    def _do_enrich_ip(self, s: Session, act: Action, alert: Alert) -> dict:
        ip = act.target
        evs = list(s.scalars(select(Event).where(Event.source_ip == ip)))
        try:
            private = ipaddress.ip_address(ip).is_private
        except ValueError:
            private = None
        return {"ip": ip, "private": private, "events": len(evs),
                "datasets": sorted({e.dataset for e in evs}),
                "first_seen": min((aware(e.ts) for e in evs), default=None) and min(aware(e.ts) for e in evs).isoformat(),
                "last_seen": max((aware(e.ts) for e in evs), default=None) and max(aware(e.ts) for e in evs).isoformat(),
                "users_tried": sorted({e.user_name for e in evs if e.user_name})[:20],
                "threat_intel": self.threat_intel.get(ip)}

    def _do_create_ticket(self, s: Session, act: Action, alert: Alert) -> dict:
        t = Ticket(alert_id=alert.id, priority=act.params.get("priority", "P2"), title=f"[{alert.level}] {alert.title}",
                   created_at=now())
        s.add(t)
        s.flush()
        return {"ticket": f"SOC-{t.id:04d}", "priority": t.priority}

    def _do_notify(self, s: Session, act: Action, alert: Alert) -> dict:
        return {"channel": "#soc-alertas", "text": f"[{alert.level.upper()}] {alert.title}"}

    def _do_block_ip(self, s: Session, act: Action, alert: Alert) -> dict:
        until = now() + parse_duration(act.params.get("duration", "24h"))
        b = s.get(Block, act.target) or Block(ip=act.target, until=until, reason="", action_id=act.id)
        b.until, b.reason, b.action_id = until, f"alerta #{alert.id}: {alert.title}", act.id
        s.merge(b)
        return {"blocked": act.target, "until": until.isoformat(), "enforced_by": "lista de bloqueo de Nginx (laboratorio)"}

    def _do_disable_user(self, s: Session, act: Action, alert: Alert) -> dict:
        s.merge(DisabledUser(user=act.target, at=now(), reason=f"alerta #{alert.id}: {alert.title}", action_id=act.id))
        return {"disabled": act.target, "enforced_by": "directorio del laboratorio"}


def load_threat_intel(path: str | Path | None) -> dict[str, str]:
    out = {}
    if path and Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                ip, _, tag = line.partition(",")
                out[ip.strip()] = tag.strip()
    return out

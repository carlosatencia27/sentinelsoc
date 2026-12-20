"""Motor de detección: enriquece eventos, aplica reglas Sigma, correlaciona y arma alertas deduplicadas."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .sigma import Correlation, Rule, Signal, correlate, load_rules

DEFAULT_RULES = Path(__file__).resolve().parents[2] / "rules"
BASE_ALERT_BUCKET = timedelta(hours=1)  # las alertas de reglas simples se agrupan por IP y hora


def ts(ev: dict) -> datetime:
    return datetime.fromisoformat(ev["@timestamp"])


@dataclass
class AlertDraft:
    dedupe_key: str
    rule: str
    title: str
    level: str
    techniques: list[str]
    first_seen: datetime
    last_seen: datetime
    event_ids: list[str]
    entities: dict = field(default_factory=dict)


class Detector:
    def __init__(self, rules_dir: str | Path | None = None):
        self.rules, self.correlations = load_rules(rules_dir or DEFAULT_RULES)
        self.by_name: dict[str, Rule | Correlation] = {r.name: r for r in [*self.rules, *self.correlations]}
        referenced = {n for c in self.correlations for n in c.rules}
        # Igual que en Sigma: una regla usada por una correlación no genera alertas propias.
        self.standalone = [r for r in self.rules if r.name not in referenced]
        self.max_window = max((c.timespan for c in self.correlations), default=timedelta(0)) * 2

    # --- enriquecimiento ---
    @staticmethod
    def enrich(events: list[dict], known_pairs: set[tuple[str, str]]) -> None:
        """Marca source.ip_new_for_user en los accesos exitosos. Actualiza known_pairs en orden cronológico."""
        for ev in sorted(events, key=ts):
            if ev.get("event.action") == "ssh_login" and ev.get("event.outcome") == "success":
                pair = (ev.get("user.name"), ev.get("source.ip"))
                ev["source.ip_new_for_user"] = pair not in known_pairs
                known_pairs.add(pair)

    # --- detección ---
    def match(self, events: list[dict]) -> dict[str, list[tuple[datetime, dict]]]:
        hits: dict[str, list[tuple[datetime, dict]]] = {r.name: [] for r in self.rules}
        for ev in events:
            if ev.get("event.action") in ("unparsed", None):
                continue
            for r in self.rules:
                if r.matches(ev):
                    hits[r.name].append((ts(ev), ev))
        return hits

    def detect(self, events: list[dict]) -> list[AlertDraft]:
        by_id = {e["event.id"]: e for e in events}
        hits = self.match(events)
        signals = correlate(self.correlations, hits)
        drafts: dict[str, AlertDraft] = {}

        for r in self.standalone:
            for t, ev in hits[r.name]:
                bucket = t.replace(minute=0, second=0, microsecond=0)
                ent = ev.get("source.ip") or ev.get("user.name") or ev.get("host.name")
                key = _key(r.name, str(ent), bucket.isoformat())
                d = drafts.get(key)
                if d is None:
                    drafts[key] = AlertDraft(key, r.name, r.title, r.level, r.techniques, t, t, [ev["event.id"]])
                else:
                    d.event_ids.append(ev["event.id"])
                    d.first_seen, d.last_seen = min(d.first_seen, t), max(d.last_seen, t)

        consumed = {n for c in self.correlations for n in c.rules}
        for c in self.correlations:
            if c.name in consumed:
                continue  # una correlación usada por otra más amplia solo aparece si la amplia no se cumple
            for s in signals[c.name]:
                drafts[_signal_key(c, s)] = _draft(c, s)
        # correlaciones intermedias (p. ej. ssh_bruteforce) se reportan si no terminaron en una más grave
        for c in self.correlations:
            if c.name not in consumed:
                continue
            parents = [p for p in self.correlations if c.name in p.rules]
            covered = {i for p in parents for s in signals[p.name] for i in s.event_ids}
            for s in signals[c.name]:
                if not set(s.event_ids) <= covered:
                    drafts[_signal_key(c, s)] = _draft(c, s)

        for d in drafts.values():
            d.entities = entities([by_id[i] for i in d.event_ids if i in by_id])
        return sorted(drafts.values(), key=lambda d: d.first_seen)


def entities(events: list[dict]) -> dict:
    ips = sorted({e["source.ip"] for e in events if e.get("source.ip")})
    users = sorted({e["user.name"] for e in events if e.get("user.name") and (
        e.get("event.outcome") == "success" or e.get("event.action") == "sudo")})
    hosts = sorted({e["host.name"] for e in events if e.get("host.name")})
    return {"source.ip": ips, "user.name": users, "host.name": hosts}


def _key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:20]


def _signal_key(c: Correlation, s: Signal) -> str:
    return _key(c.name, repr(s.group(c.group_by)), s.first_ts.isoformat())


def _draft(c: Correlation, s: Signal) -> AlertDraft:
    return AlertDraft(_signal_key(c, s), c.name, c.title, c.level, c.techniques, s.first_ts, s.ts, list(s.event_ids))

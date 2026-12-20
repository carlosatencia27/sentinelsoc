"""Respuesta automatizada con aprobación humana.

Reglas que no se pueden saltar desde un playbook:
- Las acciones de alto impacto (bloquear IP, deshabilitar usuario) SIEMPRE esperan a una persona.
- Nunca se bloquea una IP de la lista de permitidas (redes internas, monitoreo) ni se deshabilita una cuenta protegida.
- Una acción solo se ejecuta una vez, y cada cambio de estado queda en la bitácora con quién y por qué.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

ACTIONS = {
    "enrich_ip": {"impact": "none", "approval": False, "target": "source.ip"},
    "create_ticket": {"impact": "none", "approval": False, "target": None},
    "notify": {"impact": "none", "approval": False, "target": None},
    "block_ip": {"impact": "high", "approval": True, "target": "source.ip"},
    "disable_user": {"impact": "high", "approval": True, "target": "user.name"},
}
DEFAULT_ALLOWLIST = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128"]
DEFAULT_PROTECTED_USERS = ["root", "breakglass"]


class PlaybookError(ValueError):
    pass


class GuardrailError(PermissionError):
    pass


@dataclass
class Step:
    action: str
    params: dict = field(default_factory=dict)


@dataclass
class Playbook:
    name: str
    description: str
    rules: list[str]
    levels: list[str]
    steps: list[Step]

    def applies(self, rule: str, level: str) -> bool:
        return rule in self.rules or level in self.levels


@dataclass
class Proposal:
    action: str
    target: str | None
    params: dict
    requires_approval: bool
    playbook: str
    status: str  # pending_approval | auto | blocked_by_guardrail
    note: str = ""


def load_playbooks(directory: str | Path) -> list[Playbook]:
    out = []
    for p in sorted(Path(directory).glob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        when = doc.get("when") or {}
        steps = []
        for s in doc.get("steps") or []:
            a = s.get("action")
            if a not in ACTIONS:
                raise PlaybookError(f"{p.name}: acción desconocida '{a}'")
            if ACTIONS[a]["approval"] and s.get("requires_approval") is False:
                raise PlaybookError(f"{p.name}: '{a}' es de alto impacto y no puede saltarse la aprobación humana")
            unknown = set(s) - {"action", "params", "requires_approval"}
            if unknown:
                raise PlaybookError(f"{p.name}: claves desconocidas {unknown}")
            steps.append(Step(a, dict(s.get("params") or {})))
        if not doc.get("name") or not steps or not (when.get("rules") or when.get("levels")):
            raise PlaybookError(f"{p.name}: necesita name, when (rules o levels) y steps")
        out.append(Playbook(doc["name"], doc.get("description", ""), list(when.get("rules") or []),
                            list(when.get("levels") or []), steps))
    return out


def parse_duration(s: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([mhd])", str(s))
    if not m:
        raise PlaybookError(f"duración inválida: {s}")
    return timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]: int(m.group(1))})


class Guardrails:
    def __init__(self, allowlist: list[str] | None = None, protected_users: list[str] | None = None,
                 max_block: timedelta = timedelta(days=7)):
        self.allowlist = [ipaddress.ip_network(c, strict=False) for c in (allowlist or DEFAULT_ALLOWLIST)]
        self.protected_users = set(protected_users or DEFAULT_PROTECTED_USERS)
        self.max_block = max_block

    def check(self, action: str, target: str | None, params: dict) -> None:
        if action == "block_ip":
            try:
                ip = ipaddress.ip_address(str(target))
            except ValueError as e:
                raise GuardrailError(f"'{target}' no es una IP válida") from e
            for net in self.allowlist:
                if ip in net:
                    raise GuardrailError(f"{ip} está en la lista de permitidas ({net}): no se bloquea")
            if parse_duration(params.get("duration", "24h")) > self.max_block:
                raise GuardrailError(f"un bloqueo no puede durar más de {self.max_block.days} días")
        if action == "disable_user" and target in self.protected_users:
            raise GuardrailError(f"'{target}' es una cuenta protegida: deshabilitarla requiere un proceso manual")


def plan(rule: str, level: str, entities: dict, playbooks: list[Playbook], guard: Guardrails) -> list[Proposal]:
    """Convierte una alerta en acciones propuestas. Nada de alto impacto se ejecuta aquí."""
    out = []
    for pb in playbooks:
        if not pb.applies(rule, level):
            continue
        for step in pb.steps:
            spec = ACTIONS[step.action]
            targets = entities.get(spec["target"], []) if spec["target"] else [None]
            for target in targets:
                status, note = ("pending_approval" if spec["approval"] else "auto"), ""
                try:
                    guard.check(step.action, target, step.params)
                except GuardrailError as e:
                    status, note = "blocked_by_guardrail", str(e)
                out.append(Proposal(step.action, target, dict(step.params), spec["approval"], pb.name, status, note))
    return out

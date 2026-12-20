"""Motor de reglas Sigma (subconjunto) y correlaciones con el formato de Sigma (event_count, temporal_ordered).

Soporta: selecciones como mapa (AND) o lista de mapas (OR), listas de valores (OR), modificadores
contains / startswith / endswith / re / cidr / all, palabras clave sobre el mensaje original, y condiciones con
and / or / not / paréntesis / "1 of x*" / "all of x*" / "1 of them". Los campos son estilo ECS.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml

LEVELS = ("informational", "low", "medium", "high", "critical")
MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "all", "lt", "gte"}


class RuleError(ValueError):
    pass


# ---------------- reglas de detección ----------------

def _compile_value(mods: list[str], value):
    if value is None:
        return lambda v: v is None
    if "re" in mods:
        rx = re.compile(str(value), re.I)
        return lambda v: v is not None and bool(rx.search(str(v)))
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def in_net(v):
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False
        return in_net
    if "gte" in mods:
        return lambda v: v is not None and float(v) >= float(value)
    if "lt" in mods:
        return lambda v: v is not None and float(v) < float(value)
    if isinstance(value, bool):
        return lambda v: v is value
    if isinstance(value, (int, float)):
        return lambda v: v == value or str(v) == str(value)
    s = str(value).lower()
    if "contains" in mods:
        return lambda v: v is not None and s in str(v).lower()
    if "startswith" in mods:
        return lambda v: v is not None and str(v).lower().startswith(s)
    if "endswith" in mods:
        return lambda v: v is not None and str(v).lower().endswith(s)
    if "*" in s or "?" in s:  # comodines de Sigma
        return lambda v: v is not None and fnmatch.fnmatchcase(str(v).lower(), s)
    return lambda v: v is not None and str(v).lower() == s


def _compile_map(sel: dict):
    tests = []
    for key, values in sel.items():
        fieldname, *mods = key.split("|")
        unknown = set(mods) - MODIFIERS
        if unknown:
            raise RuleError(f"modificador no soportado: {unknown}")
        vals = values if isinstance(values, list) else [values]
        preds = [_compile_value(mods, v) for v in vals]
        combine = all if "all" in mods else any
        tests.append(lambda ev, f=fieldname, p=preds, c=combine: c(pred(ev.get(f)) for pred in p))
    return lambda ev: all(t(ev) for t in tests)


def _compile_selection(sel):
    if isinstance(sel, dict):
        return _compile_map(sel)
    if isinstance(sel, list) and all(isinstance(x, dict) for x in sel):
        maps = [_compile_map(x) for x in sel]
        return lambda ev: any(m(ev) for m in maps)
    if isinstance(sel, list):  # palabras clave
        words = [str(w).lower() for w in sel]
        return lambda ev: any(w in str(ev.get("event.original", "")).lower() for w in words)
    raise RuleError("selección inválida")


def _compile_condition(cond: str, sels: dict):
    tokens = re.findall(r"\(|\)|[\w*.-]+", cond)
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def names(pattern):
        if pattern == "them":
            return list(sels)
        found = [n for n in sels if fnmatch.fnmatchcase(n, pattern)]
        if not found:
            raise RuleError(f"la condición nombra '{pattern}', que no existe")
        return found

    def atom():
        t = peek()
        if t == "(":
            take()
            e = expr()
            if take() != ")":
                raise RuleError("paréntesis sin cerrar")
            return e
        if t == "not":
            take()
            a = atom()
            return lambda ev: not a(ev)
        if t in ("1", "all") and pos + 2 < len(tokens) + 1 and tokens[pos + 1].lower() == "of":
            q = take().lower()
            take()
            fs = [sels[n] for n in names(take())]
            return (lambda ev: any(f(ev) for f in fs)) if q == "1" else (lambda ev: all(f(ev) for f in fs))
        name = take()
        if name not in sels:
            raise RuleError(f"la condición nombra '{name}', que no existe")
        return sels[name]

    def conj():
        left = atom()
        while peek() == "and":
            take()
            right = atom()
            left = (lambda a, b: lambda ev: a(ev) and b(ev))(left, right)
        return left

    def expr():
        left = conj()
        while peek() == "or":
            take()
            right = conj()
            left = (lambda a, b: lambda ev: a(ev) or b(ev))(left, right)
        return left

    result = expr()
    if pos != len(tokens):
        raise RuleError(f"condición con sobrantes: {' '.join(tokens[pos:])}")
    return result


@dataclass
class Rule:
    id: str
    name: str
    title: str
    level: str
    tags: list[str]
    description: str
    falsepositives: list[str]
    logsource: dict
    matcher: object = field(repr=False, default=None)
    path: str = ""

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    def matches(self, ev: dict) -> bool:
        ls = self.logsource
        if ls.get("service") == "sshd" and ev.get("event.dataset") != "linux.auth":
            return False
        if ls.get("category") == "webserver" and ev.get("event.dataset") != "nginx.access":
            return False
        if ls.get("service") == "sudo" and ev.get("event.action") != "sudo":
            return False
        return self.matcher(ev)


@dataclass
class Correlation:
    id: str
    name: str
    title: str
    level: str
    tags: list[str]
    description: str
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: timedelta
    gte: int = 1
    path: str = ""

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]


def _timespan(s: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", str(s))
    if not m:
        raise RuleError(f"timespan inválido: {s}")
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m.group(2)]: int(m.group(1))})


def _common(doc: dict, path: str):
    for k in ("title", "id", "name", "level"):
        if not doc.get(k):
            raise RuleError(f"{path}: falta '{k}'")
    if doc["level"] not in LEVELS:
        raise RuleError(f"{path}: level debe ser uno de {LEVELS}")
    tags = doc.get("tags") or []
    if not any(t.startswith("attack.t") for t in tags):
        raise RuleError(f"{path}: toda regla debe mapear al menos una técnica de MITRE ATT&CK")
    return dict(id=str(doc["id"]), name=doc["name"], title=doc["title"], level=doc["level"], tags=tags,
                description=doc.get("description", ""), path=path)


def load_rule_doc(doc: dict, path: str = "") -> Rule | Correlation:
    base = _common(doc, path)
    if "correlation" in doc:
        c = doc["correlation"]
        if c.get("type") not in ("event_count", "temporal_ordered"):
            raise RuleError(f"{path}: correlación {c.get('type')} no soportada")
        return Correlation(**base, type=c["type"], rules=list(c["rules"]), group_by=list(c.get("group-by") or []),
                           timespan=_timespan(c["timespan"]), gte=int((c.get("condition") or {}).get("gte", 1)))
    det = dict(doc.get("detection") or {})
    cond = det.pop("condition", None)
    if not cond or not det:
        raise RuleError(f"{path}: detection necesita selecciones y condition")
    sels = {k: _compile_selection(v) for k, v in det.items()}
    return Rule(**base, falsepositives=doc.get("falsepositives") or [], logsource=doc.get("logsource") or {},
                matcher=_compile_condition(str(cond), sels))


def load_rules(directory: str | Path) -> tuple[list[Rule], list[Correlation]]:
    rules, corrs, ids, names = [], [], set(), set()
    for p in sorted(Path(directory).rglob("*.yml")):
        if "tests" in p.parts:
            continue
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        r = load_rule_doc(doc, p.as_posix())
        if r.id in ids or r.name in names:
            raise RuleError(f"{p}: id o name repetido")
        ids.add(r.id)
        names.add(r.name)
        (corrs if isinstance(r, Correlation) else rules).append(r)
    known = names
    for c in corrs:
        missing = set(c.rules) - known
        if missing:
            raise RuleError(f"{c.path}: referencia reglas inexistentes {missing}")
    return rules, corrs


# ---------------- correlación ----------------

@dataclass
class Signal:
    """Coincidencia de una regla (base o correlación) con su evidencia."""
    rule: str
    ts: datetime
    event_ids: list[str]
    first_ts: datetime
    fields: dict = field(default_factory=dict)

    def group(self, keys: list[str]) -> tuple:
        return tuple(self.fields.get(k) for k in keys)


def correlate(corrs: list[Correlation], base: dict[str, list[tuple[datetime, dict]]]) -> dict[str, list[Signal]]:
    """base: nombre de regla -> [(timestamp, evento)]. Devuelve las señales de cada regla y correlación.

    event_count: emite una señal al alcanzar el umbral y reinicia la ventana (no repite la alerta por cada intento
    extra). temporal_ordered: todas las reglas en orden, con el mismo grupo y dentro del lapso.
    """
    signals: dict[str, list[Signal]] = {
        name: [Signal(name, ts, [ev["event.id"]], ts, ev) for ts, ev in items] for name, items in base.items()}
    pending = list(corrs)
    while pending:
        ready = [c for c in pending if all(r in signals for r in c.rules)]
        if not ready:
            raise RuleError(f"correlaciones con dependencias circulares: {[c.name for c in pending]}")
        for c in ready:
            pending.remove(c)
            signals[c.name] = _event_count(c, signals) if c.type == "event_count" else _temporal(c, signals)
    return signals


def _merge(name: str, chain: list[Signal], keys: list[str]) -> Signal:
    ids = list(dict.fromkeys(i for s in chain for i in s.event_ids))
    fields = {k: chain[0].fields.get(k) for k in keys}
    return Signal(name, chain[-1].ts, ids, min(s.first_ts for s in chain), fields)


def _event_count(c: Correlation, signals) -> list[Signal]:
    """Una señal por ráfaga: al llegar al umbral se abre; los eventos siguientes dentro del lapso la extienden."""
    out, windows, open_sig = [], {}, {}
    for s in sorted((s for r in c.rules for s in signals[r]), key=lambda s: s.ts):
        g = s.group(c.group_by)
        cur = open_sig.get(g)
        if cur is not None and s.ts - cur.ts <= c.timespan:
            cur.event_ids.extend(i for i in s.event_ids if i not in cur.event_ids)
            cur.ts = s.ts
            continue
        win = [x for x in windows.get(g, []) if s.ts - x.ts <= c.timespan] + [s]
        if len(win) >= c.gte:
            sig = _merge(c.name, win, c.group_by)
            out.append(sig)
            open_sig[g] = sig
            win = []
        windows[g] = win
    return out


def _temporal(c: Correlation, signals) -> list[Signal]:
    out, used = [], set()
    seqs = [sorted(signals[r], key=lambda s: s.ts) for r in c.rules]
    for first in seqs[0]:
        g = first.group(c.group_by)
        chain = [first]
        for seq in seqs[1:]:
            nxt = next((s for s in seq if s.ts >= chain[-1].ts and s.group(c.group_by) == g
                        and s.ts - first.first_ts <= c.timespan), None)
            if nxt is None:
                break
            chain.append(nxt)
        key = (g, chain[-1].ts)
        if len(chain) == len(seqs) and key not in used:
            used.add(key)
            out.append(_merge(c.name, chain, c.group_by))
    return out

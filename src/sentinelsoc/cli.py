"""CLI: probar reglas, detectar offline, medir el laboratorio y enviar logs a la API."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

import httpx
import yaml

from .engine import DEFAULT_RULES, Detector
from .parsers import parse_lines


def ingest_token() -> str:
    tok = os.environ.get("SENTINELSOC_INGEST_TOKEN", "")
    path = os.environ.get("SENTINELSOC_INGEST_TOKEN_FILE")
    if not tok and path and Path(path).exists():
        tok = Path(path).read_text(encoding="utf-8").strip()
    return tok


def cmd_test_rules(a) -> int:
    det = Detector(a.rules)
    ok = fail = 0
    for p in sorted(Path(a.rules, "tests").glob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        rule = det.by_name.get(doc["rule"])
        if rule is None or not hasattr(rule, "matches"):
            print(f"FALLA {p.name}: la regla '{doc['rule']}' no existe o es una correlación")
            fail += 1
            continue
        for kind, expect in (("match", True), ("no_match", False)):
            for i, case in enumerate(doc.get(kind) or []):
                ev = parse_lines(case["source"], [case["line"]], 2026)[0] | (case.get("extra") or {})
                if rule.matches(ev) == expect:
                    ok += 1
                else:
                    fail += 1
                    print(f"FALLA {p.name} {kind}[{i}]: {case['line'][:90]}")
    print(f"{ok} casos correctos, {fail} fallidos, {len(det.rules)} reglas y {len(det.correlations)} correlaciones cargadas")
    return 1 if fail else 0


def cmd_detect(a) -> int:
    det = Detector(a.rules)
    events = []
    for src, path in ((s, p) for s, p in (("linux_auth", a.auth), ("nginx", a.nginx)) if p):
        events += parse_lines(src, Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), a.year)
    det.enrich(events, set())
    alerts = det.detect(events)
    out = [{"rule": d.rule, "level": d.level, "title": d.title, "techniques": d.techniques,
            "first_seen": d.first_seen.isoformat(), "last_seen": d.last_seen.isoformat(),
            "events": len(d.event_ids), "entities": d.entities} for d in alerts]
    print(json.dumps(out, ensure_ascii=False, indent=2) if a.json else
          "\n".join(f"[{x['level']:>8}] {x['title']}  {x['entities']['source.ip'] or x['entities']['user.name']}  "
                    f"({x['events']} eventos, {', '.join(x['techniques'])})" for x in out) or "sin alertas")
    return 2 if any(x["level"] in ("high", "critical") for x in out) else 0


def cmd_metrics(a) -> int:
    from .metrics import lab_metrics
    m = lab_metrics(Detector(a.rules))
    print(json.dumps(m, ensure_ascii=False, indent=2))
    return 0 if m["false_positive_alerts"] == 0 and m["missed_attack_stages"] == [] else 1


def cmd_lab(a) -> int:
    from .lab import generate
    data = generate(seed=a.seed)
    if a.action == "generate":
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "auth.log").write_text("\n".join(l for l, _ in data["linux_auth"]) + "\n", encoding="utf-8")
        (out / "access.log").write_text("\n".join(l for l, _ in data["nginx"]) + "\n", encoding="utf-8")
        labels = Counter(lab for rows in data.values() for _, lab in rows)
        print(f"logs sintéticos en {out}: {dict(labels)}")
        return 0
    token = ingest_token()
    if not token:
        print("falta SENTINELSOC_INGEST_TOKEN", file=sys.stderr)
        return 1
    total = Counter()
    with httpx.Client(timeout=120) as c:
        for src, rows in data.items():  # en tandas, como lo enviaría un agente que lee el archivo
            lines = [l for l, _ in rows]
            for i in range(0, len(lines), a.batch):
                r = c.post(f"{a.api}/api/ingest", json={"source": src, "lines": lines[i:i + a.batch], "year": 2026},
                           headers={"Authorization": f"Bearer {token}"})
                if r.status_code != 200:
                    print(f"error {r.status_code}: {r.text[:200]}", file=sys.stderr)
                    return 1
                total.update(r.json())
    print(f"enviado: {dict(total)}")
    return 0


def cmd_ship(a) -> int:
    token = ingest_token()
    if not token:
        print("falta SENTINELSOC_INGEST_TOKEN", file=sys.stderr)
        return 1
    lines = Path(a.file).read_text(encoding="utf-8", errors="replace").splitlines()
    total = Counter()
    with httpx.Client(timeout=120) as c:
        for i in range(0, len(lines), a.batch):
            r = c.post(f"{a.api}/api/ingest", json={"source": a.source, "lines": lines[i:i + a.batch], "year": a.year},
                       headers={"Authorization": f"Bearer {token}"})
            if r.status_code != 200:
                print(f"error {r.status_code}: {r.text[:200]}", file=sys.stderr)
                return 1
            total.update(r.json())
    print(f"enviado: {dict(total)}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sentinelsoc")
    p.add_argument("--rules", default=str(DEFAULT_RULES))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("test-rules", help="corre los casos de prueba de cada regla (rules/tests)")
    d = sub.add_parser("detect", help="detecta sobre archivos de log sin base de datos")
    d.add_argument("--auth")
    d.add_argument("--nginx")
    d.add_argument("--year", type=int)
    d.add_argument("--json", action="store_true")
    sub.add_parser("metrics", help="verdaderos/falsos positivos sobre el laboratorio sintético")
    lab = sub.add_parser("lab", help="laboratorio sintético de fuerza bruta")
    lab.add_argument("action", choices=["generate", "send"])
    lab.add_argument("--out", default="lab-logs")
    lab.add_argument("--api", default="http://localhost:8080")
    lab.add_argument("--seed", type=int, default=42)
    lab.add_argument("--batch", type=int, default=500)
    sh = sub.add_parser("ship", help="envía un archivo de log a la API")
    sh.add_argument("--source", required=True, choices=["linux_auth", "nginx"])
    sh.add_argument("--file", required=True)
    sh.add_argument("--api", default="http://localhost:8080")
    sh.add_argument("--year", type=int)
    sh.add_argument("--batch", type=int, default=500)
    a = p.parse_args(argv)
    return {"test-rules": cmd_test_rules, "detect": cmd_detect, "metrics": cmd_metrics, "lab": cmd_lab,
            "ship": cmd_ship}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())

"""Métricas de detección sobre el laboratorio etiquetado.

- Alerta verdadera (TP): contiene al menos un evento de ataque.
- Alerta falsa (FP): solo contiene eventos benignos.
- Cobertura: cada etapa del ataque (escaneo, inyección SQL, fuerza bruta, acceso, escalada…) debe quedar dentro
  de una alerta de alguna de las reglas esperadas para esa etapa.
- Eventos de ataque cubiertos: proporción de líneas de ataque que terminan citadas en alguna alerta.
"""
from __future__ import annotations

from .engine import Detector
from .lab import EXPECTED, generate
from .parsers import parse_lines


def lab_metrics(det: Detector, seed: int = 42) -> dict:
    data = generate(seed=seed)
    events, labels = [], {}
    for src, rows in data.items():
        evs = parse_lines(src, [line for line, _ in rows], 2026)
        for ev, (_, lab) in zip(evs, rows):
            labels[ev["event.id"]] = lab
        events += evs
    det.enrich(events, set())
    alerts = det.detect(events)

    tp = [a for a in alerts if any(labels[i] != "benign" for i in a.event_ids)]
    fp = [a for a in alerts if all(labels[i] == "benign" for i in a.event_ids)]
    covered_by_stage: dict[str, set[str]] = {s: set() for s in EXPECTED}
    for a in alerts:
        for i in a.event_ids:
            if labels[i] in covered_by_stage:
                covered_by_stage[labels[i]].add(a.rule)
    missed = sorted(s for s, rules in covered_by_stage.items() if not (rules & EXPECTED[s]))
    attack_ids = {i for i, lab in labels.items() if lab != "benign"}
    cited = {i for a in alerts for i in a.event_ids}
    benign = len(labels) - len(attack_ids)
    return {
        "events": len(labels), "attack_events": len(attack_ids), "benign_events": benign,
        "alerts": len(alerts), "true_positive_alerts": len(tp), "false_positive_alerts": len(fp),
        "alert_precision": round(len(tp) / len(alerts), 3) if alerts else None,
        "attack_stages": len(EXPECTED), "detected_attack_stages": len(EXPECTED) - len(missed),
        "missed_attack_stages": missed,
        "attack_event_recall": round(len(attack_ids & cited) / len(attack_ids), 3),
        "benign_events_in_alerts": len(cited - attack_ids),
        "alerts_detail": [{"rule": a.rule, "level": a.level, "events": len(a.event_ids),
                           "attack_events": sum(labels[i] != "benign" for i in a.event_ids)} for a in alerts],
        "false_positive_detail": [{"rule": a.rule, "entities": a.entities} for a in fp],
    }

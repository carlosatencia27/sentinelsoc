"""Métricas de verdaderos y falsos positivos sobre el laboratorio sintético (varias semillas)."""
import pytest

from sentinelsoc.metrics import lab_metrics
from sentinelsoc.parsers import parse_lines


@pytest.mark.parametrize("seed", range(1, 11))
def test_lab_no_false_positives_and_full_coverage(detector, seed):
    m = lab_metrics(detector, seed=seed)
    assert m["false_positive_alerts"] == 0, m["false_positive_detail"]
    assert m["missed_attack_stages"] == []
    assert m["attack_event_recall"] == 1.0
    assert m["benign_events_in_alerts"] == 0


def test_attack_story_is_one_critical_alert(detector, lab_events):
    events, labels = lab_events
    detector.enrich(events, set())
    alerts = detector.detect(events)
    crit = [a for a in alerts if a.level == "critical"]
    assert len(crit) == 1 and crit[0].rule == "ssh_bruteforce_then_success"
    assert {labels[i] for i in crit[0].event_ids} == {"bruteforce", "compromise"}
    assert crit[0].entities["source.ip"] == ["203.0.113.66"] and crit[0].entities["user.name"] == ["deploy"]
    assert not any(a.rule == "ssh_bruteforce" for a in alerts)  # absorbida por la crítica
    assert {"T1110.001", "T1078"} <= set(crit[0].techniques)


def _ssh(ts, msg):
    return f"2026-12-18T{ts}+00:00 web-01 sshd[1]: {msg}"


def test_bruteforce_without_success_is_high_not_critical(detector):
    lines = [_ssh(f"10:00:{i * 3:02d}", f"Failed password for root from 203.0.113.9 port {4000 + i} ssh2") for i in range(15)]
    evs = parse_lines("linux_auth", lines)
    detector.enrich(evs, set())
    rules = [a.rule for a in detector.detect(evs)]
    assert rules == ["ssh_bruteforce"]


def test_clumsy_employee_from_known_ip_is_not_an_alert(detector):
    lines = [_ssh(f"10:00:{i * 5:02d}", f"Failed password for ana from 10.0.4.21 port {4000 + i} ssh2") for i in range(9)]
    lines.append(_ssh("10:01:00", "Accepted password for ana from 10.0.4.21 port 5000 ssh2"))
    evs = parse_lines("linux_auth", lines)
    detector.enrich(evs, {("ana", "10.0.4.21")})
    assert detector.detect(evs) == []


def test_new_ip_alone_is_a_building_block_not_an_alert(detector):
    """Como en Sigma, una regla usada por una correlación no alerta sola: sin línea base, cada primer acceso
    de un empleado sería una alerta. Queda como limitación documentada en el README."""
    evs = parse_lines("linux_auth", [_ssh("10:00:00", "Accepted publickey for luis from 181.50.1.2 port 5000 ssh2")])
    detector.enrich(evs, {("luis", "10.0.4.37")})
    assert evs[0]["source.ip_new_for_user"] is True
    assert detector.detect(evs) == []

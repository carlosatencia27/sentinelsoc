from datetime import datetime, timedelta, timezone

import pytest

from sentinelsoc.parsers import parse_linux_auth, parse_nginx
from sentinelsoc.sigma import RuleError, correlate, load_rule_doc


def test_parse_ssh_failed_invalid_user_bsd_syslog():
    ev = parse_linux_auth("Dec 18 10:00:01 web-01 sshd[77]: Failed password for invalid user oracle from 203.0.113.66 port 4242 ssh2", year=2026)
    assert ev["event.action"] == "ssh_login" and ev["event.outcome"] == "failure"
    assert ev["user.name"] == "oracle" and ev["user.exists"] is False and ev["source.ip"] == "203.0.113.66"
    assert ev["@timestamp"].startswith("2026-12-18T10:00:01")


def test_parse_sudo_and_unparsed_kept():
    ev = parse_linux_auth("2026-12-18T10:00:00+00:00 web-01 sudo[1]: ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/apt-get update")
    assert ev["event.action"] == "sudo" and ev["user.target.name"] == "root"
    assert ev["process.command_line"] == "/usr/bin/apt-get update"
    bad = parse_linux_auth("esto no es syslog")
    assert bad["event.action"] == "unparsed" and bad["event.original"] == "esto no es syslog"


def test_parse_nginx_decodes_query():
    ev = parse_nginx('203.0.113.66 - - [18/Dec/2026:11:00:00 +0000] "GET /api/stock?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 500 12 "-" "sqlmap/1.8"')
    assert ev["url.query"] == "id=1' OR '1'='1" and ev["http.response.status_code"] == 500
    assert ev["event.outcome"] == "failure" and ev["@timestamp"] == "2026-12-18T11:00:00+00:00"


def _rule(detection, tags=("attack.t1078",)):
    return load_rule_doc({"title": "t", "id": "1", "name": "t", "level": "low", "tags": list(tags), "detection": detection})


def test_conditions_and_modifiers():
    r = _rule({"sel": {"a|startswith": "ab"}, "f1": {"b|cidr": "10.0.0.0/8"}, "f2": {"c": [1, 2]},
               "condition": "sel and not 1 of f*"})
    assert r.matcher({"a": "ABC", "b": "8.8.8.8", "c": 3})
    assert not r.matcher({"a": "ABC", "b": "10.1.1.1", "c": 3})
    assert not r.matcher({"a": "ABC", "b": "8.8.8.8", "c": 2})
    r2 = _rule({"s": {"x|contains|all": ["uno", "dos"]}, "condition": "s"})
    assert r2.matcher({"x": "Uno y DOS"}) and not r2.matcher({"x": "solo uno"})


@pytest.mark.parametrize("detection,tags,msg", [
    ({"s": {"a|base64": "x"}, "condition": "s"}, ["attack.t1078"], "modificador"),
    ({"s": {"a": "x"}, "condition": "s and otra"}, ["attack.t1078"], "no existe"),
    ({"s": {"a": "x"}, "condition": "s"}, ["attack.initial_access"], "MITRE"),
])
def test_invalid_rules_are_rejected(detection, tags, msg):
    with pytest.raises(RuleError, match=msg):
        _rule(detection, tags)


def _corr(kind, rules, gte=None, span="5m"):
    c = {"type": kind, "rules": rules, "group-by": ["ip"], "timespan": span}
    if gte:
        c["condition"] = {"gte": gte}
    return load_rule_doc({"title": "c", "id": "c" + kind, "name": "c_" + kind, "level": "high",
                          "tags": ["attack.t1110.001"], "correlation": c})


T0 = datetime(2026, 12, 18, 10, tzinfo=timezone.utc)


def _hits(name, ip, seconds):
    return {name: [(T0 + timedelta(seconds=s), {"event.id": f"{name}-{ip}-{s}", "ip": ip}) for s in seconds]}


def test_event_count_one_signal_per_burst_and_per_group():
    c = _corr("event_count", ["fail"], gte=10)
    base = {"fail": _hits("fail", "a", range(0, 160, 4))["fail"] + _hits("fail", "b", range(0, 36, 4))["fail"]}
    sig = correlate([c], base)[c.name]
    assert len(sig) == 1 and len(sig[0].event_ids) == 40 and sig[0].fields["ip"] == "a"


def test_event_count_window_expires():
    c = _corr("event_count", ["fail"], gte=10)
    sig = correlate([c], _hits("fail", "a", range(0, 9 * 600, 600)))[c.name]  # 9 fallos, uno cada 10 min
    assert sig == []


def test_temporal_ordered_needs_order_same_group_and_time():
    c = _corr("temporal_ordered", ["x", "y"], span="30m")
    base = _hits("x", "a", [100]) | {"y": _hits("y", "a", [50])["y"] + _hits("y", "b", [200])["y"]}
    assert correlate([c], base)[c.name] == []  # y antes que x, o y con otra IP
    base["y"].append((T0 + timedelta(seconds=300), {"event.id": "ok", "ip": "a"}))
    sig = correlate([c], base)[c.name]
    assert len(sig) == 1 and sig[0].event_ids == ["x-a-100", "ok"]
    late = _hits("x", "a", [0]) | _hits("y", "a", [3600])
    assert correlate([c], late)[c.name] == []

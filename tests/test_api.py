import pytest
from fastapi.testclient import TestClient

from sentinelsoc.lab import generate

ING = "ingesta-de-prueba-0123456789"
ANA = "token-de-ana-0123456789abcdef"
LUIS = "token-de-luis-0123456789abcde"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELSOC_INGEST_TOKEN", ING)
    monkeypatch.setenv("SENTINELSOC_ANALYSTS", f"ana={ANA},luis={LUIS}")
    from sentinelsoc_api.main import create_app
    return TestClient(create_app(f"sqlite:///{tmp_path / 't.db'}"))


def h(tok):
    return {"Authorization": f"Bearer {tok}"}


def load_lab(c, batch=10_000):
    for src, rows in generate().items():
        lines = [l for l, _ in rows]
        for i in range(0, len(lines), batch):
            r = c.post("/api/ingest", json={"source": src, "lines": lines[i:i + batch], "year": 2026}, headers=h(ING))
            assert r.status_code == 200, r.text


def test_auth(client, monkeypatch):
    assert client.post("/api/ingest", json={"source": "nginx", "lines": []}, headers=h("malo")).status_code == 401
    assert client.post("/api/actions/1/decision", json={"approve": True, "reason": "x"}, headers=h(ING)).status_code == 401
    assert client.get("/api/whoami", headers=h(LUIS)).json() == {"analyst": "luis"}
    monkeypatch.delenv("SENTINELSOC_INGEST_TOKEN")
    assert client.post("/api/ingest", json={"source": "nginx", "lines": []}, headers=h(ING)).status_code == 503


def test_end_to_end_bruteforce_with_human_approval(client):
    load_lab(client)
    alerts = client.get("/api/alerts").json()
    crit = [a for a in alerts if a["level"] == "critical"]
    assert len(crit) == 1 and len(alerts) == 7
    d = client.get(f"/api/alerts/{crit[0]['id']}").json()
    assert len(d["events"]) == 41 and d["entities"]["user.name"] == ["deploy"]
    st = {(a["action"], a["target"]): a["status"] for a in d["actions"]}
    assert st[("enrich_ip", "203.0.113.66")] == "executed" and st[("create_ticket", None)] == "executed"
    assert st[("block_ip", "203.0.113.66")] == "pending_approval"
    assert st[("disable_user", "deploy")] == "pending_approval"
    enrich = next(a for a in d["actions"] if a["action"] == "enrich_ip")
    assert enrich["result"]["threat_intel"].startswith("lista-sintetica") and "deploy" in enrich["result"]["users_tried"]

    summary = client.get("/api/summary").json()
    assert summary["blocked_ips"] == []  # nada se bloqueó sin una persona
    block = next(a for a in d["actions"] if a["action"] == "block_ip")
    r = client.post(f"/api/actions/{block['id']}/decision", json={"approve": True, "reason": "IP de la fuerza bruta"}, headers=h(ANA))
    assert r.status_code == 200 and r.json()["status"] == "executed" and r.json()["decided_by"] == "ana"
    assert [b["ip"] for b in client.get("/api/summary").json()["blocked_ips"]] == ["203.0.113.66"]
    again = client.post(f"/api/actions/{block['id']}/decision", json={"approve": True, "reason": "otra vez"}, headers=h(ANA))
    assert again.status_code == 409  # una acción se decide una sola vez

    dis = next(a for a in d["actions"] if a["action"] == "disable_user")
    r = client.post(f"/api/actions/{dis['id']}/decision", json={"approve": False, "reason": "primero hablar con el dueño"}, headers=h(LUIS))
    assert r.json()["status"] == "rejected"
    assert client.get("/api/summary").json()["disabled_users"] == []

    r = client.post(f"/api/actions/{block['id']}/revert", json={"reason": "falsa alarma"}, headers=h(ANA))
    assert r.json()["status"] == "reverted" and client.get("/api/summary").json()["blocked_ips"] == []

    kinds = [x["kind"] for x in client.get(f"/api/alerts/{crit[0]['id']}").json()["audit"]]
    for k in ("alert_created", "action_proposed", "action_executed", "action_approved", "action_rejected", "action_reverted"):
        assert k in kinds
    merged = client.get("/api/alerts?status=merged").json()
    assert [m["rule"] for m in merged] == [] or all(m["parent_id"] == crit[0]["id"] for m in merged)


def test_streaming_in_small_batches_gives_same_alerts(client):
    load_lab(client, batch=37)
    alerts = client.get("/api/alerts").json()
    assert sorted((a["rule"], a["level"]) for a in alerts) == sorted([
        ("web_scanner_ua", "medium"), ("web_scanner_ua", "medium"), ("web_sensitive_files", "medium"),
        ("web_sqli", "high"), ("web_path_traversal", "high"), ("ssh_bruteforce_then_success", "critical"),
        ("sudo_root_shell", "high")])
    merged = client.get("/api/alerts?status=merged").json()
    crit = next(a for a in alerts if a["level"] == "critical")
    assert merged and all(m["rule"] == "ssh_bruteforce" and m["parent_id"] == crit["id"] for m in merged)
    again = client.post("/api/ingest", json={"source": "linux_auth", "lines": [l for l, _ in generate()["linux_auth"]],
                                             "year": 2026}, headers=h(ING)).json()
    assert again["new_events"] == 0  # reenviar el mismo log no duplica nada


def test_guardrail_and_four_eyes(client, monkeypatch):
    load_lab(client)
    crit = next(a for a in client.get("/api/alerts").json() if a["level"] == "critical")
    r = client.post(f"/api/alerts/{crit['id']}/actions", json={"action": "block_ip", "target": "10.0.4.21"}, headers=h(ANA))
    assert r.status_code == 201 and r.json()["status"] == "blocked_by_guardrail"
    r = client.post(f"/api/alerts/{crit['id']}/actions", json={"action": "disable_user", "target": "deploy"}, headers=h(ANA))
    assert r.status_code == 409 and "pendiente igual" in r.json()["detail"]  # el playbook ya lo propuso
    act = next(a for a in client.get("/api/actions?status=pending_approval").json()
               if a["action"] == "disable_user" and a["target"] == "deploy")
    client.post(f"/api/actions/{act['id']}/decision", json={"approve": False, "reason": "lo propongo yo"}, headers=h(LUIS))
    r = client.post(f"/api/alerts/{crit['id']}/actions", json={"action": "disable_user", "target": "deploy"}, headers=h(ANA))
    act = r.json()
    assert act["status"] == "pending_approval" and act["proposed_by"] == "ana"
    from sentinelsoc_api.main import create_app  # noqa: F401
    monkeypatch.setenv("SENTINELSOC_FOUR_EYES", "1")
    c2 = TestClient(create_app(str(client.app.state.Session.kw["bind"].url)))
    r = c2.post(f"/api/actions/{act['id']}/decision", json={"approve": True, "reason": "yo mismo"}, headers=h(ANA))
    assert r.status_code == 409 and "cuatro ojos" in r.json()["detail"]
    r = c2.post(f"/api/actions/{act['id']}/decision", json={"approve": True, "reason": "revisado"}, headers=h(LUIS))
    assert r.json()["status"] == "executed"


def test_assistant_investigation_is_logged_and_only_proposes(client):
    load_lab(client)
    crit = next(a for a in client.get("/api/alerts").json() if a["level"] == "critical")
    before = len(client.get(f"/api/alerts/{crit['id']}").json()["actions"])
    r = client.post(f"/api/alerts/{crit['id']}/investigate", headers=h(LUIS))
    assert r.status_code == 201
    inv = r.json()
    assert inv["provider"] == "local" and inv["rejected"] == [] and inv["requested_by"] == "luis"
    assert len(inv["prompt_sha256"]) == 64 and inv["evidence_count"] >= 41
    d = client.get(f"/api/alerts/{crit['id']}").json()
    new = d["actions"][before:]
    # el playbook ya había propuesto bloquear la IP y deshabilitar la cuenta: el asistente no duplica nada
    assert new == []
    assert "action_skipped_duplicate" in [x["kind"] for x in d["audit"]]
    pend = client.get("/api/actions?status=pending_approval").json()
    pairs = [(p["action"], p["target"]) for p in pend]
    assert len(pairs) == len(set(pairs))  # la cola no tiene repetidos
    for p in pend:  # se rechaza todo para ver al asistente proponer por su cuenta
        client.post(f"/api/actions/{p['id']}/decision", json={"approve": False, "reason": "prueba"}, headers=h(ANA))
    client.post(f"/api/alerts/{crit['id']}/investigate", headers=h(LUIS))
    d = client.get(f"/api/alerts/{crit['id']}").json()
    new = [a for a in d["actions"] if a["proposed_by"].startswith("asistente")]
    assert {(a["action"], a["target"]) for a in new} == {("block_ip", "203.0.113.66"), ("disable_user", "deploy")}
    assert new and all(a["status"] == "pending_approval" and a["proposed_by"] == "asistente (pedido por luis)" for a in new)
    kinds = [x["kind"] for x in d["audit"]]
    assert "assistant_requested" in kinds and "assistant_answered" in kinds
    assert client.get("/api/summary").json()["blocked_ips"] == []
    assert client.post(f"/api/alerts/{crit['id']}/investigate").status_code == 401


def test_summary_attack_matrix(client):
    load_lab(client)
    s = client.get("/api/summary").json()
    tactics = [m["tactic"] for m in s["attack_matrix"]]
    assert tactics == ["reconnaissance", "initial_access", "privilege_escalation", "credential_access", "discovery"]
    assert s["events"] == 1418 and s["pending_approvals"] == 2  # bloquear la IP y deshabilitar deploy, sin repetidos

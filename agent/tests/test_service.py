import time

import pytest
from fastapi.testclient import TestClient

from quantumguard_agent.investigate import Agent, Status, Store
from test_investigate import fake_tests

TOKEN = "t" * 32
H = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def client(tmp_path, ledger):
    store = Store(tmp_path / "data")
    from quantumguard_agent.service import create_app
    app = create_app(store, Agent(store, fake_tests()), TOKEN, [ledger.parent])
    with TestClient(app) as c:
        c.ledger = ledger
        yield c


def wait(c, inv_id):
    for _ in range(300):
        s = c.get(f"/investigations/{inv_id}", headers=H).json()
        if s["status"] != "RUNNING":
            return s
        time.sleep(0.1)
    raise AssertionError("investigation did not finish")


def test_every_endpoint_needs_the_service_token(client):
    assert client.get("/healthz").status_code == 200
    for method, path in (("get", "/investigations"), ("post", "/investigations"), ("get", "/investigations/INV-1"),
                         ("post", "/investigations/INV-1/decision"), ("get", "/investigations/INV-1/patch")):
        assert getattr(client, method)(path).status_code == 401
        assert getattr(client, method)(path, headers={"Authorization": "Bearer " + "x" * 32}).status_code == 401


def test_full_flow_over_http(client):
    r = client.post("/investigations", headers=H, json={"source": str(client.ledger), "requested_by": "alice"})
    assert r.status_code == 202
    inv_id = r.json()["id"]
    state = wait(client, inv_id)
    assert state["status"] == "AWAITING_APPROVAL"
    assert client.get(f"/investigations/{inv_id}/patch", headers=H).status_code == 409   # not before approval
    assert "# Migration investigation" in client.get(f"/investigations/{inv_id}/report", headers=H).text
    assert client.post(f"/investigations/{inv_id}/decision", headers=H,
                       json={"approve": True, "actor": "alice"}).status_code == 409        # four-eyes
    ok = client.post(f"/investigations/{inv_id}/decision", headers=H, json={"approve": True, "actor": "bob"})
    assert ok.status_code == 200 and ok.json()["status"] == "APPROVED"
    assert client.get(f"/investigations/{inv_id}/patch", headers=H).text.startswith("From ")
    audit = client.get(f"/investigations/{inv_id}/audit", headers=H).json()
    assert audit["intact"] and audit["events"][-1]["actor"] == "bob"


@pytest.mark.parametrize("source", ["/etc", "/", "../../etc"])
def test_sources_outside_the_allowed_roots_are_refused(client, source):
    assert client.post("/investigations", headers=H, json={"source": source, "requested_by": "a"}).status_code == 400


def test_symlink_escaping_the_allowed_root_is_refused(client):
    link = client.ledger.parent / "escape"
    link.symlink_to("/etc")
    assert client.post("/investigations", headers=H, json={"source": str(link), "requested_by": "a"}).status_code == 400


def test_actor_names_are_validated(client):
    r = client.post("/investigations", headers=H, json={"source": str(client.ledger), "requested_by": "a\nb"})
    assert r.status_code == 422


def test_interrupted_investigations_are_marked_failed_on_restart(tmp_path, ledger):
    store = Store(tmp_path / "data")
    agent = Agent(store, fake_tests())
    inv = agent.create(ledger, "alice")                      # never run: as if the process died
    from quantumguard_agent.service import create_app
    create_app(store, agent, TOKEN, [ledger.parent])
    assert store.load(inv.id).status == Status.FAILED


def test_short_tokens_are_refused(tmp_path):
    from quantumguard_agent.service import create_app
    with pytest.raises(ValueError):
        create_app(Store(tmp_path), Agent(Store(tmp_path)), "short", [tmp_path])

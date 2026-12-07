"""Dashboard API tests for the evidence ledger (keys and chain redirected to a temp dir)."""

import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "web_ui"))

import app as web_app  # noqa: E402
import ledger  # noqa: E402

PASS = "dashboard-test-pass"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.delenv(ledger.PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(web_app, "LEDGER_PRIVATE", str(tmp_path / "keys" / "priv.pem"))
    monkeypatch.setattr(web_app, "LEDGER_PUBLIC", str(tmp_path / "keys" / "pub.pem"))
    monkeypatch.setattr(web_app, "LEDGER_CHAIN", str(tmp_path / "ledger" / "chain.jsonl"))
    monkeypatch.setattr(web_app, "REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setitem(web_app.signing, "key", None)
    c = web_app.app.test_client()
    yield c
    monkeypatch.undo()
    web_app.signing["key"] = None
    c.post("/api/ingest", json={})          # leave a clean, unsealed forensics.db behind


def post(c, path, **body):
    return c.post(path, json=body)


def test_ledger_workflow_through_the_dashboard(client):
    s = client.get("/api/ledger/status").get_json()
    assert (s["key_exists"], s["unlocked"], s["chain_length"]) == (False, False, 0)

    # create key -> unlocked; every ingest is now sealed automatically
    r = post(client, "/api/ledger/keygen", passphrase=PASS)
    assert r.status_code == 200 and len(r.get_json()["fingerprint"]) == 64
    assert post(client, "/api/ingest").get_json()["sealed_block"] == 0
    assert post(client, "/api/ingest").get_json()["sealed_block"] == 1

    s = client.get("/api/ledger/status").get_json()
    assert (s["chain_length"], s["sealed_block"], s["unlocked"]) == (2, 1, True)
    assert all(b["problems"] == [] for b in s["blocks"])
    assert s["blocks"][1]["prev_hash"] == s["blocks"][0]["block_hash"]

    v = post(client, "/api/ledger/verify").get_json()
    assert v["ok"] and v["block_index"] == 1

    # Merkle proof with the full path up to the signed root
    p = client.get("/api/ledger/proof?type=packet&id=5").get_json()
    assert p["included"] and p["path"][-1] == p["root"]
    assert len(p["path"]) == len(p["proof"]) + 1

    # deleting a block breaks the chain; restore fixes it
    assert post(client, "/api/ledger/tamper-chain").status_code == 200
    v = post(client, "/api/ledger/verify").get_json()
    assert not v["ok"] and v["chain_errors"]
    assert any(v["block_problems"])
    assert post(client, "/api/ledger/restore-chain").status_code == 200
    assert post(client, "/api/ledger/verify").get_json()["ok"]

    # the existing tamper button: the Merkle tree names exactly the edited rows
    t = post(client, "/api/tamper").get_json()
    v = post(client, "/api/ledger/verify").get_json()
    expected = [{"type": "packet", "id": i} for i in t["packets_modified"]] + \
               [{"type": "finding", "id": t["finding_modified"]}]
    assert v["modified"] == expected
    bad = client.get(f"/api/ledger/proof?type=packet&id={t['packets_modified'][0]}").get_json()
    assert not bad["included"]


def test_locked_key_cannot_seal_and_wrong_passphrase_is_rejected(client):
    post(client, "/api/ledger/keygen", passphrase=PASS)
    post(client, "/api/ledger/lock")
    assert post(client, "/api/ledger/seal").status_code == 403
    assert post(client, "/api/ingest").get_json()["sealed_block"] is None
    assert post(client, "/api/ledger/unlock", passphrase="wrong").status_code == 403
    assert post(client, "/api/ledger/unlock", passphrase=PASS).status_code == 200
    assert post(client, "/api/ledger/seal").get_json()["block"]["index"] == 0


def test_tamper_chain_needs_two_blocks(client):
    post(client, "/api/ledger/keygen", passphrase=PASS)
    post(client, "/api/ingest")
    assert post(client, "/api/ledger/tamper-chain").status_code == 400

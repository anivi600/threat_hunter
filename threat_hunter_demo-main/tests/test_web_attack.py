"""Dashboard API tests for the ATT&CK section (reports, keys and chain redirected to a temp dir)."""

import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "web_ui"))

import app as web_app  # noqa: E402
import attack_mapper  # noqa: E402
import ledger  # noqa: E402

PASS = "attack-test-pass"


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
    c.post("/api/ingest", json={})          # leave a clean, unsealed forensics.db (+ reports) behind


def post(c, path, **body):
    return c.post(path, json=body)


def test_attack_overview_shows_matrix_timeline_and_layer(client):
    post(client, "/api/ingest")
    a = client.get("/api/attack").get_json()
    assert [t["technique_id"] for t in a["techniques"]] == ["T1110.001", "T1046", "T1602.001"]
    assert len(a["matrix"]) == 14
    assert [e["start"] for e in a["events"]] == sorted(e["start"] for e in a["events"])
    assert all(e["ticks"] for e in a["events"])
    assert a["kill_chain"][0]["target"] == "192.168.1.100"
    assert a["layer"]["domain"] == "enterprise-attack"
    # without a key the reports exist but are not signed
    assert a["report"]["sealed"] is False and not a["report"]["ok"]
    assert {f["status"] for f in a["report"]["files"]} == {"unsealed"}


def test_layer_download_is_a_navigator_json_attachment(client):
    post(client, "/api/ingest")
    r = client.get("/api/attack/download/layer")
    assert r.status_code == 200
    assert "attachment" in r.headers["Content-Disposition"]
    assert attack_mapper.LAYER_FILE in r.headers["Content-Disposition"]
    layer = json.loads(r.data)
    assert layer["versions"]["layer"] == "4.5"
    assert client.get("/api/attack/download/report").status_code == 200
    assert client.get("/api/attack/download/nope").status_code == 404


def test_download_regenerates_missing_files(client, tmp_path):
    post(client, "/api/ingest")
    os.remove(os.path.join(web_app.REPORT_DIR, attack_mapper.LAYER_FILE))
    assert client.get("/api/attack/download/layer").status_code == 200


def test_signed_report_tamper_and_regenerate(client):
    post(client, "/api/ledger/keygen", passphrase=PASS)
    assert post(client, "/api/ingest").get_json()["sealed_block"] == 0

    status = client.get("/api/ledger/status").get_json()
    assert set(status["blocks"][0]["attachments"]) == {attack_mapper.LAYER_FILE,
                                                       attack_mapper.REPORT_FILE}

    v = post(client, "/api/attack/verify").get_json()
    assert v["ok"] and v["sealed"] and v["block_valid"] and v["block_index"] == 0

    t = post(client, "/api/attack/tamper").get_json()
    assert t["technique"] == "T1110.001" and (t["old_score"], t["new_score"]) == (3, 1)
    v = post(client, "/api/attack/verify").get_json()
    files = {f["file"]: f for f in v["files"]}
    assert not v["ok"]
    assert files[attack_mapper.LAYER_FILE]["status"] == "modified"
    assert files[attack_mapper.REPORT_FILE]["status"] == "ok"

    r = post(client, "/api/attack/regenerate").get_json()
    assert r["report"]["ok"]
    assert post(client, "/api/attack/verify").get_json()["ok"]

    # the ledger's own check still passes: the report lives outside the database
    assert post(client, "/api/ledger/verify").get_json()["ok"]


def test_evidence_tamper_shows_report_no_longer_matches_evidence(client):
    post(client, "/api/ledger/keygen", passphrase=PASS)
    post(client, "/api/ingest")
    post(client, "/api/tamper")                   # downgrades finding 1 in the database
    a = client.get("/api/attack").get_json()
    assert any(e["severity"] == "LOW" for e in a["events"])
    v = post(client, "/api/attack/verify").get_json()
    assert all(f["status"] == "ok" for f in v["files"])           # signed files untouched
    assert not all(f["consistent"] for f in v["files"])           # evidence disagrees now


def test_manual_seal_also_signs_reports(client):
    post(client, "/api/ingest")                   # no key yet: unsealed
    post(client, "/api/ledger/keygen", passphrase=PASS)
    block = post(client, "/api/ledger/seal").get_json()["block"]
    assert attack_mapper.LAYER_FILE in block["attachments"]
    assert post(client, "/api/attack/verify").get_json()["ok"]


def test_tamper_without_detections_is_rejected(client, monkeypatch):
    post(client, "/api/ingest")
    path = os.path.join(web_app.REPORT_DIR, attack_mapper.LAYER_FILE)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"techniques": []}, f)
    assert post(client, "/api/attack/tamper").status_code == 400

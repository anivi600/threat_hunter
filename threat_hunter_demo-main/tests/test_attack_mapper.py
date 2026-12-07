"""Tests for the MITRE ATT&CK mapping, timeline, Navigator layer and signed report."""

import json
import os
import sqlite3
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

import attack_mapper as am  # noqa: E402
import ledger  # noqa: E402
import threat_hunter_demo as th  # noqa: E402


@pytest.fixture
def db():
    conn = th.build_database(th.generate_traffic(), ":memory:")
    th.sign_everything(conn, th.detect_attacks(conn))
    yield conn
    conn.close()


def by_attack(events):
    return {e["attack"]: e for e in events}


def test_every_rule_maps_to_the_right_technique_and_tactic(db):
    events, unmapped = am.map_findings(db)
    assert unmapped == []
    m = by_attack(events)
    assert (m["Port Scan"]["technique_id"], m["Port Scan"]["tactic"]) == ("T1046", "discovery")
    assert (m["SSH Brute-force"]["technique_id"], m["SSH Brute-force"]["tactic"]) == \
        ("T1110.001", "credential-access")
    assert m["SSH Brute-force"]["parent_id"] == "T1110"
    assert (m["SNMP Enumeration"]["technique_id"], m["SNMP Enumeration"]["tactic"]) == \
        ("T1602.001", "collection")
    for e in events:
        assert e["why"] and e["url"].startswith("https://attack.mitre.org/techniques/")
    assert m["SSH Brute-force"]["url"].endswith("/T1110/001/")


def test_all_referenced_tactics_and_parents_exist():
    for rule in am.RULE_MAP.values():
        tech = am.TECHNIQUES[rule["technique"]]
        assert tech["tactic"] in am.TACTIC_ORDER
        assert tech["parent"] is None or tech["parent"] in am.TECHNIQUES
    assert len(am.TACTICS) == 14 and am.TACTICS[0][1] == "reconnaissance" \
        and am.TACTICS[-1][1] == "impact"


def test_timeline_window_matches_exactly_the_rule_packets(db):
    events, _ = am.map_findings(db)
    m = by_attack(events)
    ssh = m["SSH Brute-force"]
    rows = db.execute("SELECT MIN(ts), MAX(ts), COUNT(*) FROM packets WHERE src=? AND dst=? "
                      "AND dport=22 AND flags='SYN'", (ssh["attacker"], ssh["target"])).fetchone()
    assert (ssh["start"], ssh["end"], ssh["packets"]) == rows
    assert ssh["packets"] == 40 and m["Port Scan"]["packets"] == 59 \
        and m["SNMP Enumeration"]["packets"] == 25
    t0 = db.execute("SELECT MIN(ts) FROM packets").fetchone()[0]
    assert ssh["start_offset"] == round(ssh["start"] - t0, 3)
    assert len(ssh["ticks"]) == 40 and ssh["ticks"] == sorted(ssh["ticks"])


def test_timeline_is_chronological_and_kill_chain_order_is_judged(db):
    events, _ = am.map_findings(db)
    starts = [e["start"] for e in events]
    assert starts == sorted(starts)
    # simulated traffic: brute force (credential access) happens before the scan (discovery)
    [kc] = am.kill_chain(events)
    assert kc["target"] == "192.168.1.100"
    assert [s["tactic"] for s in kc["steps"]] == ["Credential Access", "Discovery", "Collection"]
    assert kc["in_order"] is False and len(kc["attackers"]) == 3


def test_kill_chain_scan_then_brute_force_is_in_order():
    def ev(tactic, tid, t):
        p = am.TACTIC_PHASE[tactic]
        return {"target": "h", "attacker": "a", "tactic_name": am.TACTIC_NAME[tactic],
                "technique_id": tid, "start_offset": t, "phase": p, "phase_name": am.PHASES[p]}
    # scan, then brute force, then collection: the methodical order, even though
    # ATT&CK lists Credential Access before Discovery in the matrix
    events = [ev("discovery", "T1046", 0), ev("credential-access", "T1110.001", 5),
              ev("collection", "T1602.001", 9)]
    kc = am.kill_chain(events)[0]
    assert kc["in_order"] is True
    assert [s["phase"] for s in kc["steps"]] == ["Reconnaissance", "Gain access", "Act on objectives"]
    events[0], events[1] = events[1], events[0]          # brute force before the scan
    assert am.kill_chain(events)[0]["in_order"] is False


def test_every_tactic_has_a_phase():
    assert set(am.TACTIC_PHASE) == set(am.TACTIC_ORDER)


def test_matrix_has_14_tactics_with_techniques_in_the_right_columns(db):
    a = am.analyze_db(db)
    cols = {c["short"]: [t["technique_id"] for t in c["techniques"]] for c in a["matrix"]}
    assert len(cols) == 14
    assert cols["discovery"] == ["T1046"]
    assert cols["credential-access"] == ["T1110.001"]
    assert cols["collection"] == ["T1602.001"]
    assert sum(len(v) for v in cols.values()) == 3


def test_navigator_layer_format(db):
    layer = am.analyze_db(db)["layer"]
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"] == {"attack": am.ATTACK_VERSION, "navigator": am.NAVIGATOR_VERSION,
                                 "layer": "4.5"}
    techs = {t["techniqueID"]: t for t in layer["techniques"]}
    assert techs["T1110.001"]["score"] == 3 and techs["T1110.001"]["tactic"] == "credential-access"
    assert techs["T1046"]["score"] == 2 and techs["T1602.001"]["score"] == 2
    # parents are present (unscored) and expanded so the sub-technique is visible
    assert techs["T1110"]["showSubtechniques"] is True and "score" not in techs["T1110"]
    assert techs["T1602"]["showSubtechniques"] is True
    for t in layer["techniques"]:
        assert set(t) >= {"techniqueID", "tactic", "enabled", "metadata", "comment"}
    assert layer["gradient"]["minValue"] == 1 and layer["gradient"]["maxValue"] == 3
    json.dumps(layer)                                   # serialisable


def test_downgraded_severity_lowers_the_layer_score(db):
    db.execute("UPDATE findings SET severity='LOW' WHERE attack='SSH Brute-force'")
    techs = {t["techniqueID"]: t for t in am.analyze_db(db)["layer"]["techniques"]}
    assert techs["T1110.001"]["score"] == 1


def test_unknown_rule_is_reported_as_unmapped(db):
    db.execute("INSERT INTO findings(attack,attacker,target,detail,severity) "
               "VALUES ('Weird Thing','1.1.1.1','2.2.2.2','x','LOW')")
    events, unmapped = am.map_findings(db)
    assert len(events) == 3
    assert [u["attack"] for u in unmapped] == ["Weird Thing"]


def test_empty_capture():
    conn = th.build_database([], ":memory:")
    a = am.analyze_db(conn)
    assert a["events"] == [] and a["kill_chain"] == []
    assert a["layer"]["techniques"] == []
    assert len(am.report_documents(conn)) == 2


def test_report_bytes_are_deterministic(db, tmp_path):
    first = am.report_documents(db)
    assert first == am.report_documents(db)
    h1 = am.write_reports(db, str(tmp_path))
    h2 = am.write_reports(db, str(tmp_path))
    assert h1 == h2 == {n: am.sha256_hex(b) for n, b in first.items()}
    assert set(h1) == {am.REPORT_FILE, am.LAYER_FILE}


def test_verify_reports_ok_modified_missing_unsealed(db, tmp_path):
    out = str(tmp_path)
    hashes = am.write_reports(db, out)
    r = am.verify_reports(db, hashes, out)
    assert r["ok"] and all(f["status"] == "ok" and f["consistent"] for f in r["files"])

    # edit one byte-level detail of the layer: its hash no longer matches the signed one
    path = os.path.join(out, am.LAYER_FILE)
    layer = json.load(open(path, encoding="utf-8"))
    layer["techniques"][0]["score"] = 1
    with open(path, "w", encoding="utf-8") as f:
        json.dump(layer, f)
    r = am.verify_reports(db, hashes, out)
    status = {f["file"]: f for f in r["files"]}
    assert not r["ok"]
    assert status[am.LAYER_FILE]["status"] == "modified"
    assert status[am.LAYER_FILE]["consistent"] is False
    assert status[am.REPORT_FILE]["status"] == "ok"

    os.remove(os.path.join(out, am.REPORT_FILE))
    status = {f["file"]: f["status"] for f in am.verify_reports(db, hashes, out)["files"]}
    assert status[am.REPORT_FILE] == "missing"

    am.write_reports(db, out)                      # regenerating restores identical bytes
    assert am.verify_reports(db, hashes, out)["ok"]
    assert not am.verify_reports(db, None, out)["ok"]       # never signed


def test_report_stays_signed_but_no_longer_matches_tampered_evidence(db, tmp_path):
    out = str(tmp_path)
    hashes = am.write_reports(db, out)
    db.execute("UPDATE findings SET severity='LOW' WHERE id=1")
    r = am.verify_reports(db, hashes, out)
    assert all(f["status"] == "ok" for f in r["files"])          # file itself untouched
    assert not all(f["consistent"] for f in r["files"])          # but evidence changed


def test_report_hashes_are_covered_by_the_ed25519_signature(db, tmp_path):
    out, chain = str(tmp_path / "reports"), str(tmp_path / "chain.jsonl")
    key = ledger.Ed25519PrivateKey.generate()
    hashes = am.write_reports(db, out)
    block = ledger.seal(db, key, chain, attachments=hashes)
    assert block["attachments"] == dict(sorted(hashes.items()))
    blocks = ledger.read_chain(chain)
    assert ledger.block_problems(blocks, key.public_key()) == [[]]

    # forging the signed hash (to match an edited file) breaks the block signature
    blocks[0]["attachments"][am.LAYER_FILE] = "0" * 64
    assert ledger.block_problems(blocks, key.public_key())[0]


def test_cli_writes_reports_and_verifies(tmp_path, monkeypatch, capsys):
    dbp, out = str(tmp_path / "f.db"), str(tmp_path / "reports")
    conn = th.build_database(th.generate_traffic(), dbp)
    th.sign_everything(conn, th.detect_attacks(conn))
    conn.close()
    assert am.cli(["--db", dbp, "--out", out]) == 0
    text = capsys.readouterr().out
    assert "T1110.001" in text and "Kill chain against 192.168.1.100" in text
    assert os.path.exists(os.path.join(out, am.LAYER_FILE))

    # --verify against a sealed block in a temp ledger
    key = ledger.Ed25519PrivateKey.generate()
    chain, pub = str(tmp_path / "chain.jsonl"), str(tmp_path / "pub.pem")
    with open(pub, "wb") as f:
        f.write(key.public_key().public_bytes(ledger.serialization.Encoding.PEM,
                                              ledger.serialization.PublicFormat.SubjectPublicKeyInfo))
    conn = sqlite3.connect(dbp)
    ledger.seal(conn, key, chain, attachments=am.write_reports(conn, out))
    conn.close()
    monkeypatch.setattr(ledger, "CHAIN_FILE", chain)
    monkeypatch.setattr(ledger, "PUBLIC_KEY_FILE", pub)
    monkeypatch.setattr(ledger.read_chain, "__defaults__", (chain,))
    monkeypatch.setattr(ledger.load_public_key, "__defaults__", (pub,))
    assert am.cli(["--db", dbp, "--out", out, "--verify"]) == 0
    with open(os.path.join(out, am.LAYER_FILE), "a", encoding="utf-8") as f:
        f.write(" ")
    assert am.cli(["--db", dbp, "--out", out, "--verify"]) == 1
    assert "MODIFIED" in capsys.readouterr().out

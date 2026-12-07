"""Tests for Feature 1: Merkle tree + Ed25519 + hash-chained evidence ledger."""

import hashlib
import json
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ledger  # noqa: E402
import threat_hunter_demo as pipeline  # noqa: E402

PASS = b"correct horse battery staple"


@pytest.fixture
def env(tmp_path):
    """A signed evidence DB plus a keypair and an empty chain, all in tmp_path."""
    db_path = str(tmp_path / "forensics.db")
    db = pipeline.build_database(pipeline.generate_traffic(), db_path)
    pipeline.sign_everything(db, pipeline.detect_attacks(db))
    priv, pub = str(tmp_path / "priv.pem"), str(tmp_path / "pub.pem")
    ledger.generate_keypair(PASS, priv, pub)
    ctx = {"db": db, "db_path": db_path, "priv": priv, "pub": pub,
           "chain": str(tmp_path / "chain.jsonl"),
           "key": ledger.load_private_key(PASS, priv),
           "pubkey": ledger.load_public_key(pub)}
    yield ctx
    db.close()


def seal(ctx):
    return ledger.seal(ctx["db"], ctx["key"], ctx["chain"])


def verify(ctx, pubkey=None):
    return ledger.verify_database(ctx["db"], ledger.read_chain(ctx["chain"]),
                                  pubkey or ctx["pubkey"])


def rewrite_chain(ctx, blocks):
    with open(ctx["chain"], "w", encoding="utf-8") as f:
        f.writelines(json.dumps(b) + "\n" for b in blocks)


# --- Merkle tree -------------------------------------------------------------
@pytest.mark.parametrize("n", range(1, 10))
def test_every_inclusion_proof_verifies(n):
    hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(n)]
    root = ledger.merkle_root(hashes)
    for i, h in enumerate(hashes):
        proof = ledger.merkle_proof(hashes, i)
        assert ledger.verify_proof(h, proof, root)
        assert not ledger.verify_proof(hashlib.sha256(b"forged").hexdigest(), proof, root)


def test_odd_leaf_is_not_duplicated():
    """[a,b,c] and [a,b,c,c] must have different roots (CVE-2012-2459)."""
    a, b, c = (hashlib.sha256(x).hexdigest() for x in (b"a", b"b", b"c"))
    assert ledger.merkle_root([a, b, c]) != ledger.merkle_root([a, b, c, c])


def test_leaf_order_matters():
    a, b = (hashlib.sha256(x).hexdigest() for x in (b"a", b"b"))
    assert ledger.merkle_root([a, b]) != ledger.merkle_root([b, a])


# --- Seal and verify ---------------------------------------------------------
def test_seal_then_verify_passes_and_hmac_still_works(env):
    block = seal(env)
    assert block["record_count"] == 304 + 3
    report = verify(env)
    assert report.ok, ledger.format_report(report)
    assert pipeline.verify_integrity(env["db"]) == []          # HMAC layer untouched
    stored = env["db"].execute("SELECT record_hash FROM packets WHERE id=1").fetchone()[0]
    assert stored == block["records"][0][2]


def test_modified_sqlite_row_is_named(env):
    seal(env)
    env["db"].execute("UPDATE packets SET size=1 WHERE id=5")
    env["db"].commit()
    report = verify(env)
    assert not report.ok
    assert report.modified == [("packet", 5)]
    assert report.chain_errors == []


def test_several_modified_rows_are_all_named(env):
    seal(env)
    env["db"].execute("UPDATE packets SET src='10.0.0.1' WHERE id IN (17, 250)")
    env["db"].execute("UPDATE findings SET severity='LOW' WHERE id=2")
    env["db"].commit()
    assert verify(env).modified == [("packet", 17), ("packet", 250), ("finding", 2)]


def test_rehashing_the_record_hash_column_does_not_hide_tampering(env):
    """An attacker who also updates `record_hash` still fails: the root is signed."""
    seal(env)
    env["db"].execute("UPDATE packets SET size=1 WHERE id=9")
    ledger.store_record_hashes(env["db"])
    assert verify(env).modified == [("packet", 9)]


def test_deleted_and_inserted_rows_are_named(env):
    seal(env)
    env["db"].execute("DELETE FROM packets WHERE id=7")
    env["db"].execute("INSERT INTO findings(attack,attacker,target,detail,severity) "
                      "VALUES ('Fake','1.2.3.4','5.6.7.8','x','LOW')")
    env["db"].execute("UPDATE packets SET dport=23 WHERE id=8")
    env["db"].commit()
    report = verify(env)
    assert report.deleted == [("packet", 7)]
    assert report.inserted == [("finding", 4)]
    assert report.modified == [("packet", 8)]


def test_inclusion_proof_for_a_record(env):
    seal(env)
    chain = ledger.read_chain(env["chain"])
    assert ledger.prove_record(env["db"], chain, "packet", 42)["included"]
    env["db"].execute("UPDATE packets SET size=999 WHERE id=42")
    assert not ledger.prove_record(env["db"], chain, "packet", 42)["included"]


# --- Hash chain --------------------------------------------------------------
def test_chain_links_blocks(env):
    blocks = [seal(env) for _ in range(3)]
    assert blocks[0]["prev_hash"] == ledger.GENESIS_HASH
    assert blocks[1]["prev_hash"] == blocks[0]["block_hash"]
    assert blocks[2]["prev_hash"] == blocks[1]["block_hash"]
    assert verify(env).ok


def test_deleting_a_middle_block_breaks_the_chain(env):
    for _ in range(3):
        seal(env)
    chain = ledger.read_chain(env["chain"])
    rewrite_chain(env, [chain[0], chain[2]])
    errors = ledger.verify_chain(ledger.read_chain(env["chain"]), env["pubkey"])
    assert any("chain broken" in e for e in errors)


def test_reordering_blocks_breaks_the_chain(env):
    for _ in range(3):
        seal(env)
    chain = ledger.read_chain(env["chain"])
    rewrite_chain(env, [chain[1], chain[0], chain[2]])
    assert ledger.verify_chain(ledger.read_chain(env["chain"]), env["pubkey"])


def test_truncating_the_chain_is_detected_via_the_database(env):
    seal(env)
    seal(env)                       # the DB now points at block 1
    rewrite_chain(env, ledger.read_chain(env["chain"])[:1])
    report = verify(env)
    assert not report.ok
    assert any("missing from the chain" in e for e in report.chain_errors)


def test_editing_a_signed_root_fails_the_signature(env):
    seal(env)
    chain = ledger.read_chain(env["chain"])
    chain[0]["merkle_root"] = "ab" * 32
    rewrite_chain(env, chain)
    errors = ledger.verify_chain(ledger.read_chain(env["chain"]), env["pubkey"])
    assert any("signature INVALID" in e for e in errors)


def test_editing_a_stored_record_hash_in_the_chain_is_detected(env):
    seal(env)
    chain = ledger.read_chain(env["chain"])
    chain[0]["records"][3][2] = "00" * 32
    rewrite_chain(env, chain)
    errors = ledger.verify_chain(ledger.read_chain(env["chain"]), env["pubkey"])
    assert any("do not match the signed Merkle root" in e for e in errors)


# --- Keys --------------------------------------------------------------------
def test_wrong_public_key_rejects_signatures(env, tmp_path):
    seal(env)
    other_pub = str(tmp_path / "other_pub.pem")
    ledger.generate_keypair(b"other", str(tmp_path / "other_priv.pem"), other_pub)
    report = verify(env, ledger.load_public_key(other_pub))
    assert any("signature INVALID" in e for e in report.chain_errors)


def test_wrong_passphrase_cannot_load_private_key(env):
    with pytest.raises(ledger.LedgerError, match="wrong passphrase"):
        ledger.load_private_key(b"not the passphrase", env["priv"])


def test_private_key_file_is_encrypted(env):
    with open(env["priv"], "rb") as f:
        assert b"ENCRYPTED PRIVATE KEY" in f.read()


def test_keygen_refuses_to_overwrite(env):
    with pytest.raises(ledger.LedgerError, match="already exists"):
        ledger.generate_keypair(PASS, env["priv"], env["pub"])


# --- CLI ---------------------------------------------------------------------
def test_cli_seal_verify_tamper(env, monkeypatch, capsys):
    monkeypatch.setenv(ledger.PASSPHRASE_ENV, PASS.decode())
    env["db"].close()
    opts = ["--db", env["db_path"], "--chain", env["chain"],
            "--private-key", env["priv"], "--public-key", env["pub"]]
    assert ledger.cli(["seal", *opts]) == 0
    assert ledger.cli(["verify", *opts]) == 0
    with sqlite3.connect(env["db_path"]) as db:
        db.execute("UPDATE packets SET size=1 WHERE id=5")
    capsys.readouterr()
    assert ledger.cli(["verify", *opts]) == 1
    assert "modified packet id=5" in capsys.readouterr().out
    assert ledger.cli(["proof", "--packet", "5", *opts]) == 1
    env["db"] = sqlite3.connect(env["db_path"])        # for the fixture teardown

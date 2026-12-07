"""
Flask Web Backend for Automated Network Threat Hunter & PCAP Forensic Analyzer
Runs in a separate folder without altering the detection pipeline itself.

Run:  python web_ui/app.py                  server only, open http://127.0.0.1:5050 yourself
      python web_ui/app.py --open browser   also open the console in the default browser
      In VS Code: Run and Debug -> "Threat Hunter: open in VS Code" / "... open in browser"
Env:  THREAT_HUNTER_DEBUG=1                 enable the Flask debugger (local use only)
"""

import argparse
import json
import os
import shutil
import socket
import sys
import sqlite3
import threading
import webbrowser

# Ensure parent directory is in python path to import threat_hunter_demo directly
PARENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)

from flask import Flask, jsonify, request, send_file, send_from_directory
from cryptography.exceptions import InvalidTag
from threat_hunter_demo import (
    generate_traffic, read_pcap, build_database, detect_attacks,
    sign_everything, verify_integrity, encrypt_export, decrypt_export,
    DB_FILE, EXPORT_FILE
)
import attack_mapper
import ledger
import live_capture
import live_traffic_generator

app = Flask(__name__, static_folder="static", static_url_path="")
DB_PATH = DB_FILE
EXPORT_PATH = EXPORT_FILE
TIMELINE_BUCKETS = 48
SOURCE_FILE = live_capture.SOURCE_FILE
write_source = live_capture.write_source


def read_source():
    """Describe what the current forensics.db was built from (simulated, PCAP or live)."""
    try:
        with open(SOURCE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"mode": "simulated", "label": "Simulated capture"}


def initialize_database():
    pkts = generate_traffic()
    db = build_database(pkts)
    findings = detect_attacks(db)
    sign_everything(db, findings)
    attack_mapper.write_reports(db, REPORT_DIR)
    db.close()


def get_db_connection():
    if not os.path.exists(DB_PATH):
        initialize_database()
    return sqlite3.connect(DB_PATH)


def int_arg(name, default, lo, hi):
    """Read an integer query parameter, clamped to [lo, hi]."""
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def export_info():
    exists = os.path.exists(EXPORT_PATH)
    return {
        "export_exists": exists,
        "export_size_bytes": os.path.getsize(EXPORT_PATH) if exists else 0,
        "export_modified": os.path.getmtime(EXPORT_PATH) if exists else None,
    }


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/status", methods=["GET"])
def get_status():
    db = get_db_connection()
    pkt_count = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    finding_count = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    host_count = db.execute(
        "SELECT COUNT(*) FROM (SELECT src AS ip FROM packets UNION SELECT dst FROM packets)"
    ).fetchone()[0]
    span = db.execute("SELECT MIN(ts), MAX(ts) FROM packets").fetchone()
    bad = verify_integrity(db)
    db.close()

    return jsonify({
        "initialized": True,
        "source": read_source(),
        "packet_count": pkt_count,
        "finding_count": finding_count,
        "host_count": host_count,
        "capture_start": span[0],
        "capture_end": span[1],
        "integrity_pass": len(bad) == 0,
        "tampered_count": len(bad),
        "db_modified": os.path.getmtime(DB_PATH),
        **export_info(),
    })


@app.route("/api/ingest", methods=["POST"])
def ingest_traffic():
    data = request.get_json(silent=True) or {}
    pcap_path = data.get("pcap_path")

    try:
        if pcap_path:
            if not os.path.isfile(pcap_path):
                return jsonify({"status": "error", "message": f"PCAP not found: {pcap_path}"}), 400
            pkts = read_pcap(pcap_path)
            source_name = f"PCAP: {os.path.basename(pcap_path)}"
        else:
            pkts = generate_traffic()
            source_name = "simulated capture"
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400

    db = build_database(pkts)
    findings = detect_attacks(db)
    sign_everything(db, findings)
    try:
        block = seal_if_unlocked(db)
    except ledger.LedgerError:
        block = None
    db.close()
    write_source({"mode": "pcap" if pcap_path else "simulated",
                  "label": source_name if pcap_path else "Simulated capture"})

    return jsonify({
        "status": "success",
        "message": f"Ingested {source_name}",
        "source": source_name,
        "packets_parsed": len(pkts),
        "findings_detected": len(findings),
        "sealed_block": block["index"] if block else None,
    })


@app.route("/api/packets", methods=["GET"])
def get_packets():
    page = int_arg("page", 1, 1, 1_000_000)
    limit = int_arg("limit", 25, 1, 500)
    search = request.args.get("search", "").strip()
    proto_filter = request.args.get("proto", "").strip()
    offset = (page - 1) * limit

    db = get_db_connection()
    query = "SELECT id, ts, src, dst, sport, dport, proto, flags, size, signature FROM packets WHERE 1=1"
    params = []

    if search:
        query += " AND (src LIKE ? OR dst LIKE ? OR CAST(dport AS TEXT) LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])

    if proto_filter:
        query += " AND proto = ?"
        params.append(proto_filter)

    total_matching = db.execute(f"SELECT COUNT(*) FROM ({query})", params).fetchone()[0]

    query += " ORDER BY id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    rows = db.execute(query, params).fetchall()
    db.close()

    keys = ("id", "ts", "src", "dst", "sport", "dport", "proto", "flags", "size", "signature")
    return jsonify({
        "page": page,
        "limit": limit,
        "total": total_matching,
        "packets": [dict(zip(keys, r)) for r in rows]
    })


@app.route("/api/findings", methods=["GET"])
def get_findings():
    db = get_db_connection()
    rows = db.execute(
        "SELECT f.id, f.attack, f.attacker, f.target, f.detail, f.severity, f.signature, "
        "       MIN(p.ts), MAX(p.ts), COUNT(p.id) "
        "FROM findings f LEFT JOIN packets p ON p.src = f.attacker AND p.dst = f.target "
        "GROUP BY f.id ORDER BY f.id ASC"
    ).fetchall()
    db.close()

    keys = ("id", "attack", "attacker", "target", "detail", "severity", "signature",
            "first_seen", "last_seen", "packet_count")
    return jsonify({"findings": [dict(zip(keys, r)) for r in rows]})


@app.route("/api/stats/summary", methods=["GET"])
def get_summary_stats():
    db = get_db_connection()

    top_sources = db.execute(
        "SELECT src, COUNT(*) c, SUM(size) FROM packets GROUP BY src ORDER BY c DESC LIMIT 6"
    ).fetchall()
    proto_dist = db.execute(
        "SELECT proto, COUNT(*) c FROM packets GROUP BY proto ORDER BY c DESC"
    ).fetchall()
    top_dports = db.execute(
        "SELECT dport, proto, COUNT(*) c FROM packets GROUP BY dport, proto ORDER BY c DESC LIMIT 6"
    ).fetchall()
    db.close()

    return jsonify({
        "top_sources": [{"ip": r[0], "count": r[1], "bytes": r[2]} for r in top_sources],
        "protocols": [{"proto": r[0], "count": r[1]} for r in proto_dist],
        "top_dports": [{"port": r[0], "proto": r[1], "count": r[2]} for r in top_dports]
    })


@app.route("/api/stats/timeline", methods=["GET"])
def get_timeline():
    """Packet counts per time bucket, split into flagged (attacker) and baseline traffic."""
    db = get_db_connection()
    t0, t1 = db.execute("SELECT MIN(ts), MAX(ts) FROM packets").fetchone()
    if t0 is None:
        db.close()
        return jsonify({"start": None, "end": None, "bucket_seconds": 0, "buckets": []})

    width = max((t1 - t0) / TIMELINE_BUCKETS, 1e-6)
    attackers = {r[0] for r in db.execute("SELECT DISTINCT attacker FROM findings")}
    buckets = [{"baseline": 0, "flagged": 0} for _ in range(TIMELINE_BUCKETS)]
    for ts, src in db.execute("SELECT ts, src FROM packets"):
        i = min(int((ts - t0) / width), TIMELINE_BUCKETS - 1)
        buckets[i]["flagged" if src in attackers else "baseline"] += 1
    db.close()

    return jsonify({"start": t0, "end": t1, "bucket_seconds": width, "buckets": buckets})


@app.route("/api/verify", methods=["POST"])
def verify():
    db = get_db_connection()
    bad = verify_integrity(db)
    db.close()

    return jsonify({
        "intact": len(bad) == 0,
        "tampered_count": len(bad),
        "tampered_records": [{"type": kind, "id": rid} for kind, rid in bad]
    })


@app.route("/api/tamper", methods=["POST"])
def simulate_tamper():
    """Simulates evidence tampering in the database for demonstration purposes."""
    db = get_db_connection()
    finding = db.execute("SELECT id, attacker FROM findings ORDER BY id LIMIT 1").fetchone()

    # Rewrite the source IP of 2 packets (preferably the attacker's) and downgrade 1 finding
    if finding:
        pkt_ids = [r[0] for r in db.execute(
            "SELECT id FROM packets WHERE src = ? ORDER BY id LIMIT 2", (finding[1],))]
    else:
        pkt_ids = []
    if not pkt_ids:
        pkt_ids = [r[0] for r in db.execute("SELECT id FROM packets ORDER BY id LIMIT 2")]

    db.executemany("UPDATE packets SET src='10.0.0.1' WHERE id=?", [(i,) for i in pkt_ids])
    if finding:
        db.execute("UPDATE findings SET severity='LOW' WHERE id=?", (finding[0],))
    db.commit()
    db.close()

    return jsonify({
        "status": "success",
        "packets_modified": pkt_ids,
        "finding_modified": finding[0] if finding else None,
        "message": f"Modified {len(pkt_ids)} packet record(s)"
                   f"{' and 1 finding' if finding else ''} without re-signing."
    })


@app.route("/api/export", methods=["POST"])
def export_evidence():
    db = get_db_connection()
    out_file, plain_n, enc_n = encrypt_export(db, EXPORT_PATH)
    db.close()

    return jsonify({
        "status": "success",
        "file": os.path.basename(out_file),
        "plaintext_bytes": plain_n,
        "encrypted_bytes": enc_n
    })


@app.route("/api/decrypt", methods=["GET", "POST"])
def decrypt_evidence():
    if not os.path.exists(EXPORT_PATH):
        return jsonify({"status": "error", "decrypted": False,
                        "message": "No encrypted export found. Generate one first."}), 404

    try:
        data = decrypt_export(EXPORT_PATH)
    except InvalidTag:
        return jsonify({"status": "error", "decrypted": False,
                        "message": "AES-GCM authentication failed: ciphertext was modified "
                                   "or the key is wrong."}), 400
    except (ValueError, OSError) as e:
        return jsonify({"status": "error", "decrypted": False,
                        "message": f"Export could not be read: {e}"}), 400

    keys = ("id", "attack", "attacker", "target", "detail", "severity", "signature")
    findings = [dict(zip(keys, f)) for f in data.get("findings", [])]
    return jsonify({
        "status": "success",
        "decrypted": True,
        "file": os.path.basename(EXPORT_PATH),
        "packet_count": data.get("packet_count", 0),
        "findings_count": len(findings),
        "findings": findings
    })


# ----------------------------------------------------------------------------
# EVIDENCE LEDGER  (Merkle tree + Ed25519 + hash chain, see ledger.py)
# ----------------------------------------------------------------------------
LEDGER_PRIVATE = ledger.PRIVATE_KEY_FILE
LEDGER_PUBLIC = ledger.PUBLIC_KEY_FILE
LEDGER_CHAIN = ledger.CHAIN_FILE
# The decrypted signing key lives only in this process's memory once unlocked.
signing = {"key": None}


def ledger_backup_path():
    return LEDGER_CHAIN + ".bak"


def signing_key():
    """The unlocked Ed25519 key, auto-unlocking from $THREAT_HUNTER_KEY_PASS if set."""
    if (signing["key"] is None and os.environ.get(ledger.PASSPHRASE_ENV)
            and os.path.exists(LEDGER_PRIVATE)):
        try:
            signing["key"] = ledger.load_private_key(
                os.environ[ledger.PASSPHRASE_ENV].encode(), LEDGER_PRIVATE)
        except ledger.LedgerError:
            pass
    return signing["key"]


def seal_if_unlocked(db):
    """Write the ATT&CK report files for a freshly ingested database, then seal
    the database (and the report hashes, as attachments) when the key is unlocked."""
    reports = attack_mapper.write_reports(db, REPORT_DIR)
    key = signing_key()
    return ledger.seal(db, key, LEDGER_CHAIN, attachments=reports) if key else None


def block_summary(b, problems):
    keys = ("index", "session_id", "created", "record_count", "merkle_root",
            "prev_hash", "block_hash", "signature", "signer", "attachments")
    return {**{k: b.get(k) for k in keys}, "problems": problems}


def ledger_error(e, code=400):
    return jsonify({"status": "error", "message": str(e)}), code


@app.route("/api/ledger/status", methods=["GET"])
def ledger_status():
    key_exists = os.path.exists(LEDGER_PRIVATE) and os.path.exists(LEDGER_PUBLIC)
    out = {"key_exists": key_exists, "unlocked": signing_key() is not None,
           "fingerprint": None, "chain_length": 0, "blocks": [], "sealed_block": None,
           "sealed_session": None, "backup_exists": os.path.exists(ledger_backup_path()),
           "chain_error": None}
    try:
        chain = ledger.read_chain(LEDGER_CHAIN)
    except ledger.LedgerError as e:
        out["chain_error"] = str(e)
        return jsonify(out)
    problems = [[] for _ in chain]
    if key_exists:
        try:
            pub = ledger.load_public_key(LEDGER_PUBLIC)
            out["fingerprint"] = ledger.key_fingerprint(pub)
            problems = ledger.block_problems(chain, pub)
        except (ledger.LedgerError, ValueError) as e:
            out["chain_error"] = str(e)
    db = get_db_connection()
    sealed = ledger.sealed_session(db)
    db.close()
    if sealed:
        out["sealed_session"] = sealed[0]
        out["sealed_block"] = next((pos for pos, b in enumerate(chain)
                                    if b.get("session_id") == sealed[0]), None)
    out["chain_length"] = len(chain)
    out["blocks"] = [block_summary(b, p) for b, p in zip(chain, problems)]
    return jsonify(out)


@app.route("/api/ledger/keygen", methods=["POST"])
def ledger_keygen():
    data = request.get_json(silent=True) or {}
    passphrase = str(data.get("passphrase") or "").encode()
    try:
        fp = ledger.generate_keypair(passphrase, LEDGER_PRIVATE, LEDGER_PUBLIC,
                                     bool(data.get("force")))
        signing["key"] = ledger.load_private_key(passphrase, LEDGER_PRIVATE)
    except ledger.LedgerError as e:
        return ledger_error(e)
    return jsonify({"status": "success", "fingerprint": fp})


@app.route("/api/ledger/unlock", methods=["POST"])
def ledger_unlock():
    data = request.get_json(silent=True) or {}
    try:
        signing["key"] = ledger.load_private_key(
            str(data.get("passphrase") or "").encode(), LEDGER_PRIVATE)
    except ledger.LedgerError as e:
        return ledger_error(e, 403)
    return jsonify({"status": "success",
                    "fingerprint": ledger.key_fingerprint(signing["key"].public_key())})


@app.route("/api/ledger/lock", methods=["POST"])
def ledger_lock():
    signing["key"] = None
    return jsonify({"status": "success"})


@app.route("/api/ledger/seal", methods=["POST"])
def ledger_seal():
    key = signing_key()
    if key is None:
        return ledger_error("Unlock the signing key first.", 403)
    db = get_db_connection()
    try:
        block = ledger.seal(db, key, LEDGER_CHAIN,
                            attachments=attack_mapper.write_reports(db, REPORT_DIR))
    except ledger.LedgerError as e:
        return ledger_error(e)
    finally:
        db.close()
    return jsonify({"status": "success", "block": block_summary(block, [])})


@app.route("/api/ledger/verify", methods=["POST"])
def ledger_verify():
    try:
        chain = ledger.read_chain(LEDGER_CHAIN)
        pub = ledger.load_public_key(LEDGER_PUBLIC)
    except ledger.LedgerError as e:
        return ledger_error(e)
    db = get_db_connection()
    report = ledger.verify_database(db, chain, pub)
    db.close()

    def as_list(items):
        return [{"type": k, "id": i} for k, i in items]

    return jsonify({
        "ok": report.ok,
        "blocks_checked": report.blocks_checked,
        "block_index": report.block_index,
        "chain_errors": report.chain_errors,
        "modified": as_list(report.modified),
        "deleted": as_list(report.deleted),
        "inserted": as_list(report.inserted),
        "block_problems": ledger.block_problems(chain, pub),
    })


@app.route("/api/ledger/proof", methods=["GET"])
def ledger_proof():
    kind = request.args.get("type", "packet")
    if kind not in ledger.RECORD_TABLES:
        return ledger_error("type must be 'packet' or 'finding'")
    rid = int_arg("id", 1, 1, 10**12)
    db = get_db_connection()
    try:
        result = ledger.prove_record(db, ledger.read_chain(LEDGER_CHAIN), kind, rid)
    except ledger.LedgerError as e:
        return ledger_error(e)
    finally:
        db.close()
    # Every intermediate hash from the leaf up to the root, for display
    path = []
    if result["record_hash"]:
        h = ledger.leaf_hash(result["record_hash"])
        path.append(h.hex())
        for step in result["proof"]:
            sib = bytes.fromhex(step["hash"])
            h = ledger.node_hash(sib, h) if step["side"] == "left" else ledger.node_hash(h, sib)
            path.append(h.hex())
    return jsonify({"type": kind, "id": rid, **result, "path": path})


@app.route("/api/ledger/tamper-chain", methods=["POST"])
def ledger_tamper_chain():
    """Demo: delete one block from the chain file (a backup is kept for restore)."""
    try:
        chain = ledger.read_chain(LEDGER_CHAIN)
    except ledger.LedgerError as e:
        return ledger_error(e)
    if len(chain) < 2:
        return ledger_error("Seal at least two captures first, so there is a link to break "
                            "(Re-ingest while the key is unlocked adds a block).")
    if not os.path.exists(ledger_backup_path()):
        shutil.copy(LEDGER_CHAIN, ledger_backup_path())
    victim = len(chain) // 2 if len(chain) >= 3 else 0
    removed = chain.pop(victim)
    with open(LEDGER_CHAIN, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(b) + "\n" for b in chain)
    return jsonify({"status": "success", "removed_index": removed.get("index"),
                    "message": f"Deleted block #{removed.get('index')} from the chain file."})


@app.route("/api/ledger/restore-chain", methods=["POST"])
def ledger_restore_chain():
    backup = ledger_backup_path()
    if not os.path.exists(backup):
        return ledger_error("No chain backup to restore.", 404)
    shutil.move(backup, LEDGER_CHAIN)
    return jsonify({"status": "success", "message": "Chain restored from backup."})


# ----------------------------------------------------------------------------
# MITRE ATT&CK MAPPING + TIMELINE + NAVIGATOR LAYER  (see attack_mapper.py)
# ----------------------------------------------------------------------------
REPORT_DIR = attack_mapper.REPORT_DIR
NAVIGATOR_URL = "https://mitre-attack.github.io/attack-navigator/"


def report_signature_status(db):
    """Check the report files against the hashes in this database's signed block."""
    out = {"sealed": False, "block_index": None, "block_valid": None, "message": None}
    try:
        chain = ledger.read_chain(LEDGER_CHAIN)
        block = ledger.find_block(db, chain)
    except ledger.LedgerError as e:
        result = attack_mapper.verify_reports(db, None, REPORT_DIR)
        return {**out, **result, "ok": False, "message": str(e)}
    out.update(sealed=True, block_index=block["index"])
    pos = chain.index(block)
    try:
        problems = ledger.block_problems(chain, ledger.load_public_key(LEDGER_PUBLIC))[pos]
        out["block_valid"] = not problems
        if problems:
            out["message"] = "; ".join(problems)
    except (ledger.LedgerError, ValueError) as e:
        out.update(block_valid=False, message=str(e))
    result = attack_mapper.verify_reports(db, block.get("attachments"), REPORT_DIR)
    if not block.get("attachments"):
        out["message"] = (f"Block #{block['index']} was sealed without report hashes. "
                          "Re-ingest or seal again to sign the report.")
    return {**out, **result, "ok": result["ok"] and bool(out["block_valid"])}


@app.route("/api/attack", methods=["GET"])
def attack_overview():
    db = get_db_connection()
    try:
        analysis = attack_mapper.analyze_db(db)
        report = report_signature_status(db)
    finally:
        db.close()
    return jsonify({**analysis, "report": report, "navigator_url": NAVIGATOR_URL,
                    "attack_version": attack_mapper.ATTACK_VERSION,
                    "files": {"layer": attack_mapper.LAYER_FILE,
                              "report": attack_mapper.REPORT_FILE}})


@app.route("/api/attack/download/<kind>", methods=["GET"])
def attack_download(kind):
    names = {"layer": attack_mapper.LAYER_FILE, "report": attack_mapper.REPORT_FILE}
    if kind not in names:
        return jsonify({"status": "error", "message": "kind must be 'layer' or 'report'"}), 404
    path = os.path.join(REPORT_DIR, names[kind])
    if not os.path.exists(path):
        db = get_db_connection()
        try:
            attack_mapper.write_reports(db, REPORT_DIR)
        finally:
            db.close()
    return send_file(path, mimetype="application/json", as_attachment=True,
                     download_name=names[kind], max_age=0)


@app.route("/api/attack/verify", methods=["POST"])
def attack_verify():
    db = get_db_connection()
    try:
        return jsonify(report_signature_status(db))
    finally:
        db.close()


@app.route("/api/attack/tamper", methods=["POST"])
def attack_tamper():
    """Demo: edit the exported Navigator layer, downgrading the top technique's score."""
    path = os.path.join(REPORT_DIR, attack_mapper.LAYER_FILE)
    if not os.path.exists(path):
        return jsonify({"status": "error", "message": "No layer file yet. Re-ingest first."}), 404
    with open(path, encoding="utf-8") as f:
        layer = json.load(f)
    scored = [t for t in layer.get("techniques", []) if "score" in t]
    if not scored:
        return jsonify({"status": "error",
                        "message": "The layer has no detected techniques to edit."}), 400
    victim = max(scored, key=lambda t: t["score"])
    old = victim["score"]
    victim["score"], victim["comment"] = 1, "benign administrative activity"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2, sort_keys=True)
        f.write("\n")
    return jsonify({"status": "success", "technique": victim["techniqueID"],
                    "old_score": old, "new_score": 1,
                    "message": f"Edited the layer file: {victim['techniqueID']} score {old} -> 1, "
                               "comment rewritten to 'benign administrative activity'."})


@app.route("/api/attack/regenerate", methods=["POST"])
def attack_regenerate():
    """Rebuild the report files from the current database (deterministic bytes)."""
    db = get_db_connection()
    try:
        hashes = attack_mapper.write_reports(db, REPORT_DIR)
        status = report_signature_status(db)
    finally:
        db.close()
    return jsonify({"status": "success", "hashes": hashes, "report": status})


# ----------------------------------------------------------------------------
# LIVE CAPTURE
# ----------------------------------------------------------------------------
class LiveSession:
    """Runs one live capture at a time in a background thread for the web console."""

    def __init__(self):
        self.lock = threading.Lock()
        self.capture = None
        self.state = "idle"          # idle | capturing | analyzing | done | error
        self.error = None
        self.result = None

    def start(self, iface, duration, stream):
        with self.lock:
            if self.state in ("capturing", "analyzing"):
                raise live_capture.CaptureError("A capture is already running.")
            cap = live_capture.LiveCapture(iface, duration, stream=stream)
            cap.start()
            self.capture, self.state, self.error, self.result = cap, "capturing", None, None
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        cap = self.capture
        try:
            cap.wait()
            if cap.stream:
                cap.detect_now()
            if cap.error:
                raise live_capture.CaptureError(cap.error)
            self.state = "analyzing"
            entry = cap.save()
            findings = live_capture.ingest_packets(cap.packets) if cap.packets else None
            sealed = None
            if findings is not None:
                db = sqlite3.connect(DB_PATH)
                try:
                    block = seal_if_unlocked(db)
                    sealed = block["index"] if block else None
                finally:
                    db.close()
            if findings is not None:
                write_source({"mode": "live", "label": f"Live: {cap.interface_label}",
                              "file": entry["file"], "sha256": entry["sha256"]})
            self.result = {**entry, "findings": findings or 0, "analyzed": findings is not None,
                           "sealed_block": sealed}
            self.state = "done"
        except Exception as e:
            self.error = str(e)
            self.state = "error"

    def status(self):
        cap = self.capture
        out = {"state": self.state, "error": self.error, "result": self.result}
        if cap:
            out.update({
                "interface": cap.interface_label,
                "duration": cap.duration,
                "elapsed": round(cap.elapsed, 1),
                "frames": len(cap.raw),
                "packets": len(cap.packets),
                "pps": cap.pps if self.state == "capturing" else 0,
                "stream": cap.stream,
                "alerts": cap.alerts,
                "recent": cap.recent_packets(14),
                "top_sources": cap.top_sources(6),
                "protocols": dict(cap.proto_counts),
                "rate_history": cap.rate_history[-60:],
                "flagged": sorted(cap.flagged_sources),
            })
        return out


live = LiveSession()


@app.route("/api/live/interfaces", methods=["GET"])
def live_interfaces():
    try:
        live_capture.check_capture_available()
        return jsonify({"available": True, "interfaces": live_capture.list_interfaces()})
    except live_capture.CaptureError as e:
        return jsonify({"available": False, "message": str(e), "interfaces": []})


@app.route("/api/live/start", methods=["POST"])
def live_start():
    data = request.get_json(silent=True) or {}
    try:
        duration = float(data.get("duration", 30))
    except (TypeError, ValueError):
        duration = 30.0
    duration = max(0.0, min(duration, 3600.0))
    try:
        live.start(data.get("iface") or None, duration, bool(data.get("stream", True)))
    except live_capture.CaptureError as e:
        return jsonify({"status": "error", "message": str(e)}), 400
    return jsonify({"status": "success", **live.status()})


@app.route("/api/live/status", methods=["GET"])
def live_status():
    return jsonify(live.status())


@app.route("/api/live/stop", methods=["POST"])
def live_stop():
    if live.capture and live.state == "capturing":
        live.capture.stop()
    return jsonify(live.status())


@app.route("/api/live/generate", methods=["POST"])
def live_generate():
    """Send the demo attack patterns to 127.0.0.1 (loopback only)."""
    if os.environ.get("VERCEL"):
        return jsonify({"status": "error",
                        "message": "Test traffic is disabled in the hosted demo."}), 400
    threading.Thread(target=live_traffic_generator.run,
                     kwargs={"start_delay": 0.2, "verbose": False}, daemon=True).start()
    return jsonify({"status": "success", "target": "127.0.0.1"})


def port_in_use(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Threat Hunter web console")
    parser.add_argument("--open", choices=["browser", "none"], default="none",
                        help="open the console in the default web browser once the server starts")
    parser.add_argument("--port", type=int, default=5050)
    args = parser.parse_args()

    host = "127.0.0.1"
    url = f"http://{host}:{args.port}"
    debug = os.environ.get("THREAT_HUNTER_DEBUG") == "1"
    is_reloader_child = os.environ.get("WERKZEUG_RUN_MAIN") == "true"

    if port_in_use(host, args.port) and not is_reloader_child:
        # Server already up (e.g. started from another terminal): reuse it.
        print(f" * Running on {url} (already running)", flush=True)
        if args.open == "browser":
            webbrowser.open(url)
        sys.exit(0)

    if not is_reloader_child:
        print("=" * 60)
        print(" Threat Hunter & PCAP Forensic Analyzer - Web Console")
        print(f" Open: {url}")
        print("=" * 60, flush=True)
        if args.open == "browser":
            threading.Timer(1.0, webbrowser.open, args=(url,)).start()

    # Bound to localhost: the Flask debugger allows code execution if exposed.
    app.run(host=host, port=args.port, debug=debug)

"""
MITRE ATT&CK mapping, attack timeline and Navigator layer  (Feature 6)

Why this exists
---------------
A detection like "Port Scan from 192.168.1.77" tells an analyst *what* the
rule matched, but not *where it sits in an intrusion*. MITRE ATT&CK is the
industry's shared vocabulary for adversary behaviour:

  Tactic      the attacker's goal at that stage ("why"), e.g. Discovery,
              Credential Access. ATT&CK Enterprise has 14, in rough
              kill-chain order (Reconnaissance ... Impact).
  Technique   how the goal is achieved ("how"), e.g. T1046 Network Service
              Discovery. A sub-technique narrows it down: T1110.001 Password
              Guessing is a kind of T1110 Brute Force.

This module:

  1. Maps every finding to a technique + tactic, with the reason for the
     mapping (so it can be defended, not just asserted).
  2. Builds an attack timeline: for each finding, the first and last packet
     that matched the rule, so the attack can be replayed as a sequence
     (scan -> brute force -> enumeration) and ordered by kill-chain stage.
  3. Exports an ATT&CK Navigator layer (layer format 4.5). Uploading it to
     https://mitre-attack.github.io/attack-navigator/ highlights the detected
     techniques on the official matrix, coloured by severity.
  4. Writes a report (report + layer JSON) to reports/. The files are
     deterministic (no wall-clock time, sorted keys), so the same evidence
     always produces the same bytes and the same SHA-256. The ledger
     (ledger.py) signs those hashes as block "attachments", so the exported
     report is covered by the investigator's Ed25519 signature: editing the
     layer file afterwards is detected by `verify_reports`.

CLI:  python threat_hunter_demo.py attack              mapping + timeline, writes reports/
      python threat_hunter_demo.py attack --verify     check reports/ against the signed block
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from typing import Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
from paths import DATA_DIR
DB_FILE = os.path.join(DATA_DIR, "forensics.db")
REPORT_DIR = os.path.join(DATA_DIR, "reports")
REPORT_FILE = "attack_report.json"
LAYER_FILE = "attack_navigator_layer.json"

ATTACK_VERSION = "16"            # ATT&CK Enterprise content version the IDs refer to
NAVIGATOR_VERSION = "5.1.0"
LAYER_VERSION = "4.5"
TICK_LIMIT = 300                 # max packet timestamps returned per timeline event

# The 14 ATT&CK Enterprise tactics in kill-chain order: (id, shortname, name).
# The shortname is what Navigator layers use in the "tactic" field.
TACTICS = [
    ("TA0043", "reconnaissance", "Reconnaissance"),
    ("TA0042", "resource-development", "Resource Development"),
    ("TA0001", "initial-access", "Initial Access"),
    ("TA0002", "execution", "Execution"),
    ("TA0003", "persistence", "Persistence"),
    ("TA0004", "privilege-escalation", "Privilege Escalation"),
    ("TA0005", "defense-evasion", "Defense Evasion"),
    ("TA0006", "credential-access", "Credential Access"),
    ("TA0007", "discovery", "Discovery"),
    ("TA0008", "lateral-movement", "Lateral Movement"),
    ("TA0009", "collection", "Collection"),
    ("TA0011", "command-and-control", "Command and Control"),
    ("TA0010", "exfiltration", "Exfiltration"),
    ("TA0040", "impact", "Impact"),
]
TACTIC_ORDER = {short: i for i, (_, short, _) in enumerate(TACTICS)}

# ATT&CK's column order is a convention, not a strict timeline (Discovery is
# listed *after* Credential Access, yet an intruder normally scans first). To
# judge whether observed behaviour follows an intrusion's natural progression,
# tactics are grouped into phases, a simplification of the Unified Kill Chain.
PHASES = ["Reconnaissance", "Gain access", "Establish foothold", "Move laterally",
          "Act on objectives"]
TACTIC_PHASE = {
    "reconnaissance": 0, "resource-development": 0, "discovery": 0,
    "initial-access": 1, "credential-access": 1, "execution": 1,
    "persistence": 2, "privilege-escalation": 2, "defense-evasion": 2,
    "command-and-control": 2,
    "lateral-movement": 3,
    "collection": 4, "exfiltration": 4, "impact": 4,
}
TACTIC_NAME = {short: name for _, short, name in TACTICS}
TACTIC_ID = {short: tid for tid, short, _ in TACTICS}

# Techniques the detection rules can produce.
TECHNIQUES = {
    "T1046": {"name": "Network Service Discovery", "tactic": "discovery", "parent": None,
              "description": "Probing a host's ports to learn which services are listening."},
    "T1110": {"name": "Brute Force", "tactic": "credential-access", "parent": None,
              "description": "Guessing credentials by repeated authentication attempts."},
    "T1110.001": {"name": "Password Guessing", "tactic": "credential-access", "parent": "T1110",
                  "description": "Trying many passwords against one or a few accounts on a "
                                 "login service such as SSH."},
    "T1602": {"name": "Data from Configuration Repository", "tactic": "collection", "parent": None,
              "description": "Collecting device configuration from management protocols."},
    "T1602.001": {"name": "SNMP (MIB Dump)", "tactic": "collection", "parent": "T1602",
                  "description": "Walking an SNMP agent's MIB to dump device configuration, "
                                 "interfaces and routing data."},
}

# Detection rule (findings.attack) -> technique, the reason for the mapping, and
# the SQL predicate that selects the packets the rule counted. The predicate is
# reused to build the timeline, so the timeline shows exactly the evidence the
# rule fired on (not unrelated traffic between the same two hosts).
RULE_MAP = {
    "Port Scan": {
        "technique": "T1046",
        "why": "One source sent SYNs to many distinct ports on one host: the classic "
               "half-open (nmap -sS) scan used to enumerate listening services.",
        "packets": "proto='TCP' AND flags='SYN'",
    },
    "SSH Brute-force": {
        "technique": "T1110.001",
        "why": "A burst of new TCP connections to port 22 from one source matches an "
               "automated password-guessing tool (e.g. Hydra) against SSH.",
        "packets": "proto='TCP' AND flags='SYN' AND dport=22",
    },
    "SNMP Enumeration": {
        "technique": "T1602.001",
        "why": "Repeated SNMP requests to UDP/161 match walking the agent's MIB to dump "
               "device configuration.",
        "packets": "proto='UDP' AND dport=161",
    },
}

SEVERITY_SCORE = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def tactic_url(short: str) -> str:
    return f"https://attack.mitre.org/tactics/{TACTIC_ID[short]}/"


# ----------------------------------------------------------------------------
# Mapping + timeline
# ----------------------------------------------------------------------------
def capture_span(db: sqlite3.Connection) -> tuple[Optional[float], Optional[float]]:
    return tuple(db.execute("SELECT MIN(ts), MAX(ts) FROM packets").fetchone())


def map_findings(db: sqlite3.Connection) -> tuple[list[dict], list[dict]]:
    """Return (events, unmapped).

    An event is one finding mapped to ATT&CK, with the time window of the
    packets that triggered it. `unmapped` lists findings whose rule has no
    mapping yet, so a new rule is never silently dropped from the report.
    """
    t0, _ = capture_span(db)
    events, unmapped = [], []
    rows = db.execute("SELECT id, attack, attacker, target, detail, severity "
                      "FROM findings ORDER BY id").fetchall()
    for fid, attack, attacker, target, detail, severity in rows:
        rule = RULE_MAP.get(attack)
        if rule is None:
            unmapped.append({"finding_id": fid, "attack": attack, "attacker": attacker,
                             "target": target})
            continue
        tid = rule["technique"]
        tech = TECHNIQUES[tid]
        # `rule["packets"]` is one of the constant predicates above, never user input
        ts = [r[0] for r in db.execute(
            f"SELECT ts FROM packets WHERE src=? AND dst=? AND {rule['packets']} ORDER BY ts",
            (attacker, target))]
        start, end = (ts[0], ts[-1]) if ts else (None, None)
        step = max(1, -(-len(ts) // TICK_LIMIT))          # ceil: sample long bursts
        events.append({
            "finding_id": fid,
            "attack": attack,
            "attacker": attacker,
            "target": target,
            "detail": detail,
            "severity": severity,
            "score": SEVERITY_SCORE.get(str(severity).upper(), 1),
            "technique_id": tid,
            "technique": tech["name"],
            "parent_id": tech["parent"],
            "parent": TECHNIQUES[tech["parent"]]["name"] if tech["parent"] else None,
            "tactic": tech["tactic"],
            "tactic_id": TACTIC_ID[tech["tactic"]],
            "tactic_name": TACTIC_NAME[tech["tactic"]],
            "stage": TACTIC_ORDER[tech["tactic"]] + 1,
            "phase": TACTIC_PHASE[tech["tactic"]],
            "phase_name": PHASES[TACTIC_PHASE[tech["tactic"]]],
            "why": rule["why"],
            "url": technique_url(tid),
            "packets": len(ts),
            "start": start,
            "end": end,
            "start_offset": round(start - t0, 3) if start is not None else None,
            "end_offset": round(end - t0, 3) if end is not None else None,
            "duration": round(end - start, 3) if ts else 0.0,
            "rate": round(len(ts) / (end - start), 2) if ts and end > start else None,
            "ticks": [round(t - t0, 3) for t in ts[::step]],
        })
    # Timeline order: when it started; ties broken by kill-chain stage
    events.sort(key=lambda e: (e["start"] if e["start"] is not None else float("inf"),
                               e["stage"], e["finding_id"]))
    return events, unmapped


def kill_chain(events: list[dict]) -> list[dict]:
    """Per victim host: the tactics used against it, in the order observed.

    `in_order` is True when the phases never go backwards (see PHASES), e.g.
    Discovery (recon) before Credential Access (gain access) before Collection
    (act on objectives). That is what one methodical intruder looks like: scan
    first, then attack what was found. Phases going backwards, from
    *different* sources, suggest several independent actors (or a target list
    prepared in advance, so no scan was needed).
    """
    victims: dict[str, list[dict]] = {}
    for e in events:                                   # events are already time-ordered
        victims.setdefault(e["target"], []).append(e)
    out = []
    for target, evs in victims.items():
        phases = [e["phase"] for e in evs]
        attackers = list(dict.fromkeys(e["attacker"] for e in evs))
        out.append({"target": target,
                    "steps": [{"tactic": e["tactic_name"], "technique_id": e["technique_id"],
                               "attacker": e["attacker"], "start_offset": e["start_offset"],
                               "phase": e["phase_name"]}
                              for e in evs],
                    "attackers": attackers,
                    "in_order": phases == sorted(phases)})
    return out


def technique_summary(events: list[dict]) -> list[dict]:
    """One row per technique: how many findings, which attackers, highest score."""
    by_tid: dict[str, dict] = {}
    for e in events:
        t = by_tid.setdefault(e["technique_id"], {
            "technique_id": e["technique_id"], "technique": e["technique"],
            "parent_id": e["parent_id"], "tactic": e["tactic"], "tactic_name": e["tactic_name"],
            "url": e["url"], "findings": 0, "score": 0, "attackers": [], "packets": 0,
            "severity": "LOW"})
        t["findings"] += 1
        t["packets"] += e["packets"]
        if e["score"] > t["score"]:
            t["score"], t["severity"] = e["score"], str(e["severity"]).upper()
        if e["attacker"] not in t["attackers"]:
            t["attackers"].append(e["attacker"])
    return sorted(by_tid.values(), key=lambda t: (TACTIC_ORDER[t["tactic"]], t["technique_id"]))


def matrix(events: list[dict]) -> list[dict]:
    """All 14 tactics in order, each with the techniques observed under it."""
    summary = technique_summary(events)
    return [{"id": tid, "short": short, "name": name, "url": tactic_url(short),
             "techniques": [t for t in summary if t["tactic"] == short]}
            for tid, short, name in TACTICS]


# ----------------------------------------------------------------------------
# ATT&CK Navigator layer
# ----------------------------------------------------------------------------
def navigator_layer(events: list[dict], t0: Optional[float] = None,
                    t1: Optional[float] = None) -> dict:
    """Build an ATT&CK Navigator layer (format 4.5) from the mapped events.

    Score = highest severity seen for the technique (LOW 1, MEDIUM 2,
    HIGH 3), drawn on a yellow-to-red gradient. A sub-technique is only
    visible in Navigator if its parent is expanded, so the parent gets an
    unscored entry with showSubtechniques=true.
    """
    techniques, parents = [], set()
    for t in technique_summary(events):
        evs = [e for e in events if e["technique_id"] == t["technique_id"]]
        techniques.append({
            "techniqueID": t["technique_id"],
            "tactic": t["tactic"],
            "score": t["score"],
            "color": "",
            "comment": "; ".join(f"{e['attack']}: {e['attacker']} -> {e['target']} ({e['detail']})"
                                 for e in evs),
            "enabled": True,
            "metadata": [{"name": "findings", "value": str(t["findings"])},
                         {"name": "attackers", "value": ", ".join(t["attackers"])},
                         {"name": "packets", "value": str(t["packets"])},
                         {"name": "highest severity", "value": t["severity"]}],
            "links": [],
            "showSubtechniques": False,
        })
        if t["parent_id"]:
            parents.add((t["parent_id"], t["tactic"]))
    for pid, tactic in sorted(parents):
        techniques.append({"techniqueID": pid, "tactic": tactic, "color": "", "comment": "",
                           "enabled": True, "metadata": [], "links": [],
                           "showSubtechniques": True})
    span = (f"capture {t0:.3f}-{t1:.3f} (epoch s)" if t0 is not None else "empty capture")
    return {
        "name": "Threat Hunter detections",
        "versions": {"attack": ATTACK_VERSION, "navigator": NAVIGATOR_VERSION,
                     "layer": LAYER_VERSION},
        "domain": "enterprise-attack",
        "description": f"Techniques detected by Threat Hunter rules, {span}. "
                       "Score = highest severity (1 low, 2 medium, 3 high).",
        "filters": {"platforms": ["Linux", "macOS", "Windows", "Network Devices"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True,
                   "showName": True, "showAggregateScores": False, "countUnscored": False,
                   "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffe766ff", "#ff9a5cff", "#ff6666ff"],
                     "minValue": 1, "maxValue": 3},
        "legendItems": [{"label": "Low severity", "color": "#ffe766"},
                        {"label": "Medium severity", "color": "#ff9a5c"},
                        {"label": "High severity", "color": "#ff6666"}],
        "metadata": [{"name": "generator", "value": "Threat Hunter attack_mapper.py"}],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


# ----------------------------------------------------------------------------
# Report files (signed through the ledger)
# ----------------------------------------------------------------------------
def analyze_db(db: sqlite3.Connection) -> dict:
    """Everything the dashboard / CLI shows: events, matrix, kill chain, layer."""
    t0, t1 = capture_span(db)
    events, unmapped = map_findings(db)
    return {
        "capture_start": t0,
        "capture_end": t1,
        "events": events,
        "unmapped": unmapped,
        "techniques": technique_summary(events),
        "matrix": matrix(events),
        "kill_chain": kill_chain(events),
        "layer": navigator_layer(events, t0, t1),
    }


def report_documents(db: sqlite3.Connection) -> dict[str, bytes]:
    """The exact bytes of the report files.

    Deterministic serialisation (sorted keys, fixed indentation, no generation
    time) means the same database always gives the same bytes, so the hash
    signed at seal time can be recomputed and compared later.
    """
    a = analyze_db(db)
    packet_count = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    report = {
        "title": "Threat Hunter ATT&CK report",
        "attack_version": ATTACK_VERSION,
        "capture": {"start": a["capture_start"], "end": a["capture_end"],
                    "packets": packet_count},
        "timeline": [{k: v for k, v in e.items() if k != "ticks"} for e in a["events"]],
        "techniques": a["techniques"],
        "kill_chain": a["kill_chain"],
        "unmapped": a["unmapped"],
    }

    def dump(obj):
        return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()

    return {REPORT_FILE: dump(report), LAYER_FILE: dump(a["layer"])}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_reports(db: sqlite3.Connection, out_dir: str = REPORT_DIR) -> dict[str, str]:
    """Write the report files and return {file name: SHA-256}, ready to be
    passed to ledger.seal(..., attachments=...)."""
    os.makedirs(out_dir, exist_ok=True)
    hashes = {}
    for name, data in report_documents(db).items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)
        hashes[name] = sha256_hex(data)
    return hashes


def verify_reports(db: sqlite3.Connection, attachments: Optional[dict],
                   out_dir: str = REPORT_DIR) -> dict:
    """Check the report files on disk.

    Two independent questions:
      signed      Does each file's SHA-256 equal the hash in the Ed25519-signed
                  ledger block? (Was the exported file edited after sealing?)
      consistent  Does each file equal what the *current* database would
                  produce? (Does the evidence still support the report?)
    """
    expected = report_documents(db)
    files, ok = [], True
    for name in (REPORT_FILE, LAYER_FILE):
        path = os.path.join(out_dir, name)
        entry = {"file": name, "sha256": None, "signed_sha256": (attachments or {}).get(name),
                 "status": "missing", "consistent": False}
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = f.read()
            entry["sha256"] = sha256_hex(data)
            entry["consistent"] = data == expected[name]
            if entry["signed_sha256"] is None:
                entry["status"] = "unsealed"
            elif entry["signed_sha256"] == entry["sha256"]:
                entry["status"] = "ok"
            else:
                entry["status"] = "modified"
        if entry["status"] != "ok":
            ok = False
        files.append(entry)
    return {"ok": ok, "files": files}


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def fmt_offset(x: Optional[float]) -> str:
    return f"t+{x:7.2f}s" if x is not None else "    n/a  "


def print_analysis(a: dict) -> None:
    if not a["events"]:
        print("No detections to map.")
    for e in a["events"]:
        print(f"{fmt_offset(e['start_offset'])}  [{e['tactic_name']:<17}] {e['technique_id']:<10}"
              f"{e['technique']:<26} {e['attacker']} -> {e['target']}  "
              f"({e['packets']} pkts in {e['duration']:.1f}s)")
    for u in a["unmapped"]:
        print(f"   unmapped: {u['attack']} ({u['attacker']} -> {u['target']})")
    for k in a["kill_chain"]:
        order = ("follows kill-chain order" if k["in_order"]
                 else f"out of kill-chain order, {len(k['attackers'])} source(s)")
        print(f"Kill chain against {k['target']}: "
              + " -> ".join(f"{s['tactic']} [{s['phase']}] ({s['attacker']})" for s in k["steps"]) + f"  [{order}]")


def cli(argv: Optional[list[str]] = None) -> int:
    """Entry point for `threat_hunter_demo.py attack ...`; returns an exit code."""
    p = argparse.ArgumentParser(prog="threat_hunter_demo.py attack",
                                description="Map detections to MITRE ATT&CK, print the attack "
                                            "timeline and export a Navigator layer.")
    p.add_argument("--db", default=DB_FILE)
    p.add_argument("--out", default=REPORT_DIR, help="report directory (default: reports/)")
    p.add_argument("--verify", action="store_true",
                   help="check the report files against the hashes in the signed ledger block")
    args = p.parse_args(argv)
    if not os.path.exists(args.db):
        print(f"No database at {args.db}. Run the pipeline first.", file=sys.stderr)
        return 2
    db = sqlite3.connect(args.db)
    try:
        if args.verify:
            import ledger
            try:
                chain = ledger.read_chain()
                block = ledger.find_block(db, chain)
                problems = ledger.block_problems(chain, ledger.load_public_key())[chain.index(block)]
            except ledger.LedgerError as e:
                print(f"Cannot verify: {e}", file=sys.stderr)
                return 2
            if problems:                       # forged attachments would fail the signature
                print(f"FAIL - ledger block {block['index']}: {problems[0]}", file=sys.stderr)
                return 1
            result = verify_reports(db, block.get("attachments"), args.out)
            for f in result["files"]:
                print(f"{f['status'].upper():<9} {f['file']}  sha256={str(f['sha256'])[:16]}...  "
                      f"signed={str(f['signed_sha256'])[:16]}...  "
                      f"matches DB={'yes' if f['consistent'] else 'no'}")
            print("PASS" if result["ok"] else "FAIL")
            return 0 if result["ok"] else 1
        a = analyze_db(db)
        print_analysis(a)
        hashes = write_reports(db, args.out)
        for name, h in hashes.items():
            print(f"Wrote {os.path.join(args.out, name)}  sha256={h[:16]}...")
        print("Upload the layer at https://mitre-attack.github.io/attack-navigator/ "
              "(Open Existing Layer -> Upload from local).")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(cli())

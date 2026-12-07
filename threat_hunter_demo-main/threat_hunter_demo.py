"""
Automated Network Threat Hunter & PCAP Forensic Analyzer  -  FIRST WORKING DEMO
Information Security Lab Mini Project

Pipeline:
  1. Traffic      -> simulated packets (normal + SSH brute-force + port scan + SNMP enum)
                     (optional: read a real .pcap with Scapy:  python threat_hunter_demo.py my.pcap)
  2. Parser       -> store packets in an indexed SQLite database
  3. Detection    -> rule-based SQL queries flag attacks
  4. Integrity    -> every packet row + finding signed with HMAC-SHA256 (chain of custody)
  5. Confidential -> forensic export encrypted with AES-GCM, then decrypted + verified
  6. Tamper test  -> shows that modifying evidence is detected
  +  Ledger       -> Merkle root of all records signed with Ed25519, hash-chained
                     across sessions (see ledger.py; enabled once a key exists)
  +  ATT&CK       -> findings mapped to MITRE techniques/tactics, attack timeline,
                     Navigator layer export in reports/ (see attack_mapper.py)

Install:  pip install cryptography        (scapy only needed for real PCAP / live input)
Run:      python threat_hunter_demo.py                       simulated traffic
          python threat_hunter_demo.py my.pcap               offline PCAP
          python threat_hunter_demo.py live --iface Wi-Fi    live capture (see live_capture.py)
          python threat_hunter_demo.py ledger keygen|seal|verify|proof|show   (see ledger.py)
          python threat_hunter_demo.py attack [--verify]     (see attack_mapper.py)
"""

import hmac
import hashlib
import importlib
import json
import logging
import os
import random
import sqlite3
import sys
import shutil

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
from paths import DATA_DIR
DB_FILE = os.path.join(DATA_DIR, "forensics.db")
EXPORT_FILE = os.path.join(DATA_DIR, "evidence_export.enc")
SECRET_KEY = b"lab-demo-secret-key-change-me"      # HMAC key (chain of custody)
AES_KEY = hashlib.sha256(b"lab-demo-aes-passphrase").digest()   # 32 bytes -> AES-256

# ----------------------------------------------------------------------------
# STEP 1: TRAFFIC  (simulated packets so the demo works anywhere)
# ----------------------------------------------------------------------------
#180 + 40 + 59 + 25 = 304 packets
def generate_traffic():
    """Return a list of packet dicts. Mimics what Pyshark/Scapy would extract."""
    random.seed(42)
    pkts, t = [], 1000.0

    def add(src, dst, sport, dport, proto, flags, size, dt=0.5):
        nonlocal t
        t += dt
        pkts.append(dict(ts=round(t, 3), src=src, dst=dst, sport=sport,
                         dport=dport, proto=proto, flags=flags, size=size))

    # Normal web / DNS traffic
    for _ in range(60):
        c = f"192.168.1.{random.randint(10, 20)}"
        add(c, "192.168.1.100", random.randint(40000, 60000), 80, "TCP", "SYN", 60, 0.4)
        add("192.168.1.100", c, 80, random.randint(40000, 60000), "TCP", "SYN-ACK", 60, 0.01)
        add(c, "8.8.8.8", random.randint(40000, 60000), 53, "UDP", "", 80, 0.3)

    # ATTACK 1: SSH brute-force (Hydra) - many fast connections to port 22
    for _ in range(40):
        add("192.168.1.66", "192.168.1.100", random.randint(40000, 60000), 22,
            "TCP", "SYN", 74, 0.2)

    # ATTACK 2: Port scan (Nmap) - one source, many different ports, SYN only
    for port in range(1, 60):
        add("192.168.1.77", "192.168.1.100", 51234, port, "TCP", "SYN", 58, 0.05)

    # ATTACK 3: SNMP enumeration - many UDP/161 requests
    for _ in range(25):
        add("192.168.1.88", "192.168.1.100", random.randint(40000, 60000), 161,
            "UDP", "", 90, 0.3)

    pkts.sort(key=lambda p: p["ts"])
    return pkts

def load_scapy():
    """Import Scapy lazily so the simulated demo works without it installed."""
    for name in ("scapy.runtime", "scapy.loading"):    # hide "no libpcap" noise
        logging.getLogger(name).setLevel(logging.ERROR)
    try:
        return importlib.import_module("scapy.all")
    except ImportError as e:
        raise RuntimeError("Reading PCAPs / live capture requires Scapy:  pip install scapy") from e


def packet_from_scapy(p, scapy, include_ipv6=False):
    """Convert one Scapy packet into the packet dict the pipeline stores (None if not IP)."""
    if scapy.IP in p:
        ip = p[scapy.IP]
    elif include_ipv6 and scapy.IPv6 in p:
        ip = p[scapy.IPv6]
    else:
        return None
    TCP, UDP = scapy.TCP, scapy.UDP
    proto, sport, dport, flags = "OTHER", 0, 0, ""
    if TCP in p:
        proto, sport, dport = "TCP", p[TCP].sport, p[TCP].dport
        f = int(p[TCP].flags)
        flags = "SYN-ACK" if f & 0x12 == 0x12 else "SYN" if f & 0x02 else "ACK"
    elif UDP in p:
        proto, sport, dport = "UDP", p[UDP].sport, p[UDP].dport
    return dict(ts=float(p.time), src=ip.src, dst=ip.dst,
                sport=sport, dport=dport, proto=proto,
                flags=flags, size=len(p))


def read_pcap(path):
    """OPTIONAL: read a real PCAP using Scapy (only used if a file is given)."""
    scapy = load_scapy()
    pkts = []
    for p in scapy.rdpcap(path):
        pkt = packet_from_scapy(p, scapy)
        if pkt:
            pkts.append(pkt)
    return pkts


# ----------------------------------------------------------------------------
# STEP 2: PARSER -> SQLITE
# ----------------------------------------------------------------------------
def build_database(pkts, path=DB_FILE):
    """Create a fresh packets/findings database at `path` (":memory:" for scratch use)."""
    if path != ":memory:" and os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE packets (
        id INTEGER PRIMARY KEY, ts REAL, src TEXT, dst TEXT, sport INTEGER,
        dport INTEGER, proto TEXT, flags TEXT, size INTEGER, signature TEXT)""")
    db.execute("""CREATE TABLE findings (
        id INTEGER PRIMARY KEY, attack TEXT, attacker TEXT, target TEXT,
        detail TEXT, severity TEXT, signature TEXT)""")
    for p in pkts:
        db.execute("INSERT INTO packets(ts,src,dst,sport,dport,proto,flags,size) "
                   "VALUES (?,?,?,?,?,?,?,?)",
                   (p["ts"], p["src"], p["dst"], p["sport"], p["dport"],
                    p["proto"], p["flags"], p["size"]))
    # indexes make detection queries fast
    db.execute("CREATE INDEX idx_src ON packets(src)")
    db.execute("CREATE INDEX idx_dport ON packets(dport)")
    db.commit()
    return db


# ----------------------------------------------------------------------------
# STEP 3: DETECTION RULES
# ----------------------------------------------------------------------------
def detect_attacks(db):
    findings = []

    # Rule 1: SSH brute-force -> >= 15 SYNs to port 22 from one source
    for src, dst, n in db.execute(
            "SELECT src, dst, COUNT(*) FROM packets "
            "WHERE dport=22 AND proto='TCP' AND flags='SYN' "
            "GROUP BY src, dst HAVING COUNT(*) >= 15"):
        findings.append(("SSH Brute-force", src, dst,
                         f"{n} connection attempts to port 22", "HIGH"))

    # Rule 2: Port scan -> one source hits >= 20 distinct ports
    for src, dst, n in db.execute(
            "SELECT src, dst, COUNT(DISTINCT dport) FROM packets "
            "WHERE proto='TCP' AND flags='SYN' "
            "GROUP BY src, dst HAVING COUNT(DISTINCT dport) >= 20"):
        findings.append(("Port Scan", src, dst,
                         f"{n} distinct ports probed with SYN", "MEDIUM"))

    # Rule 3: SNMP enumeration -> >= 10 UDP packets to port 161
    for src, dst, n in db.execute(
            "SELECT src, dst, COUNT(*) FROM packets "
            "WHERE dport=161 AND proto='UDP' "
            "GROUP BY src, dst HAVING COUNT(*) >= 10"):
        findings.append(("SNMP Enumeration", src, dst,
                         f"{n} SNMP requests on UDP/161", "MEDIUM"))
    return findings


# ----------------------------------------------------------------------------
# STEP 4: INTEGRITY  (HMAC-SHA256 signatures)
# ----------------------------------------------------------------------------
def sign(text: str) -> str:
    return hmac.new(SECRET_KEY, text.encode(), hashlib.sha256).hexdigest()


def packet_text(r):          # r = (id, ts, src, dst, sport, dport, proto, flags, size)
    return "|".join(str(x) for x in r)


def finding_text(r):         # r = (id, attack, attacker, target, detail, severity)
    return "|".join(str(x) for x in r)


def sign_everything(db, findings):
    for f in findings:
        db.execute("INSERT INTO findings(attack,attacker,target,detail,severity) "
                   "VALUES (?,?,?,?,?)", f)
    for r in db.execute("SELECT id,ts,src,dst,sport,dport,proto,flags,size "
                        "FROM packets").fetchall():
        db.execute("UPDATE packets SET signature=? WHERE id=?",
                   (sign(packet_text(r)), r[0]))
    for r in db.execute("SELECT id,attack,attacker,target,detail,severity "
                        "FROM findings").fetchall():
        db.execute("UPDATE findings SET signature=? WHERE id=?",
                   (sign(finding_text(r)), r[0]))
    db.commit()


def verify_integrity(db):
    """Recompute every HMAC; return list of tampered rows."""
    bad = []
    for r in db.execute("SELECT id,ts,src,dst,sport,dport,proto,flags,size,signature "
                        "FROM packets"):
        if not r[-1] or not hmac.compare_digest(sign(packet_text(r[:-1])), r[-1]):
            bad.append(("packet", r[0]))
    for r in db.execute("SELECT id,attack,attacker,target,detail,severity,signature "
                        "FROM findings"):
        if not r[-1] or not hmac.compare_digest(sign(finding_text(r[:-1])), r[-1]):
            bad.append(("finding", r[0]))
    return bad


# ----------------------------------------------------------------------------
# STEP 5: CONFIDENTIALITY  (AES-GCM)
# ----------------------------------------------------------------------------
def encrypt_export(db, out_file=EXPORT_FILE):
    export = {
        "findings": db.execute(
            "SELECT id,attack,attacker,target,detail,severity,signature "
            "FROM findings").fetchall(),
        "packet_count": db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],
    }
    plaintext = json.dumps(export).encode()
    nonce = os.urandom(12)                        # unique per encryption
    ciphertext = AESGCM(AES_KEY).encrypt(nonce, plaintext, None)
    with open(out_file, "wb") as f:
        f.write(nonce + ciphertext)
    return out_file, len(plaintext), len(nonce + ciphertext)


def decrypt_export(path):
    with open(path, "rb") as f:
        blob = f.read()
    nonce, ciphertext = blob[:12], blob[12:]
    return json.loads(AESGCM(AES_KEY).decrypt(nonce, ciphertext, None))


# ----------------------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------------------
def banner(t):
    print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "live":
        from live_capture import cli
        sys.exit(cli(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "ledger":
        from ledger import cli
        sys.exit(cli(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "attack":
        from attack_mapper import cli
        sys.exit(cli(sys.argv[2:]))

    banner("STEP 1: Ingest traffic")
    if len(sys.argv) > 1:
        pkts = read_pcap(sys.argv[1])
        print(f"Read {len(pkts)} packets from PCAP: {sys.argv[1]}")
    else:
        pkts = generate_traffic()
        print(f"Generated {len(pkts)} simulated packets "
              "(normal + SSH brute-force + port scan + SNMP enum)")
    analyze(pkts)


def analyze(pkts):
    """STEPS 2-6: the same analysis for simulated, offline-PCAP and live-captured packets."""
    banner("STEP 2: Parse into SQLite database")
    db = build_database(pkts)
    print(f"Stored in '{DB_FILE}'  |  indexes: src, dport")
    print("Top talkers:")
    for src, n in db.execute("SELECT src, COUNT(*) c FROM packets "
                             "GROUP BY src ORDER BY c DESC LIMIT 5"):
        print(f"   {src:<16} {n} packets")

    banner("STEP 3: Run detection rules")
    findings = detect_attacks(db)
    for f in findings:
        print(f"[{f[4]:<6}] {f[0]:<17} attacker={f[1]}  target={f[2]}  ({f[3]})")

    banner("STEP 4: Sign evidence with HMAC-SHA256 (chain of custody)")
    sign_everything(db, findings)
    sample = db.execute("SELECT id, signature FROM findings LIMIT 1").fetchone()
    print(f"Signed {len(pkts)} packet records and {len(findings)} findings")
    if sample:
        print(f"Sample signature (finding #{sample[0]}): {sample[1][:40]}...")
    print("Integrity check:", "PASS - no tampering" if not verify_integrity(db)
          else "FAIL")

    banner("STEP 4b: Map detections to MITRE ATT&CK + attack timeline")
    import attack_mapper
    attack_mapper.print_analysis(attack_mapper.analyze_db(db))
    reports = attack_mapper.write_reports(db)
    print(f"Wrote reports/{attack_mapper.LAYER_FILE} (upload to ATT&CK Navigator) "
          f"and reports/{attack_mapper.REPORT_FILE}")

    import ledger
    block = ledger.try_auto_seal(db, attachments=reports)
    if block:
        print(f"Ledger: sealed block #{block['index']} ({block['record_count']} records), "
              f"Merkle root {block['merkle_root'][:16]}... signed with Ed25519 "
              f"(+ {len(reports)} report file hashes)")

    banner("STEP 5: Encrypt forensic export with AES-GCM")
    path, plain_n, enc_n = encrypt_export(db)
    print(f"Wrote '{path}'  ({plain_n} bytes plaintext -> {enc_n} bytes encrypted)")
    data = decrypt_export(path)
    print(f"Decrypted OK: {len(data['findings'])} findings, "
          f"{data['packet_count']} packets in export")

    banner("STEP 6: Tamper detection demo")
    print("Attacker edits a COPY of the database (forensics.db stays clean)...")
    db.close()
    tampered_db = os.path.join(DATA_DIR, "forensics_tampered.db")
    shutil.copy(DB_FILE, tampered_db)
    db = sqlite3.connect(tampered_db)
    # Rewrite 3 of the first attacker's packets (any 3 packets if nothing was
    # flagged) and downgrade that finding, without re-signing anything.
    first = db.execute("SELECT id, attacker FROM findings ORDER BY id LIMIT 1").fetchone()
    victim_src = first[1] if first else None
    db.execute("UPDATE packets SET src='10.0.0.1' WHERE id IN "
               "(SELECT id FROM packets WHERE ? IS NULL OR src=? ORDER BY id LIMIT 3)",
               (victim_src, victim_src))
    if first:
        db.execute("UPDATE findings SET severity='LOW' WHERE id=?", (first[0],))
    db.commit()
    bad = verify_integrity(db)
    print(f"Integrity check: FAIL - {len(bad)} tampered records detected")
    for kind, rid in bad:
        print(f"   tampered {kind} id={rid}")
    if block:
        report = ledger.verify_database(db, ledger.read_chain(), ledger.load_public_key())
        print("Merkle ledger check (Ed25519-signed root):")
        for line in ledger.format_report(report):
            print(f"   {line}")

    print("\nTamper test on encrypted file: flipping 1 byte...")
    with open(path, "rb") as f:
        blob = bytearray(f.read())
    blob[20] ^= 0xFF
    tampered_enc = os.path.join(DATA_DIR, "tampered.enc")
    with open(tampered_enc, "wb") as f:
        f.write(bytes(blob))
    try:
        decrypt_export(tampered_enc)
        print("WARNING: tampered ciphertext was accepted")
    except InvalidTag:
        print("AES-GCM authentication FAILED -> modified ciphertext rejected")
    os.remove(tampered_enc)
    db.close()
    os.remove(tampered_db)
    print("\nDemo complete.")


if __name__ == "__main__":
    main()
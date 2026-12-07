"""
Tamper-evident evidence ledger  (Feature 1: Merkle tree + Ed25519 + hash chain)

Why this exists
---------------
The pipeline already tags every row with HMAC-SHA256. HMAC is a *symmetric*
MAC: whoever can verify a tag holds the same key and can therefore also forge
one. It proves integrity to the key holders, but it cannot prove *who* produced
the evidence (no non-repudiation), and an insider with the key can rewrite
evidence and re-tag it.

This module adds a public-key layer on top of HMAC:

  1. Record hash   SHA-256 of a canonical (sorted-key JSON) serialization of
                   each packet / finding row, stored in a `record_hash` column.
  2. Merkle tree   Built over all record hashes of one capture session. The
                   single 32-byte root commits to every record, and a short
                   "inclusion proof" (log2 n hashes) shows that a given record
                   is part of the tree.
  3. Ed25519       The investigator signs the root with a private key that only
                   they hold (stored encrypted with a passphrase). Anyone with
                   the public key can verify, but nobody else can sign, which
                   gives non-repudiation.
  4. Hash chain    Each session's signed block includes the hash of the previous
                   block, so deleting, inserting or reordering sessions breaks
                   the chain (the idea behind a blockchain / Certificate
                   Transparency log).

A "session" is one ingest run. `build_database()` recreates forensics.db on
every run, so the chain is kept outside the database in ledger/chain.jsonl,
an append-only file of signed blocks. The database also keeps a copy of its
own block in the `ledger_blocks` table, so we know which block it must match.

CLI:  python threat_hunter_demo.py ledger keygen
      python threat_hunter_demo.py ledger seal
      python threat_hunter_demo.py ledger verify
      python threat_hunter_demo.py ledger proof --packet 5
      python threat_hunter_demo.py ledger show
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
from paths import DATA_DIR
DB_FILE = os.path.join(DATA_DIR, "forensics.db")
KEY_DIR = os.path.join(DATA_DIR, "keys")
PRIVATE_KEY_FILE = os.path.join(KEY_DIR, "ledger_private.pem")
PUBLIC_KEY_FILE = os.path.join(KEY_DIR, "ledger_public.pem")
CHAIN_FILE = os.path.join(DATA_DIR, "ledger", "chain.jsonl")
PASSPHRASE_ENV = "THREAT_HUNTER_KEY_PASS"
GENESIS_HASH = "0" * 64          # "previous block" of the very first block

# record type -> (table, columns that make up the evidence; signature columns excluded)
RECORD_TABLES = {
    "packet": ("packets", ("id", "ts", "src", "dst", "sport", "dport", "proto", "flags", "size")),
    "finding": ("findings", ("id", "attack", "attacker", "target", "detail", "severity")),
}

# Block fields covered by the Ed25519 signature. The per-record hash list is
# not signed directly: it is committed through `merkle_root`, and verify checks
# that the stored list really produces that root.
SIGNED_FIELDS = ("index", "session_id", "created", "record_count", "merkle_root",
                 "prev_hash", "signer", "attachments")


class LedgerError(RuntimeError):
    """A ledger problem with a message meant for the user."""


# ----------------------------------------------------------------------------
# Canonical serialization and record hashes
# ----------------------------------------------------------------------------
def canonical(obj) -> bytes:
    """Deterministic JSON encoding (sorted keys, no whitespace, UTF-8).

    Security concept: a hash or signature is over *bytes*, not over "data".
    If the same record could serialize two ways (different key order or
    spacing), verification would fail at random, or worse, two different byte
    strings could be argued to mean the same record. A canonical form makes
    "same record" mean "same bytes".
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_hash(kind: str, row: dict) -> str:
    """SHA-256 of one evidence record (hex).

    The record type and row id are part of the hashed data, so a hash cannot
    be moved to another row or table without detection. SHA-256 is collision
    resistant: finding a different record with the same hash is infeasible.
    """
    return hashlib.sha256(canonical({"type": kind, **row})).hexdigest()


def collect_records(db: sqlite3.Connection) -> list[tuple[str, int, str]]:
    """Return [(kind, id, record_hash)] for every packet, then every finding, by id.

    This fixed order defines the leaf order of the Merkle tree.
    """
    out = []
    for kind, (table, cols) in RECORD_TABLES.items():
        for row in db.execute(f"SELECT {','.join(cols)} FROM {table} ORDER BY id"):
            out.append((kind, row[0], record_hash(kind, dict(zip(cols, row)))))
    return out


def migrate(db: sqlite3.Connection) -> None:
    """Add the ledger columns/tables if missing. Never drops or rewrites data."""
    for table, _ in RECORD_TABLES.values():
        cols = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        if "record_hash" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN record_hash TEXT")
    db.execute("""CREATE TABLE IF NOT EXISTS ledger_blocks (
        session_id TEXT PRIMARY KEY, idx INTEGER, created TEXT,
        record_count INTEGER, merkle_root TEXT, block_hash TEXT)""")
    db.commit()


def store_record_hashes(db: sqlite3.Connection) -> list[tuple[str, int, str]]:
    """Compute every record hash and save it in the `record_hash` column."""
    records = collect_records(db)
    for kind, rid, h in records:
        db.execute(f"UPDATE {RECORD_TABLES[kind][0]} SET record_hash=? WHERE id=?", (h, rid))
    db.commit()
    return records


# ----------------------------------------------------------------------------
# Merkle tree
# ----------------------------------------------------------------------------
def leaf_hash(record_hash_hex: str) -> bytes:
    """Leaf node = SHA-256(0x00 || record hash).

    Security concept (domain separation, RFC 6962): leaves get prefix 0x00 and
    internal nodes 0x01. Without it, an attacker could present an internal
    node (64 bytes of child hashes) as if it were a leaf and build a second,
    different tree with the same root (a second-preimage attack).
    """
    return hashlib.sha256(b"\x00" + bytes.fromhex(record_hash_hex)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Internal node = SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_levels(record_hashes: list[str]) -> list[list[bytes]]:
    """All tree levels, leaves first and root last.

    An odd node at the end of a level is carried up unchanged, not paired with
    a copy of itself. Duplicating it would let [a, b, c] and [a, b, c, c] share
    a root (the Bitcoin CVE-2012-2459 bug). An empty session has the root
    SHA-256(""), as in RFC 6962.
    """
    if not record_hashes:
        return [[hashlib.sha256(b"").digest()]]
    levels = [[leaf_hash(h) for h in record_hashes]]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([node_hash(prev[i], prev[i + 1]) if i + 1 < len(prev) else prev[i]
                       for i in range(0, len(prev), 2)])
    return levels


def merkle_root(record_hashes: list[str]) -> str:
    """Merkle root (hex). Changing any record, or the order of records, changes it."""
    return merkle_levels(record_hashes)[-1][0].hex()


def merkle_proof(record_hashes: list[str], index: int) -> list[dict]:
    """Inclusion proof for leaf `index`: the sibling hash at every level.

    Security concept: to show that one record is in a signed session, you only
    need about log2(n) hashes (e.g. ~9 for 300 records), not the whole
    database. The verifier hashes upward and checks that it reaches the signed
    root.
    """
    proof = []
    for level in merkle_levels(record_hashes)[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append({"side": "left" if sibling < index else "right",
                          "hash": level[sibling].hex()})
        index //= 2
    return proof


def verify_proof(record_hash_hex: str, proof: list[dict], root_hex: str) -> bool:
    """Recompute the path from a record to the root; True if it matches the signed root."""
    h = leaf_hash(record_hash_hex)
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        h = node_hash(sibling, h) if step["side"] == "left" else node_hash(h, sibling)
    return h.hex() == root_hex


def locate_changed_leaves(stored: list[str], current: list[str]) -> list[int]:
    """Indices of the leaves that differ between two trees with the same shape.

    Walks down from the root and only enters subtrees whose hashes differ.
    Equal subtree hashes prove that everything below them is unchanged. This
    is the same reasoning as an inclusion proof, so a few modified records
    are found in O(k log n) comparisons.
    """
    a, b = merkle_levels(stored), merkle_levels(current)
    changed: list[int] = []

    def walk(level: int, i: int) -> None:
        if a[level][i] == b[level][i]:
            return
        if level == 0:
            changed.append(i)
            return
        for child in (2 * i, 2 * i + 1):
            if child < len(a[level - 1]):
                walk(level - 1, child)

    walk(len(a) - 1, 0)
    return changed


# ----------------------------------------------------------------------------
# Ed25519 keys
# ----------------------------------------------------------------------------
def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """SHA-256 of the raw 32-byte public key: a short ID for "who signed this"."""
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def generate_keypair(passphrase: bytes, private_path: str = PRIVATE_KEY_FILE,
                     public_path: str = PUBLIC_KEY_FILE, force: bool = False) -> str:
    """Create an Ed25519 keypair; return the public key fingerprint.

    Security concept: Ed25519 is an elliptic-curve signature scheme (Curve25519,
    ~128-bit security, deterministic nonces, so a bad RNG at signing time cannot
    leak the key as it can with ECDSA). The private key is written as PKCS#8,
    encrypted under a key derived from the passphrase, so a stolen key file is
    useless without the passphrase. The public key is plain PEM and can be
    handed to anyone who needs to verify.
    """
    if not passphrase:
        raise LedgerError("A non-empty passphrase is required to protect the private key.")
    if not force and (os.path.exists(private_path) or os.path.exists(public_path)):
        raise LedgerError(f"A ledger key already exists in '{os.path.dirname(private_path)}'. "
                          "Replacing it means older blocks no longer verify with the new key. "
                          "Use --force to overwrite.")
    key = Ed25519PrivateKey.generate()
    for path in (private_path, public_path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(private_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(passphrase)))
    try:
        os.chmod(private_path, 0o600)       # owner-only on POSIX; best effort on Windows
    except OSError:
        pass
    with open(public_path, "wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))
    return key_fingerprint(key.public_key())


def load_private_key(passphrase: bytes, path: str = PRIVATE_KEY_FILE) -> Ed25519PrivateKey:
    """Decrypt and load the signing key. Fails on a wrong passphrase."""
    if not os.path.exists(path):
        raise LedgerError(f"No private key at '{path}'. Run:  python threat_hunter_demo.py ledger keygen")
    with open(path, "rb") as f:
        data = f.read()
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError) as e:
        raise LedgerError("Could not decrypt the private key (wrong passphrase?).") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise LedgerError(f"'{path}' is not an Ed25519 private key.")
    return key


def load_public_key(path: str = PUBLIC_KEY_FILE) -> Ed25519PublicKey:
    """Load the verification key (PEM)."""
    if not os.path.exists(path):
        raise LedgerError(f"No public key at '{path}'. Run:  python threat_hunter_demo.py ledger keygen")
    with open(path, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    if not isinstance(key, Ed25519PublicKey):
        raise LedgerError(f"'{path}' is not an Ed25519 public key.")
    return key


def get_passphrase(confirm: bool = False) -> bytes:
    """Read the key passphrase from $THREAT_HUNTER_KEY_PASS, else prompt for it."""
    env = os.environ.get(PASSPHRASE_ENV)
    if env:
        return env.encode()
    try:
        pw = getpass.getpass("Ledger key passphrase: ")
        if confirm and pw != getpass.getpass("Repeat passphrase: "):
            raise LedgerError("Passphrases do not match.")
    except EOFError as e:
        raise LedgerError(f"No passphrase available (set {PASSPHRASE_ENV}).") from e
    return pw.encode()


# ----------------------------------------------------------------------------
# Hash-chained blocks
# ----------------------------------------------------------------------------
def block_header(block: dict) -> dict:
    """The part of a block that the Ed25519 signature covers."""
    return {k: block[k] for k in SIGNED_FIELDS}


def compute_block_hash(block: dict) -> str:
    """SHA-256 over the signed header plus its signature.

    The next block stores this value as `prev_hash`. Changing anything in
    block i changes its hash, which no longer matches the `prev_hash` signed
    into block i+1, so a single edit breaks every later link.
    """
    return hashlib.sha256(canonical({**block_header(block),
                                     "signature": block["signature"]})).hexdigest()


def read_chain(path: str = CHAIN_FILE) -> list[dict]:
    """Load all blocks from the append-only JSONL chain file ([] if none yet)."""
    if not os.path.exists(path):
        return []
    blocks = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                try:
                    blocks.append(json.loads(line))
                except ValueError as e:
                    raise LedgerError(f"{path}: line {n} is not valid JSON (file damaged?)") from e
    return blocks


def seal(db: sqlite3.Connection, private_key: Ed25519PrivateKey,
         chain_path: str = CHAIN_FILE, attachments: Optional[dict] = None) -> dict:
    """Hash every record, build the Merkle tree, sign the root and append a block.

    `attachments` maps file names (e.g. a generated report) to their SHA-256,
    so those files are covered by the same signature.
    """
    migrate(db)
    records = store_record_hashes(db)
    chain = read_chain(chain_path)
    block = {
        "index": len(chain),
        "session_id": uuid.uuid4().hex,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "record_count": len(records),
        "merkle_root": merkle_root([h for _, _, h in records]),
        "prev_hash": chain[-1]["block_hash"] if chain else GENESIS_HASH,
        "signer": key_fingerprint(private_key.public_key()),
        "attachments": dict(sorted((attachments or {}).items())),
    }
    block["signature"] = private_key.sign(canonical(block_header(block))).hex()
    block["block_hash"] = compute_block_hash(block)
    block["records"] = [[kind, rid, h] for kind, rid, h in records]

    os.makedirs(os.path.dirname(os.path.abspath(chain_path)), exist_ok=True)
    with open(chain_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(block) + "\n")
    db.execute("INSERT INTO ledger_blocks(session_id, idx, created, record_count, merkle_root, block_hash) "
               "VALUES (?,?,?,?,?,?)",
               (block["session_id"], block["index"], block["created"], block["record_count"],
                block["merkle_root"], block["block_hash"]))
    db.commit()
    return block


# ----------------------------------------------------------------------------
# Verification
# ----------------------------------------------------------------------------
@dataclass
class VerifyReport:
    """Result of `verify_database`: chain problems plus exactly which records changed."""
    blocks_checked: int = 0
    block_index: Optional[int] = None
    chain_errors: list[str] = field(default_factory=list)
    modified: list[tuple[str, int]] = field(default_factory=list)
    deleted: list[tuple[str, int]] = field(default_factory=list)
    inserted: list[tuple[str, int]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.chain_errors or self.modified or self.deleted or self.inserted)


def block_problems(chain: list[dict], public_key: Ed25519PublicKey) -> list[list[str]]:
    """Problems found in each block, by position in the file ([] = block is fine).

    Checks, for every block: its index (deletion/reordering), the prev-hash
    link to the block before it, its own block hash, the signer key, the
    Ed25519 signature, and that its stored record hashes rebuild the signed
    Merkle root.
    """
    fingerprint = key_fingerprint(public_key)
    problems: list[list[str]] = []
    for pos, b in enumerate(chain):
        errs: list[str] = []
        problems.append(errs)
        missing = [k for k in (*SIGNED_FIELDS, "signature", "block_hash", "records") if k not in b]
        if missing:
            errs.append(f"block at position {pos}: missing fields {missing}")
            continue
        if b["index"] != pos:
            errs.append(f"block at position {pos} claims index {b['index']} "
                        "(blocks deleted, inserted or reordered)")
        expected_prev = chain[pos - 1].get("block_hash") if pos else GENESIS_HASH
        if b["prev_hash"] != expected_prev:
            errs.append(f"chain broken between position {pos - 1} and {pos}: "
                        "prev_hash does not match the previous block")
        if compute_block_hash(b) != b["block_hash"]:
            errs.append(f"block {b['index']}: block hash mismatch (header edited)")
        if b["signer"] != fingerprint:
            errs.append(f"block {b['index']}: signed by a different key ({b['signer'][:16]}...)")
        try:
            public_key.verify(bytes.fromhex(b["signature"]), canonical(block_header(b)))
        except (InvalidSignature, ValueError):
            errs.append(f"block {b['index']}: Ed25519 signature INVALID")
        hashes = [r[2] for r in b["records"]]
        if len(hashes) != b["record_count"] or merkle_root(hashes) != b["merkle_root"]:
            errs.append(f"block {b['index']}: stored record hashes do not match the signed Merkle root")
    return problems


def verify_chain(chain: list[dict], public_key: Ed25519PublicKey) -> list[str]:
    """Check every block of the chain; return human-readable problems ([] = intact).

    Note: removing the *last* block(s) leaves a valid shorter chain. That case
    is caught by `verify_database`, because the database records which block
    it was sealed into (and, in practice, by publishing or timestamping the
    latest block hash).
    """
    return [e for errs in block_problems(chain, public_key) for e in errs]


def sealed_session(db: sqlite3.Connection) -> Optional[tuple[str, str]]:
    """(session_id, block_hash) this database was last sealed into, or None."""
    try:
        row = db.execute("SELECT session_id, block_hash FROM ledger_blocks "
                         "ORDER BY idx DESC LIMIT 1").fetchone()
    except sqlite3.OperationalError:          # table missing: never sealed
        return None
    return row


def find_block(db: sqlite3.Connection, chain: list[dict]) -> dict:
    """The chain block that this database must match."""
    sealed = sealed_session(db)
    if not sealed:
        raise LedgerError("This database has never been sealed. Run:  python threat_hunter_demo.py ledger seal")
    session_id, block_hash = sealed
    for b in chain:
        if b.get("session_id") == session_id:
            if b.get("block_hash") != block_hash:
                raise LedgerError(f"Block for session {session_id[:12]} has hash {str(b.get('block_hash'))[:16]}..., "
                                  f"but the database recorded {block_hash[:16]}... (block replaced?)")
            return b
    raise LedgerError(f"The database was sealed as session {session_id[:12]}, but that block is "
                      "missing from the chain (chain truncated or replaced?)")


def verify_database(db: sqlite3.Connection, chain: list[dict],
                    public_key: Ed25519PublicKey) -> VerifyReport:
    """Full check: the chain, then the live database against its signed block.

    If the record set has the same shape as when it was sealed, changed rows
    are found by walking the Merkle tree (`locate_changed_leaves`). If rows
    were added or deleted, the shape differs, so records are compared by
    (type, id) and reported as modified / deleted / inserted.
    """
    report = VerifyReport(blocks_checked=len(chain), chain_errors=verify_chain(chain, public_key))
    try:
        block = find_block(db, chain)
    except LedgerError as e:
        report.chain_errors.append(str(e))
        return report
    report.block_index = block["index"]

    stored = [(r[0], r[1], r[2]) for r in block["records"]]
    current = collect_records(db)
    if [(k, i) for k, i, _ in stored] == [(k, i) for k, i, _ in current]:
        changed = locate_changed_leaves([h for *_, h in stored], [h for *_, h in current])
        report.modified = [(stored[i][0], stored[i][1]) for i in changed]
    else:
        old = {(k, i): h for k, i, h in stored}
        new = {(k, i): h for k, i, h in current}
        report.deleted = sorted(old.keys() - new.keys())
        report.inserted = sorted(new.keys() - old.keys())
        report.modified = sorted(key for key in old.keys() & new.keys() if old[key] != new[key])
    return report


def prove_record(db: sqlite3.Connection, chain: list[dict], kind: str, rid: int) -> dict:
    """Build and check an inclusion proof for one record of the current database.

    Returns {block, root, record_hash, proof, included}. `included` is True
    only if the record as it is *now* hashes up to the signed root.
    """
    block = find_block(db, chain)
    hashes = [r[2] for r in block["records"]]
    labels = [(r[0], r[1]) for r in block["records"]]
    if (kind, rid) not in labels:
        raise LedgerError(f"{kind} id={rid} was not part of sealed block {block['index']}")
    table, cols = RECORD_TABLES[kind]
    row = db.execute(f"SELECT {','.join(cols)} FROM {table} WHERE id=?", (rid,)).fetchone()
    current = record_hash(kind, dict(zip(cols, row))) if row else None
    proof = merkle_proof(hashes, labels.index((kind, rid)))
    return {"block": block["index"], "root": block["merkle_root"], "record_hash": current,
            "proof": proof,
            "included": bool(current) and verify_proof(current, proof, block["merkle_root"])}


def format_report(report: VerifyReport) -> list[str]:
    """Readable lines for the CLI / demo output."""
    lines = []
    if report.ok:
        lines.append(f"PASS - {report.blocks_checked} block(s): signatures valid, chain intact, "
                     f"database matches block {report.block_index}")
        return lines
    lines.append("FAIL")
    lines += [f"   chain: {e}" for e in report.chain_errors]
    for label, items in (("modified", report.modified), ("deleted", report.deleted),
                         ("inserted", report.inserted)):
        lines += [f"   {label} {kind} id={rid}" for kind, rid in items]
    return lines


def try_auto_seal(db: sqlite3.Connection, attachments: Optional[dict] = None) -> Optional[dict]:
    """Seal during the normal pipeline if a key exists; never fails the pipeline."""
    if not os.path.exists(PRIVATE_KEY_FILE):
        print("Ledger: no Ed25519 key yet, so not sealed "
              "(enable with:  python threat_hunter_demo.py ledger keygen)")
        return None
    if not os.environ.get(PASSPHRASE_ENV) and not sys.stdin.isatty():
        print(f"Ledger: skipped sealing (set {PASSPHRASE_ENV} to seal non-interactively)")
        return None
    try:
        return seal(db, load_private_key(get_passphrase()), attachments=attachments)
    except LedgerError as e:
        print(f"Ledger: not sealed - {e}")
        return None


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def cli(argv: Optional[list[str]] = None) -> int:
    """Entry point for `threat_hunter_demo.py ledger ...`; returns an exit code."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=DB_FILE, help="evidence database (default forensics.db)")
    common.add_argument("--chain", default=CHAIN_FILE, help="chain file (default ledger/chain.jsonl)")
    common.add_argument("--private-key", default=PRIVATE_KEY_FILE)
    common.add_argument("--public-key", default=PUBLIC_KEY_FILE)

    ap = argparse.ArgumentParser(prog="threat_hunter_demo.py ledger",
                                 description="Tamper-evident evidence ledger (Merkle tree + Ed25519 + hash chain).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", parents=[common], help="create the Ed25519 signing keypair")
    k.add_argument("--force", action="store_true", help="overwrite an existing keypair")
    sub.add_parser("seal", parents=[common], help="sign the current database as a new block")
    sub.add_parser("verify", parents=[common], help="check signatures, chain and every record")
    p = sub.add_parser("proof", parents=[common], help="Merkle inclusion proof for one record")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--packet", type=int, metavar="ID")
    g.add_argument("--finding", type=int, metavar="ID")
    sub.add_parser("show", parents=[common], help="list the blocks in the chain")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "keygen":
            fp = generate_keypair(get_passphrase(confirm=True), args.private_key,
                                  args.public_key, args.force)
            print(f"Private key (encrypted): {args.private_key}")
            print(f"Public key:              {args.public_key}")
            print(f"Fingerprint (SHA-256):   {fp}")
            return 0

        if args.cmd == "show":
            for b in read_chain(args.chain):
                print(f"#{b['index']:<3} {b['created']}  records={b['record_count']:<5} "
                      f"root={b['merkle_root'][:16]}...  prev={b['prev_hash'][:12]}...")
            return 0

        if not os.path.exists(args.db):
            raise LedgerError(f"Database '{args.db}' not found. Run the pipeline first.")
        db = sqlite3.connect(args.db)
        try:
            if args.cmd == "seal":
                block = seal(db, load_private_key(get_passphrase(), args.private_key), args.chain)
                print(f"Sealed block #{block['index']}: {block['record_count']} records")
                print(f"Merkle root: {block['merkle_root']}")
                print(f"Prev hash:   {block['prev_hash']}")
                print(f"Signature:   {block['signature'][:64]}...")
                return 0

            chain = read_chain(args.chain)
            public_key = load_public_key(args.public_key)
            if args.cmd == "verify":
                report = verify_database(db, chain, public_key)
                print("\n".join(format_report(report)))
                return 0 if report.ok else 1

            kind, rid = ("packet", args.packet) if args.packet is not None else ("finding", args.finding)
            result = prove_record(db, chain, kind, rid)
            print(f"{kind} id={rid} in block #{result['block']}")
            print(f"record hash: {result['record_hash']}")
            print(f"signed root: {result['root']}")
            for step in result["proof"]:
                print(f"   sibling ({step['side']:<5}) {step['hash']}")
            print("INCLUDED - record matches the signed root" if result["included"]
                  else "NOT INCLUDED - record was modified or deleted since sealing")
            return 0 if result["included"] else 1
        finally:
            db.close()
    except LedgerError as e:
        print(f"ledger: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())

# Threat Hunter — Network Threat Hunter & PCAP Forensic Analyzer

Information Security Lab mini project. Ingests network traffic, stores it in an
indexed SQLite database, flags attacks with rule-based detection, signs every
record with HMAC-SHA256 for chain of custody, and seals forensic exports with
AES-256-GCM.

| Detection          | Rule                                   | ATT&CK technique                 | Tactic            |
|--------------------|----------------------------------------|----------------------------------|-------------------|
| SSH brute-force    | ≥ 15 SYNs to TCP/22 from one source    | T1110.001 Password Guessing      | Credential Access |
| Port scan          | ≥ 20 distinct ports probed with SYN    | T1046 Network Service Discovery  | Discovery         |
| SNMP enumeration   | ≥ 10 requests to UDP/161               | T1602.001 SNMP (MIB Dump)        | Collection        |

## Setup

```
pip install -r requirements.txt
```

## Run

Command-line pipeline (all six steps, including the tamper demo):

```
python threat_hunter_demo.py            # simulated traffic
python threat_hunter_demo.py capture.pcap   # offline PCAP (needs scapy)
python threat_hunter_demo.py live --iface Wi-Fi   # live capture (see below)
python view_db.py                       # dump tables to database_view.txt
```

### Web console

The console runs at <http://127.0.0.1:5050> and can be viewed in two places.

**Inside VS Code**: press `Ctrl+Shift+B`, or run the task
*Terminal → Run Task → Threat Hunter: open in VS Code*. The server starts and
the console opens in a VS Code tab (Simple Browser).

**In your web browser**: any of:

- `F5` → *Threat Hunter: open in browser* (Run and Debug panel, with breakpoints)
- *Terminal → Run Task → Threat Hunter: open in browser*
- `python web_ui/app.py --open browser`
- `web_ui\run_ui.bat` (asks VS Code or browser) / `web_ui/run_ui.sh`

`python web_ui/app.py` alone starts the server without opening anything. If the
server is already running, launching again just reuses it. Set
`THREAT_HUNTER_DEBUG=1` to enable the Flask debugger (the server only listens on
localhost).

## Live capture

Live mode sniffs real packets from a network interface and runs the **same**
pipeline on them: SQLite → detection rules → HMAC signing → AES-GCM export →
tamper demo. Each capture is saved to `captures/live_<timestamp>.pcap`, and its
SHA-256 is appended to `captures/ingest_log.jsonl`.

### One-time setup

- **Windows:** install [Npcap](https://npcap.com/#download). Keep *WinPcap
  API-compatible mode* and *Support loopback traffic* ticked, and leave
  *Restrict driver access to Administrators* unticked. Then reopen the
  terminal or VS Code.
- **Linux:** run with `sudo`, or let the venv's Python capture without root:
  `sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"`
- **macOS:** run with `sudo`, or install Wireshark's ChmodBPF helper.

If capture isn't possible, live mode stops with these instructions instead of
a stack trace.

### From the command line

```
python threat_hunter_demo.py live --list                          # show interfaces
python threat_hunter_demo.py live --iface Wi-Fi --duration 30     # capture, then analyze
python threat_hunter_demo.py live --iface Wi-Fi --duration 0 --stream   # until Ctrl+C, alerts as they fire
```

While capturing, the CLI shows elapsed time, packet count and packets/second.
`--stream` runs the detection rules every 2 s on the packets captured so far,
so alerts appear during the capture. `--filter "tcp or udp"` applies a BPF
filter.

### From the dashboard

Click **Live capture** in the top bar, pick an interface and a duration, and
press **Start capture**. The dialog shows live packet counts, the packet rate
and streamed alerts. When the capture ends, the dashboard reloads with the live
data. You can close the dialog during a capture; the button keeps pulsing until
it finishes.

### Seeing detections on your own machine

Normal traffic rarely trips the rules. To watch them fire, capture on the
**loopback** interface and generate the three attack patterns against
`127.0.0.1` (the generator refuses any other target):

```
python threat_hunter_demo.py live --iface loopback --duration 20 --stream
python live_traffic_generator.py          # in a second terminal
```

In the dashboard, choose the loopback interface and click **Generate test
traffic** while it captures.

## Tamper-evident evidence ledger (Merkle tree + Ed25519)

**Why:** HMAC is symmetric. Anyone who can verify a tag holds the key and can
forge one too, so HMAC gives integrity but **not non-repudiation**. The ledger
(`ledger.py`) adds public-key signatures on top of the existing HMAC tags:

1. **Record hash:** SHA-256 of each packet/finding row in canonical form
   (sorted-key JSON), stored in a `record_hash` column.
2. **Merkle tree:** built over all record hashes of a session, with
   RFC 6962 domain separation (`0x00` leaf / `0x01` node) and no odd-leaf
   duplication. One 32-byte root commits to every record.
3. **Ed25519 signature:** the root is signed with the investigator's private
   key. The key file is encrypted with a passphrase, and anyone with the
   public key can verify.
4. **Hash chain:** each block stores the previous block's hash, so deleting,
   inserting or reordering sessions breaks the chain. Blocks are appended to
   `ledger/chain.jsonl`, outside the DB, because `forensics.db` is rebuilt on
   every run. The DB keeps a copy of its own block in `ledger_blocks`, which
   also catches a truncated chain.

```
python threat_hunter_demo.py ledger keygen          # once: keys/ledger_private.pem (encrypted) + keys/ledger_public.pem
python threat_hunter_demo.py                        # pipeline now seals automatically after the HMAC step
python threat_hunter_demo.py ledger seal            # or seal the current forensics.db manually
python threat_hunter_demo.py ledger verify          # signatures + chain + every record (exit 1 if tampered)
python threat_hunter_demo.py ledger proof --packet 5   # Merkle inclusion proof for one record
python threat_hunter_demo.py ledger show            # list blocks
```

The passphrase is prompted for, or read from `THREAT_HUNTER_KEY_PASS`. If any
row is changed, `verify` walks down the Merkle tree and names exactly which
records changed:

```
FAIL
   modified packet id=5
```

Keep `keys/ledger_private.pem` and your passphrase private. Share only
`ledger_public.pem`.

### In the dashboard (sidebar → **Ledger**)

1. **Create signing key** (first time) or **Unlock key**, and enter the
   passphrase. The decrypted key is held only in the server's memory.
2. Click **Re-ingest** in the top bar. While the key is unlocked, every
   ingest and live capture is sealed automatically, and a new block appears
   in the **Hash chain** strip. **Seal current capture** seals manually.
3. **Verify ledger** (or the top-bar **Verify**) checks the signatures, the
   chain links and every record.
4. Demos:
   - **Evidence → Modify evidence**: the ledger panel lists the exact
     modified records. Click one to see its Merkle proof fail.
   - **Delete a block (tamper demo)**: the chain turns red at the broken
     link. **Restore chain** undoes it.
   - **Merkle inclusion proof**: enter a packet/finding id to see every hash
     on the path from the record to the signed root.

## MITRE ATT&CK mapping, attack timeline and Navigator layer

`attack_mapper.py` places every detection in the shared vocabulary analysts
use. A **tactic** is the attacker's goal at that stage (*why*), and a
**technique** is how they achieve it (*how*):

1. **Mapping:** each rule maps to a technique and its tactic, with a written
   reason (e.g. Port Scan → T1046 Network Service Discovery → Discovery).
   Findings from a rule with no mapping are listed as *unmapped*, not dropped.
2. **Attack timeline:** for each finding, the first and last packet *that
   the rule counted* (the same SQL predicate), the packet count and the rate.
   A dense burst of ticks indicates an automated tool.
3. **Kill chain:** per victim, the stages in the order they happened. ATT&CK's
   column order is not a strict timeline, so tactics are grouped into phases
   (Reconnaissance → Gain access → Establish foothold → Move laterally → Act on
   objectives, simplified from the Unified Kill Chain). In the simulated
   capture, the brute force comes *before* the scan, from three different IPs,
   so it is flagged "out of kill-chain order, likely independent actors".
4. **Navigator layer:** exported in ATT&CK Navigator layer format 4.5. Score
   = highest severity (1 low, 2 medium, 3 high). Parents of sub-techniques
   are expanded so T1110.001 is visible.
5. **Signed report:** `reports/attack_navigator_layer.json` and
   `reports/attack_report.json` are serialised deterministically (sorted
   keys, no timestamps), so the same evidence always gives the same SHA-256.
   When a capture is sealed, these hashes go into the Ed25519-signed ledger
   block as `attachments`. Editing the exported file is detected, and forging
   the hash in the block breaks the signature.

```
python threat_hunter_demo.py attack            # timeline + kill chain, writes reports/
python threat_hunter_demo.py attack --verify   # report files vs. hashes in the signed block (exit 1 if edited)
```

The normal pipeline runs this automatically as **STEP 4b**, before sealing.

### In the dashboard (sidebar → **ATT&CK**)

- **ATT&CK matrix:** all 14 Enterprise tactics, with the detected techniques
  coloured by severity. Click a technique (or a timeline bar) to see why it
  was mapped and which findings support it.
- **Attack timeline:** bars from the first to the last triggering packet, one
  tick per packet, a numbered storyline and the kill-chain verdict per victim.
- **Navigator layer & signed report:** download the layer or report, then
  **Verify report signature**. To see it on the official matrix, open
  <https://mitre-attack.github.io/attack-navigator/> → *Open Existing Layer* →
  *Upload from local*.
- **Report tamper simulation:** **Edit layer file** downgrades the most severe
  technique to score 1 ("benign administrative activity"), and verification
  names the modified file. **Regenerate from evidence** rebuilds identical
  bytes, so it verifies again.
- **Evidence → Modify evidence** shows the opposite case: the signed report
  file is unchanged, but it *no longer matches the current evidence*.

## Tests

```
python -m pytest -v            # or: python -m unittest discover -s tests -v
```

The real loopback capture test runs only when a capture driver is available.
Otherwise it is skipped.

## Author

Anivi Nama

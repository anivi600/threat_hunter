<div align="center">

# 🛡️ Threat Hunter

### Network Threat Hunter & PCAP Forensic Analyzer

**Capture network traffic → detect attacks → map them to MITRE ATT&CK → seal the evidence so any tampering can be proven.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-indexed-003B57?logo=sqlite&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-live%20%26%20PCAP-2E8B57)
![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20Ed25519%20%7C%20HMAC--SHA256-8A2BE2)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-C8102E)
![Tests](https://img.shields.io/badge/tests-69%20passed-brightgreen)

### 🌐 [**Live demo → threat-hunter-ten.vercel.app**](https://threat-hunter-ten.vercel.app)

</div>

---

## 📌 Overview

**Threat Hunter** is a full-stack security tool for blue teams and digital forensics. It takes network traffic from a simulated dataset, an offline `.pcap` file, or **live packet capture** from a real network interface, and runs it through a forensic pipeline:

1. **Detects** SSH brute-force, port scans and SNMP enumeration with SQL detection rules on an indexed database.
2. **Maps** each detection to **MITRE ATT&CK** techniques and tactics, builds an attack timeline and kill-chain view, and exports an **ATT&CK Navigator layer**.
3. **Protects the evidence** in layers: per-record HMAC-SHA256, an **AES-256-GCM** encrypted export, and a **Merkle-tree + Ed25519 signed, hash-chained ledger** that can name the exact record that was altered.
4. **Shows all of this** in an interactive web dashboard with live alerts while packets are captured.

> Most student IDS projects stop at "an alert fired". Threat Hunter also covers what happens next in an investigation: it shows that the evidence behind the alert has not been changed.

---

## ✨ Key Features

| Area | What it does |
|---|---|
| 🔴 **Live capture** | Sniffs real interfaces (Wi-Fi, Ethernet, loopback) with Scapy, with streamed detections every 2 s, BPF filters and live packet-rate stats. Each capture is saved as a PCAP and its SHA-256 is logged. |
| 📂 **Offline PCAP analysis** | Runs the same pipeline on any `.pcap` file. |
| 🧠 **Rule-based detection** | Indexed SQLite and SQL rules: brute force, port scan, SNMP enumeration, each with a severity. |
| 🎯 **MITRE ATT&CK mapping** | Technique and tactic per detection, with a written reason, an attack timeline, kill-chain ordering per victim, and a Navigator layer export (v4.5). |
| 🔏 **Chain of custody** | Every packet and finding is signed with HMAC-SHA256, and integrity can be verified on demand. |
| 🔐 **Confidential export** | The forensic export is sealed with AES-256-GCM (authenticated encryption) and verified on decrypt. |
| ⛓️ **Tamper-evident ledger** | RFC 6962-style Merkle tree, an Ed25519-signed root (non-repudiation), a hash chain across sessions, and Merkle inclusion proofs. |
| 🧪 **Built-in tamper demos** | Modify evidence, delete a ledger block or edit a signed report, then watch verification fail and name the exact change. |
| 📊 **Web dashboard** | Flask REST API (29 endpoints) with a single-page UI: packets, findings, ATT&CK matrix, timeline, ledger chain and live-capture console. |
| ✅ **Tested** | 69 automated tests (pytest) cover the pipeline, ledger, ATT&CK mapper, live capture and web API. |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Simulated traffic] --> P
    B[Offline .pcap] --> P
    C[Live interface<br/>Scapy / Npcap] --> P
    P[Parser] --> DB[(Indexed SQLite<br/>forensics.db)]
    DB --> R[Detection rules<br/>SQL]
    R --> H[HMAC-SHA256<br/>sign every row]
    R --> M[MITRE ATT&CK mapper<br/>timeline + kill chain]
    M --> N[Navigator layer<br/>+ signed report]
    H --> L[Merkle tree → Ed25519 signature<br/>→ hash-chained ledger]
    N --> L
    H --> E[AES-256-GCM<br/>encrypted export]
    L --> V{Verify / tamper demo}
    E --> V
    DB --> UI[Flask API + Web dashboard]
    L --> UI
    M --> UI
```

### Detection rules → ATT&CK

| Detection | Rule | ATT&CK technique | Tactic | Severity |
|---|---|---|---|---|
| SSH brute-force | ≥ 15 SYNs to TCP/22 from one source | T1110.001 Password Guessing | Credential Access | HIGH |
| Port scan | ≥ 20 distinct ports probed with SYN | T1046 Network Service Discovery | Discovery | MEDIUM |
| SNMP enumeration | ≥ 10 requests to UDP/161 | T1602.001 SNMP (MIB Dump) | Collection | MEDIUM |

### Why both HMAC *and* Ed25519?

HMAC is symmetric: anyone who can verify a tag holds the key and can forge one too. That gives **integrity** but not **non-repudiation**. The ledger adds a public-key layer on top. The investigator signs a Merkle root over every record with a private key, so anyone holding the public key can verify the evidence, and only the key owner can produce a valid signature. Each block also stores the hash of the previous block, so deleting, inserting or reordering capture sessions is detected.

---

## 🧰 Tech Stack

- **Language:** Python 3
- **Backend:** Flask (REST API)
- **Frontend:** HTML, CSS and vanilla JavaScript (single-page dashboard, light/dark theme)
- **Packet capture:** Scapy (+ Npcap on Windows)
- **Storage:** SQLite with indexes
- **Cryptography:** `cryptography` library: AES-256-GCM, Ed25519, SHA-256, HMAC-SHA256, encrypted PEM keys
- **Threat intel framework:** MITRE ATT&CK Enterprise matrix and ATT&CK Navigator layer format
- **Testing:** pytest

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.10+**
- **Git**
- *(Optional, for live capture only)*: [Npcap](https://npcap.com/#download) on Windows, or root / `CAP_NET_RAW` on Linux and macOS

### 1. Clone and install

```bash
git clone https://github.com/anivi600/threat_hunter.git
cd threat_hunter/threat_hunter_demo-main

# create and activate a virtual environment
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Run the web dashboard (recommended)

```bash
python web_ui/app.py --open browser
```

The dashboard opens at **http://127.0.0.1:5050**. You can also use the launchers `web_ui\run_ui.bat` (Windows) and `web_ui/run_ui.sh` (macOS/Linux). In VS Code, press `Ctrl+Shift+B` to open the dashboard in a VS Code tab.

### 3. Or run the full pipeline from the command line

```bash
python threat_hunter_demo.py                 # simulated traffic: no capture driver needed
python threat_hunter_demo.py capture.pcap    # analyze an offline PCAP
python view_db.py                            # dump the SQLite tables to database_view.txt
```

The run prints each stage, ending with the tamper-detection demo:

```
STEP 1: Ingest traffic
STEP 2: Parse into SQLite database
STEP 3: Run detection rules
STEP 4: Sign evidence with HMAC-SHA256 (chain of custody)
STEP 4b: Map detections to MITRE ATT&CK + attack timeline
STEP 5: Encrypt forensic export with AES-GCM
STEP 6: Tamper detection demo
```

---

## 🎬 A 2-minute demo

1. Start the dashboard: `python web_ui/app.py --open browser`
2. **Ledger** → **Create signing key** → enter a passphrase.
3. Click **Re-ingest**. Packets load, alerts fire and a signed block is added to the hash chain.
4. **ATT&CK** shows the detected techniques on the matrix, the attack timeline and the kill-chain verdict.
5. **Evidence → Modify evidence** → **Verify ledger**. Verification fails and names the exact packet that was changed.
6. **Delete a block (tamper demo)**. The chain turns red at the broken link. **Restore chain** repairs it.

### Seeing real detections on your own machine

Capture on the loopback interface and generate safe attack traffic against `127.0.0.1` (the generator refuses any other target):

```bash
python threat_hunter_demo.py live --iface loopback --duration 20 --stream
python live_traffic_generator.py        # in a second terminal
```

Alerts stream in during the capture. You can do the same from the dashboard with **Live capture → Generate test traffic**.

---

## 🖥️ CLI Reference

```bash
# Live capture
python threat_hunter_demo.py live --list                              # list interfaces
python threat_hunter_demo.py live --iface Wi-Fi --duration 30         # capture, then analyze
python threat_hunter_demo.py live --iface Wi-Fi --duration 0 --stream # until Ctrl+C, streaming alerts
python threat_hunter_demo.py live --iface Wi-Fi --filter "tcp or udp" # BPF filter

# Evidence ledger (Merkle + Ed25519 + hash chain)
python threat_hunter_demo.py ledger keygen          # create an encrypted signing key (once)
python threat_hunter_demo.py ledger seal            # seal the current capture
python threat_hunter_demo.py ledger verify          # verify signatures, chain and every record (exit 1 if tampered)
python threat_hunter_demo.py ledger proof --packet 5   # Merkle inclusion proof for one record
python threat_hunter_demo.py ledger show            # list blocks

# MITRE ATT&CK
python threat_hunter_demo.py attack                 # timeline + kill chain, writes reports/
python threat_hunter_demo.py attack --verify        # check report files against the signed ledger block
```

The ledger passphrase is prompted for, or read from the `THREAT_HUNTER_KEY_PASS` environment variable. Set `THREAT_HUNTER_DEBUG=1` to enable the Flask debugger.

### Live-capture setup

- **Windows:** install [Npcap](https://npcap.com/#download). Keep *WinPcap API-compatible mode* and *Support loopback traffic* ticked, and leave *Restrict driver access to Administrators* unticked.
- **Linux:** run with `sudo`, or `sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"`
- **macOS:** run with `sudo`, or install Wireshark's ChmodBPF helper.

If capture isn't possible, the tool prints setup instructions instead of a stack trace.

---

## ☁️ Deployment (Vercel)

The dashboard is deployed as a serverless Flask function on Vercel: **https://threat-hunter-ten.vercel.app**

```bash
cd threat_hunter_demo-main
npx vercel deploy --prod
```

In the hosted demo:
- All files the app writes go to `/tmp/threat_hunter`, the only writable path on Vercel. This is set in `paths.py`, and you can override it with `THREAT_HUNTER_DATA_DIR`.
- Detection, ATT&CK mapping, HMAC verification, AES-GCM export, the Ed25519 ledger and all tamper demos work.
- Live capture is disabled, because serverless functions can't sniff network interfaces. Run the app locally for that.
- Data is temporary: the database rebuilds from the simulated capture whenever the server instance restarts.

---

## 🧪 Running Tests

```bash
cd threat_hunter_demo-main
python -m pytest -v
```

```
69 passed, 1 skipped
```

The real-loopback capture test runs only when a capture driver is installed. Otherwise it is skipped.

---

## 📁 Project Structure

```
threat_hunter_demo-main/
├── threat_hunter_demo.py     # Core pipeline: ingest → SQLite → rules → HMAC → AES-GCM → tamper demo
├── live_capture.py           # Live sniffing with Scapy, streaming detection, PCAP + SHA-256 ingest log
├── live_traffic_generator.py # Safe loopback-only generator for the three attack patterns
├── ledger.py                 # Merkle tree, Ed25519 signing, hash chain, inclusion proofs
├── attack_mapper.py          # MITRE ATT&CK mapping, timeline, kill chain, Navigator layer
├── view_db.py                # Dumps the forensic database to text
├── main.py                   # CLI entry point
├── web_ui/
│   ├── app.py                # Flask REST API (status, ingest, verify, ledger, ATT&CK, live capture)
│   └── static/               # Single-page dashboard (HTML, CSS, JS)
├── tests/                    # pytest suite (pipeline, ledger, ATT&CK, live capture, web API)
├── reports/                  # Generated ATT&CK Navigator layer + attack report
├── captures/                 # Saved live PCAPs + SHA-256 ingest log
└── requirements.txt
```

📖 For a deeper walkthrough of every subsystem, see [`threat_hunter_demo-main/README.md`](threat_hunter_demo-main/README.md) and the project report (`Threat_Hunter_Mini_Project_Final_Report_Corrected.docx`).

---

## 💡 What This Project Demonstrates

- **Network security:** packet capture, TCP/UDP protocol analysis, and detecting reconnaissance and credential attacks.
- **Applied cryptography:** choosing the right primitive for each goal: HMAC for integrity, AES-GCM for confidentiality and authenticity, Ed25519 for non-repudiation, and Merkle trees and hash chains for tamper evidence.
- **Threat intelligence:** using MITRE ATT&CK the way SOC analysts do, including Navigator interoperability.
- **Digital forensics:** chain of custody, reproducible (deterministic) signed reports, and tamper localization down to a single record.
- **Full-stack engineering:** a Python backend, a REST API, an interactive frontend, a CLI, cross-platform launchers and an automated test suite.

---

## ⚠️ Disclaimer

This project is for **education and defensive security**. The traffic generator only targets `127.0.0.1`. Capture traffic only on networks you own or are authorized to monitor. The HMAC and AES keys in `threat_hunter_demo.py` are fixed demo values. Replace them before using the tool on real evidence.

---

## 👤 Author

**Anivi Nama**
Information Security Lab: Mini Project

⭐ If you found this project interesting, consider starring the repo!

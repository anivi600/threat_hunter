"""
Live capture mode for the Threat Hunter pipeline.

Sniffs real packets from a network interface with Scapy, saves them to a PCAP
under captures/, records the file's SHA-256 in captures/ingest_log.jsonl, and
then runs the exact same analysis as offline runs (SQLite -> rules -> HMAC ->
AES-GCM export). With --stream, the detection rules also run every couple of
seconds on the packets captured so far, so alerts appear during the capture.

Run:  python threat_hunter_demo.py live --list
      python threat_hunter_demo.py live --iface Wi-Fi --duration 30 --stream
      (or call this file directly: python live_capture.py --iface Wi-Fi ...)

Windows needs Npcap (https://npcap.com). Linux needs root or CAP_NET_RAW.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import textwrap
import threading
import time
from collections import Counter, deque
from datetime import datetime
from typing import Any, Callable, Optional

import threat_hunter_demo as pipeline

CAPTURE_DIR = os.path.join(pipeline.DATA_DIR, "captures")
INGEST_LOG = os.path.join(CAPTURE_DIR, "ingest_log.jsonl")
STREAM_INTERVAL = 2.0          # seconds between in-capture detection passes


class CaptureError(RuntimeError):
    """A capture problem with a message meant for the user (no stack trace needed)."""


# ----------------------------------------------------------------------------
# Environment checks and interfaces
# ----------------------------------------------------------------------------
def _scapy():
    try:
        return pipeline.load_scapy()
    except RuntimeError as e:
        raise CaptureError(f"{e}\n  Install it into the project venv:  pip install scapy") from e


def permission_help() -> str:
    """Platform-specific instructions for enabling packet capture."""
    system = platform.system()
    if system == "Windows":
        return ("Packet capture on Windows needs the Npcap driver.\n"
                "  1. Download and run the installer from https://npcap.com/#download\n"
                "  2. Keep 'Install Npcap in WinPcap API-compatible Mode' and\n"
                "     'Support loopback traffic' ticked, and leave\n"
                "     'Restrict Npcap driver's access to Administrators only' unticked.\n"
                "  3. Close and reopen this terminal / VS Code, then try again.")
    if system == "Darwin":
        return ("Packet capture on macOS needs read access to /dev/bpf*.\n"
                "  Run with sudo, or install Wireshark's 'ChmodBPF' helper.")
    return ("Packet capture on Linux needs root or the CAP_NET_RAW capability.\n"
            "  Either run with sudo, or grant the venv's Python the capability once:\n"
            "    sudo setcap cap_net_raw,cap_net_admin=eip \"$(readlink -f .venv/bin/python)\"")


def check_capture_available() -> None:
    """Raise CaptureError with fix-it instructions if this machine cannot sniff."""
    if os.environ.get("VERCEL"):
        raise CaptureError("Live capture is disabled in the hosted demo: serverless "
                           "functions cannot sniff network interfaces.\n"
                           "Clone the repo and run it locally to capture real traffic.")
    scapy = _scapy()
    if platform.system() == "Windows" and not scapy.conf.use_pcap:
        raise CaptureError("Npcap is not installed, so live capture is unavailable.\n"
                           + permission_help())


def list_interfaces() -> list[dict[str, Any]]:
    """Return capturable interfaces as {name, description, ip, default}."""
    scapy = _scapy()
    default = scapy.conf.iface
    out = []
    for iface in scapy.get_working_ifaces():
        out.append({
            "name": iface.name,
            "description": iface.description,
            "ip": iface.ip or "",
            "default": iface == default,
        })
    out.sort(key=lambda i: (not i["default"], not i["ip"] or i["ip"].startswith("169.254"), i["name"].lower()))
    return out


def resolve_interface(name: Optional[str]):
    """Match a user-supplied interface name/description/IP to a Scapy interface."""
    scapy = _scapy()
    if not name:
        return scapy.conf.iface
    wanted = name.strip().lower()
    if wanted in ("lo", "loopback"):           # Npcap: \Device\NPF_Loopback, Linux: lo
        wanted = str(scapy.conf.loopback_name).lower()
    for iface in scapy.get_working_ifaces():
        if wanted in (iface.name.lower(), (iface.description or "").lower(),
                      (iface.ip or "").lower(), str(iface.network_name).lower()):
            return iface
    names = ", ".join(f"'{i['name']}'" for i in list_interfaces())
    raise CaptureError(f"Interface '{name}' not found. Available: {names}\n"
                       "  List them with:  python threat_hunter_demo.py live --list")


# ----------------------------------------------------------------------------
# Capture session
# ----------------------------------------------------------------------------
class LiveCapture:
    """One live capture: sniff in the background, track stats, optionally stream detections."""

    def __init__(self, iface: Optional[str] = None, duration: float = 30.0,
                 bpf: Optional[str] = None, stream: bool = False) -> None:
        self.scapy = _scapy()
        check_capture_available()
        self.iface = resolve_interface(iface)
        self.duration = duration if duration and duration > 0 else None
        self.bpf = bpf
        self.stream = stream

        self.raw: list[Any] = []             # scapy packets, written to the PCAP
        self.packets: list[dict] = []        # pipeline packet dicts
        self.alerts: list[dict] = []         # streamed detections, in order of discovery
        self._alert_keys: set[tuple] = set()
        self._recent: deque[float] = deque()  # arrival times in the last second (for pps)
        self.src_counts: Counter[str] = Counter()
        self.proto_counts: Counter[str] = Counter()
        self.rate_history: list[int] = []    # packets per one-second slot, for the sparkline
        self._rate_mark = (0.0, 0)           # (time, frame count) at the last slot boundary
        self.started_at = 0.0
        self.ended_at = 0.0
        self._sniffer = None
        self._stop = threading.Event()
        self.error: Optional[str] = None

    # -- stats ---------------------------------------------------------------
    @property
    def interface_label(self) -> str:
        return self.iface.name if hasattr(self.iface, "name") else str(self.iface)

    @property
    def elapsed(self) -> float:
        end = self.ended_at or time.time()
        return max(0.0, end - self.started_at) if self.started_at else 0.0

    @property
    def pps(self) -> float:
        """Packets per second over the last second."""
        now = time.time()
        while self._recent and now - self._recent[0] > 1.0:
            self._recent.popleft()
        return float(len(self._recent))

    @property
    def flagged_sources(self) -> set[str]:
        return {a["attacker"] for a in self.alerts}

    def recent_packets(self, n: int = 14) -> list[dict]:
        """The last n IP packets, newest first, with a sequence number and capture-relative time."""
        total = len(self.packets)
        out = []
        for seq in range(total - 1, max(-1, total - 1 - n), -1):
            p = self.packets[seq]
            out.append({**p, "seq": seq + 1, "t": round(p["ts"] - self.started_at, 3)})
        return out

    def top_sources(self, n: int = 6) -> list[dict]:
        flagged = self.flagged_sources
        return [{"ip": ip, "count": c, "flagged": ip in flagged}
                for ip, c in self.src_counts.most_common(n)]

    def _sample_rate(self) -> None:
        """Close one-second rate slots that have fully elapsed."""
        now = time.time()
        mark_t, mark_n = self._rate_mark
        if not mark_t:
            self._rate_mark = (self.started_at, 0)
            return
        while now - mark_t >= 1.0:
            # frames seen since the mark are attributed to the first open slot (good enough for a sparkline)
            count = len(self.raw)
            self.rate_history.append(count - mark_n)
            mark_t, mark_n = mark_t + 1.0, count
        self._rate_mark = (mark_t, mark_n)

    @property
    def running(self) -> bool:
        return bool(self._sniffer and self._sniffer.running) and not self._stop.is_set()

    # -- lifecycle -----------------------------------------------------------
    def _on_packet(self, p) -> None:
        self.raw.append(p)
        self._recent.append(time.time())
        pkt = pipeline.packet_from_scapy(p, self.scapy, include_ipv6=True)
        if pkt:
            self.packets.append(pkt)
            self.src_counts[pkt["src"]] += 1
            self.proto_counts[pkt["proto"]] += 1

    def start(self) -> None:
        """Begin sniffing in a background thread."""
        self._sniffer = self.scapy.AsyncSniffer(iface=self.iface, filter=self.bpf,
                                                prn=self._on_packet, store=False)
        self.started_at = time.time()
        try:
            self._sniffer.start()
            time.sleep(0.3)                       # let the thread open the device
        except PermissionError as e:
            raise CaptureError(f"Permission denied opening '{self.interface_label}'.\n"
                               + permission_help()) from e
        exc = self._sniffer.exception
        if exc is not None:
            raise self._translate(exc)

    def stop(self) -> None:
        """Stop sniffing (safe to call more than once)."""
        if self._stop.is_set():
            return
        self._stop.set()
        self.ended_at = time.time()
        if self._sniffer is not None:
            try:
                self._sniffer.stop(join=True)
            except Exception as e:                # sniffer died earlier
                if not self.error:
                    self.error = str(self._translate(e))

    def _translate(self, exc: BaseException) -> CaptureError:
        msg = str(exc)
        if isinstance(exc, PermissionError) or "permission" in msg.lower() or "denied" in msg.lower():
            return CaptureError(f"Permission denied capturing on '{self.interface_label}'.\n"
                                + permission_help())
        if "winpcap" in msg.lower() or "npcap" in msg.lower() or "layer 2" in msg.lower():
            return CaptureError("Npcap is not available.\n" + permission_help())
        return CaptureError(f"Capture on '{self.interface_label}' failed: {msg}")

    def wait(self, on_tick: Optional[Callable[["LiveCapture", list[dict]], None]] = None,
             tick: float = 0.5) -> None:
        """Block until the duration elapses, stop() is called, or Ctrl+C; then stop."""
        next_stream = time.time() + STREAM_INTERVAL
        try:
            while not self._stop.is_set():
                if self.duration and self.elapsed >= self.duration:
                    break
                if self._sniffer.exception is not None:
                    self.error = str(self._translate(self._sniffer.exception))
                    break
                self._sample_rate()
                new_alerts: list[dict] = []
                if self.stream and time.time() >= next_stream:
                    new_alerts = self.detect_now()
                    next_stream = time.time() + STREAM_INTERVAL
                if on_tick:
                    on_tick(self, new_alerts)
                time.sleep(tick)
        finally:
            self.stop()

    # -- streaming detection -------------------------------------------------
    def detect_now(self) -> list[dict]:
        """Run the normal detection rules on packets so far; return alerts not seen before."""
        snapshot = list(self.packets)
        if not snapshot:
            return []
        db = pipeline.build_database(snapshot, ":memory:")
        try:
            findings = pipeline.detect_attacks(db)
        finally:
            db.close()
        fresh = []
        for attack, attacker, target, detail, severity in findings:
            key = (attack, attacker, target)
            if key in self._alert_keys:
                continue
            self._alert_keys.add(key)
            alert = {"attack": attack, "attacker": attacker, "target": target,
                     "detail": detail, "severity": severity,
                     "at": round(self.elapsed, 1)}
            self.alerts.append(alert)
            fresh.append(alert)
        return fresh

    # -- saving --------------------------------------------------------------
    def save(self) -> dict[str, Any]:
        """Write the PCAP, hash it with SHA-256, append to the ingest log; return the entry."""
        os.makedirs(CAPTURE_DIR, exist_ok=True)
        stamp = datetime.fromtimestamp(self.started_at).strftime("%Y%m%d_%H%M%S")
        path = os.path.join(CAPTURE_DIR, f"live_{stamp}.pcap")
        self.scapy.wrpcap(path, self.raw)
        entry = {
            "file": os.path.relpath(path, pipeline.DATA_DIR).replace("\\", "/"),
            "sha256": sha256_file(path),
            "mode": "live",
            "interface": self.interface_label,
            "bpf_filter": self.bpf,
            "started": datetime.fromtimestamp(self.started_at).isoformat(timespec="seconds"),
            "ended": datetime.fromtimestamp(self.ended_at or time.time()).isoformat(timespec="seconds"),
            "frames_captured": len(self.raw),
            "ip_packets": len(self.packets),
        }
        append_ingest_log(entry)
        return entry


def sha256_file(path: str) -> str:
    """SHA-256 of a file, read in chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def append_ingest_log(entry: dict[str, Any]) -> None:
    os.makedirs(CAPTURE_DIR, exist_ok=True)
    with open(INGEST_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


SOURCE_FILE = os.path.join(CAPTURE_DIR, "current_source.json")


def write_source(info: dict[str, Any]) -> None:
    """Record what forensics.db was built from, for the dashboard's source label."""
    os.makedirs(CAPTURE_DIR, exist_ok=True)
    with open(SOURCE_FILE, "w", encoding="utf-8") as f:
        json.dump(info, f)


def ingest_packets(pkts: list[dict]) -> int:
    """Store + detect + sign into forensics.db (same steps as the web 're-ingest'); return #findings."""
    db = pipeline.build_database(pkts)
    findings = pipeline.detect_attacks(db)
    pipeline.sign_everything(db, findings)
    db.close()
    return len(findings)


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def _format_packet(p: dict, flagged: set[str]) -> str:
    mark = "!" if p["src"] in flagged else " "
    return (f" {mark}{p['t']:>8.3f}s  {p['src']:>15}:{p['sport']:<5} -> "
            f"{p['dst']:>15}:{p['dport']:<5} {p['proto']:<5} {p['flags'] or '-':<7} {p['size']:>5} B")


class _PacketPrinter:
    """Prints newly captured packets on each tick (capped so busy links stay readable)."""

    MAX_PER_TICK = 25

    def __init__(self) -> None:
        self.printed = 0

    def __call__(self, cap: LiveCapture, new_alerts: list[dict]) -> None:
        total = len(cap.packets)
        new = total - self.printed
        if new > 0:
            sys.stdout.write("\r" + " " * 78 + "\r")
            shown = cap.recent_packets(min(new, self.MAX_PER_TICK))[::-1]
            if new > self.MAX_PER_TICK:
                print(f"   ... {new - self.MAX_PER_TICK} more packets ...")
            flagged = cap.flagged_sources
            for p in shown:
                print(_format_packet(p, flagged))
            self.printed = total
        _print_progress(cap, new_alerts)


def _print_progress(cap: LiveCapture, new_alerts: list[dict]) -> None:
    for a in new_alerts:
        sys.stdout.write("\r" + " " * 78 + "\r")
        print(f"  ALERT +{a['at']:>5.1f}s  [{a['severity']:<6}] {a['attack']:<17} "
              f"{a['attacker']} -> {a['target']}  ({a['detail']})")
    limit = f"/{cap.duration:.0f}s" if cap.duration else "s (Ctrl+C to stop)"
    sys.stdout.write(f"\r  {cap.elapsed:5.1f}{limit}   packets: {len(cap.raw):>7,}   "
                     f"rate: {cap.pps:>6.0f} pkt/s   ")
    sys.stdout.flush()


def cli(argv: Optional[list[str]] = None) -> int:
    """Entry point for `threat_hunter_demo.py live ...`; returns an exit code."""
    ap = argparse.ArgumentParser(prog="threat_hunter_demo.py live",
                                 description="Capture live traffic and run the Threat Hunter pipeline on it.")
    ap.add_argument("--iface", help="interface name, description or IP (default: system default)")
    ap.add_argument("--duration", type=float, default=30,
                    help="seconds to capture; 0 = until Ctrl+C (default 30)")
    ap.add_argument("--filter", dest="bpf", help="optional BPF filter, e.g. 'tcp or udp'")
    ap.add_argument("--show-packets", action="store_true",
                    help="print each captured packet (src -> dst, protocol, flags, size) as it arrives")
    ap.add_argument("--stream", action="store_true",
                    help="run detection rules during the capture and print alerts as they fire")
    ap.add_argument("--list", action="store_true", help="list capturable interfaces and exit")
    args = ap.parse_args(argv)

    try:
        if args.list:
            check_capture_available()
            for i in list_interfaces():
                mark = "*" if i["default"] else " "
                print(f" {mark} {i['name']:<32} {i['ip']:<16} {i['description']}")
            print("\n * = default.  Use the name with --iface.")
            return 0

        cap = LiveCapture(args.iface, args.duration, args.bpf, args.stream)
        pipeline.banner("STEP 1: Live capture")
        span = f"{args.duration:.0f}s" if cap.duration else "until Ctrl+C"
        print(f"Capturing on '{cap.interface_label}' for {span}"
              f"{' with streaming detection' if args.stream else ''}...")
        cap.start()
        cap.wait(on_tick=_PacketPrinter() if args.show_packets else _print_progress)
        if cap.stream:
            _print_progress(cap, cap.detect_now())
        print()
        if cap.error:
            raise CaptureError(cap.error)

        entry = cap.save()
        print(f"Captured {entry['frames_captured']} frames ({entry['ip_packets']} IP packets) "
              f"in {cap.elapsed:.1f}s")
        print(f"Saved '{entry['file']}'")
        print(f"SHA-256 {entry['sha256']}  (logged to captures/ingest_log.jsonl)")
    except CaptureError as e:
        print("\nLive capture unavailable:\n" + textwrap.indent(str(e), "  "), file=sys.stderr)
        return 2

    if not cap.packets:
        print("No IP packets captured - nothing to analyze. Try a longer --duration or another --iface.")
        return 1
    pipeline.analyze(cap.packets)
    write_source({"mode": "live", "label": f"Live: {cap.interface_label}",
                  "file": entry["file"], "sha256": entry["sha256"]})
    return 0


if __name__ == "__main__":
    sys.exit(cli())

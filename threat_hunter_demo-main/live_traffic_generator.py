"""
Local traffic generator for demonstrating live capture.

Produces the three patterns the detection rules look for - but only against
this machine's loopback address, so nothing leaves the computer:
  - port scan:        TCP SYNs to ports 1-59
  - SSH brute-force:  repeated TCP SYNs to port 22
  - SNMP enumeration: UDP datagrams to port 161

Run it while a live capture is running on the loopback interface:
  python threat_hunter_demo.py live --iface loopback --duration 20 --stream
  python live_traffic_generator.py
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time

ALLOWED_TARGETS = ("127.0.0.1",)      # loopback only, by design


def _syn(target: str, port: int) -> None:
    """Send a TCP SYN by starting a non-blocking connect, then abandon it."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        s.connect_ex((target, port))
        time.sleep(0.01)
    finally:
        s.close()


def port_scan(target: str, delay: float = 0.03) -> int:
    for port in range(1, 60):
        _syn(target, port)
        time.sleep(delay)
    return 59


def ssh_bruteforce(target: str, attempts: int = 25, delay: float = 0.08) -> int:
    for _ in range(attempts):
        _syn(target, 22)
        time.sleep(delay)
    return attempts


def snmp_enum(target: str, requests: int = 15, delay: float = 0.05) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(requests):
            s.sendto(b"\x30\x26\x02\x01\x01\x04\x06public" + bytes([i]), (target, 161))
            time.sleep(delay)
    return requests


PATTERNS = {"scan": port_scan, "ssh": ssh_bruteforce, "snmp": snmp_enum}


def run(target: str = "127.0.0.1", patterns: tuple[str, ...] = ("ssh", "scan", "snmp"),
        start_delay: float = 0.0, verbose: bool = True) -> None:
    """Generate the chosen patterns against an allowed (loopback) target."""
    if target not in ALLOWED_TARGETS or not ipaddress.ip_address(target).is_loopback:
        raise ValueError(f"Refusing target {target}: only {', '.join(ALLOWED_TARGETS)} is allowed")
    time.sleep(start_delay)
    for name in patterns:
        n = PATTERNS[name](target)
        if verbose:
            print(f"  sent {name:<5} pattern ({n} packets) to {target}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate detectable traffic on loopback.")
    ap.add_argument("--target", default="127.0.0.1", help="must be 127.0.0.1")
    ap.add_argument("--only", choices=sorted(PATTERNS), action="append",
                    help="generate only this pattern (repeatable)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds to wait before sending")
    args = ap.parse_args(argv)
    try:
        run(args.target, tuple(args.only or ("ssh", "scan", "snmp")), args.delay)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

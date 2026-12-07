"""Tests for live mode: shared parsing, streaming detection, saving/hashing, and a real loopback capture."""

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import threat_hunter_demo as pipeline  # noqa: E402
import live_capture  # noqa: E402
import live_traffic_generator  # noqa: E402

scapy = pipeline.load_scapy()


def ETHER():
    """Ethernet header with fixed MACs, so Scapy never ARPs on the real network while building."""
    return scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def capture_available() -> bool:
    try:
        live_capture.check_capture_available()
        return True
    except live_capture.CaptureError:
        return False


def offline_capture(**kwargs) -> live_capture.LiveCapture:
    """A LiveCapture that skips the driver check, for tests that never sniff."""
    with mock.patch.object(live_capture, "check_capture_available"), \
         mock.patch.object(live_capture, "resolve_interface", return_value="test0"):
        return live_capture.LiveCapture(**kwargs)


def syn(src: str, dst: str, dport: int, t: float):
    p = ETHER() / scapy.IP(src=src, dst=dst) / scapy.TCP(sport=40000, dport=dport, flags="S")
    p.time = t
    return p


class PacketConversionTest(unittest.TestCase):
    def test_tcp_udp_and_flags(self) -> None:
        p = syn("10.0.0.5", "10.0.0.9", 22, 100.0)
        self.assertEqual(pipeline.packet_from_scapy(p, scapy),
                         dict(ts=100.0, src="10.0.0.5", dst="10.0.0.9", sport=40000, dport=22,
                              proto="TCP", flags="SYN", size=len(p)))
        sa = scapy.IP() / scapy.TCP(flags="SA")
        self.assertEqual(pipeline.packet_from_scapy(sa, scapy)["flags"], "SYN-ACK")
        u = scapy.IP(dst="1.1.1.1") / scapy.UDP(dport=161)
        self.assertEqual(pipeline.packet_from_scapy(u, scapy)["proto"], "UDP")

    def test_ipv6_only_when_requested(self) -> None:
        p = scapy.IPv6(src="fe80::1", dst="fe80::2") / scapy.TCP(dport=443, flags="S")
        self.assertIsNone(pipeline.packet_from_scapy(p, scapy))
        self.assertEqual(pipeline.packet_from_scapy(p, scapy, include_ipv6=True)["src"], "fe80::1")

    def test_non_ip_is_skipped(self) -> None:
        self.assertIsNone(pipeline.packet_from_scapy(ETHER() / scapy.ARP(), scapy, True))


class StreamingDetectionTest(unittest.TestCase):
    def test_alerts_fire_once_as_packets_arrive(self) -> None:
        cap = offline_capture(stream=True)
        cap.started_at = time.time()
        for i in range(10):
            cap._on_packet(syn("10.0.0.66", "10.0.0.1", 22, 1000 + i))
        self.assertEqual(cap.detect_now(), [])                 # below the 15-SYN threshold
        for i in range(10):
            cap._on_packet(syn("10.0.0.66", "10.0.0.1", 22, 1010 + i))
        alerts = cap.detect_now()
        self.assertEqual([(a["attack"], a["attacker"]) for a in alerts],
                         [("SSH Brute-force", "10.0.0.66")])
        self.assertEqual(cap.detect_now(), [])                 # not repeated
        self.assertEqual(len(cap.alerts), 1)


class SaveAndIngestTest(unittest.TestCase):
    def test_pcap_hash_log_and_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(live_capture, "CAPTURE_DIR", tmp), \
             mock.patch.object(live_capture, "INGEST_LOG", os.path.join(tmp, "ingest_log.jsonl")):
            cap = offline_capture()
            cap.started_at = time.time()
            for port in range(1, 30):
                cap._on_packet(syn("10.0.0.77", "10.0.0.1", port, 2000 + port / 10))
            cap.ended_at = time.time()
            entry = cap.save()

            pcap = os.path.join(tmp, os.path.basename(entry["file"]))
            self.assertEqual(entry["sha256"], live_capture.sha256_file(pcap))
            with open(os.path.join(tmp, "ingest_log.jsonl"), encoding="utf-8") as f:
                self.assertEqual(json.loads(f.readline())["sha256"], entry["sha256"])

            # The saved file goes through the offline reader and gives the same packets
            self.assertEqual(pipeline.read_pcap(pcap), cap.packets)

            db = pipeline.build_database(cap.packets, os.path.join(tmp, "f.db"))
            findings = pipeline.detect_attacks(db)
            pipeline.sign_everything(db, findings)
            self.assertEqual([f[0] for f in findings], ["Port Scan"])
            self.assertEqual(pipeline.verify_integrity(db), [])
            db.close()


class GeneratorSafetyTest(unittest.TestCase):
    def test_refuses_non_loopback_targets(self) -> None:
        for target in ("8.8.8.8", "192.168.1.100", "10.0.0.1"):
            with self.assertRaises(ValueError):
                live_traffic_generator.run(target, verbose=False)


class FriendlyErrorTest(unittest.TestCase):
    def test_missing_driver_gives_instructions_not_traceback(self) -> None:
        if capture_available():
            self.skipTest("capture driver is installed")
        with self.assertRaises(live_capture.CaptureError) as ctx:
            live_capture.LiveCapture("loopback", 1)
        self.assertIn("npcap.com", str(ctx.exception).lower() + live_capture.permission_help().lower())


@unittest.skipUnless(capture_available(), "packet capture driver (Npcap / CAP_NET_RAW) not available")
class LoopbackCaptureTest(unittest.TestCase):
    """End-to-end: real capture on loopback while the local generator sends attack patterns."""

    def test_capture_detects_generated_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(live_capture, "CAPTURE_DIR", tmp), \
             mock.patch.object(live_capture, "INGEST_LOG", os.path.join(tmp, "ingest_log.jsonl")):
            cap = live_capture.LiveCapture("loopback", duration=12, stream=True)
            cap.start()
            live_traffic_generator.run("127.0.0.1", start_delay=0.5, verbose=False)
            cap.wait()
            cap.detect_now()
            self.assertIsNone(cap.error)
            self.assertGreater(len(cap.packets), 50)

            entry = cap.save()
            self.assertTrue(os.path.exists(os.path.join(tmp, os.path.basename(entry["file"]))))

            db = pipeline.build_database(cap.packets, os.path.join(tmp, "live.db"))
            findings = pipeline.detect_attacks(db)
            pipeline.sign_everything(db, findings)
            stored = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
            self.assertEqual(stored, len(cap.packets))
            self.assertEqual(pipeline.verify_integrity(db), [])
            db.close()

            detected = {f[0] for f in findings}
            self.assertTrue({"SSH Brute-force", "Port Scan", "SNMP Enumeration"} <= detected, detected)
            self.assertTrue({a["attack"] for a in cap.alerts} <= detected)


if __name__ == "__main__":
    unittest.main()

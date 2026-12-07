"""Regression tests: the existing simulated/offline pipeline must behave exactly as before."""

import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import threat_hunter_demo as pipeline  # noqa: E402


class SimulatedPipelineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "forensics.db")
        self.db = pipeline.build_database(pipeline.generate_traffic(), self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def test_traffic_is_deterministic(self) -> None:
        self.assertEqual(len(pipeline.generate_traffic()), 304)
        self.assertEqual(pipeline.generate_traffic(), pipeline.generate_traffic())

    def test_detects_the_three_simulated_attacks(self) -> None:
        findings = pipeline.detect_attacks(self.db)
        self.assertEqual(
            [(f[0], f[1], f[4]) for f in findings],
            [("SSH Brute-force", "192.168.1.66", "HIGH"),
             ("Port Scan", "192.168.1.77", "MEDIUM"),
             ("SNMP Enumeration", "192.168.1.88", "MEDIUM")])

    def test_signatures_verify_and_tampering_is_caught(self) -> None:
        pipeline.sign_everything(self.db, pipeline.detect_attacks(self.db))
        self.assertEqual(pipeline.verify_integrity(self.db), [])
        self.db.execute("UPDATE packets SET size=1 WHERE id=5")
        self.db.execute("UPDATE findings SET severity='LOW' WHERE id=2")
        self.assertEqual(sorted(pipeline.verify_integrity(self.db)), [("finding", 2), ("packet", 5)])

    def test_unsigned_rows_count_as_tampered(self) -> None:
        self.assertEqual(len(pipeline.verify_integrity(self.db)), 304)

    def test_encrypted_export_round_trip_and_tamper(self) -> None:
        pipeline.sign_everything(self.db, pipeline.detect_attacks(self.db))
        out = os.path.join(self.tmp.name, "export.enc")
        pipeline.encrypt_export(self.db, out)
        data = pipeline.decrypt_export(out)
        self.assertEqual((len(data["findings"]), data["packet_count"]), (3, 304))
        with open(out, "r+b") as f:
            f.seek(20)
            b = f.read(1)
            f.seek(20)
            f.write(bytes([b[0] ^ 0xFF]))
        with self.assertRaises(Exception):
            pipeline.decrypt_export(out)

    def test_memory_database_leaves_disk_alone(self) -> None:
        db = pipeline.build_database(pipeline.generate_traffic(), ":memory:")
        self.assertEqual(len(pipeline.detect_attacks(db)), 3)
        db.close()
        self.assertFalse(os.path.exists(":memory:"))


class WebApiTest(unittest.TestCase):
    """Smoke-test the dashboard API against the default database."""

    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, os.path.join(pipeline.BASE_DIR, "web_ui"))
        import app as web_app
        cls.client = web_app.app.test_client()

    def test_endpoints_respond(self) -> None:
        for path in ("/api/status", "/api/findings", "/api/stats/summary",
                     "/api/stats/timeline", "/api/packets?page=x&limit=-1", "/api/live/status",
                     "/api/live/interfaces"):
            with self.subTest(path=path):
                r = self.client.get(path)
                self.assertEqual(r.status_code, 200)
                r.close()

    def test_ingest_verify_cycle(self) -> None:
        r = self.client.post("/api/ingest", json={})
        self.assertEqual(r.get_json()["findings_detected"], 3)
        r = self.client.post("/api/verify")
        self.assertTrue(r.get_json()["intact"])


if __name__ == "__main__":
    unittest.main()

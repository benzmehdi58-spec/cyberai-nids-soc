"""Unit tests for CyberAI backend core modules (no large ML weights required)."""
import math
import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from mitre_mapper import MITREMapper
from agent_router import build_mitre_context, _extract_urgency
import database
import face_auth
import face_crypto


class TestMITREMapper(unittest.TestCase):
    def setUp(self):
        self.mapper = MITREMapper()

    def test_benign_flow(self):
        r = {"verdict": "BENIGN", "attack_type": None, "confidence": 0.0}
        f = {"Protocol": 6, "Dst Port": 443, "Total Fwd Packets": 10, "Total Backward Packets": 8, "Flow Bytes/s": 5000.0}
        out = self.mapper.enrich(r, f)
        self.assertEqual(out["mitre"]["kill_chain_stage"], 0)
        self.assertIsNone(out["mitre"]["tactic"])

    def test_ddos_dns_reflection(self):
        r = {"verdict": "ATTACK", "attack_type": "ddos", "confidence": 0.97}
        f = {"Protocol": 17, "Dst Port": 53, "Total Fwd Packets": 5, "Total Backward Packets": 200, "Flow Bytes/s": 1_500_000.0}
        out = self.mapper.enrich(r, f)
        self.assertEqual(out["mitre"]["technique_id"], "T1498")
        self.assertEqual(out["mitre"]["sub_id"], "T1498.002")

    def test_ssh_bruteforce(self):
        r = {"verdict": "ATTACK", "attack_type": "bruteforce", "confidence": 0.89}
        f = {"Protocol": 6, "Dst Port": 22, "Total Fwd Packets": 500, "Total Backward Packets": 480, "Flow Bytes/s": 12000.0}
        out = self.mapper.enrich(r, f)
        self.assertEqual(out["mitre"]["technique_id"], "T1110")
        self.assertEqual(out["mitre"]["sub_id"], "T1110.001")


class TestAgentContext(unittest.TestCase):
    def test_build_mitre_context_benign(self):
        r = {
            "verdict": "BENIGN", "attack_type": None, "confidence": 0.0,
            "mitre": {"kill_chain_stage": 0, "kill_chain_name": "No Threat", "tactic": None, "technique": None, "technique_id": None, "description": "Normal traffic."},
        }
        ctx = build_mitre_context(r)
        self.assertIn("BENIGN", ctx)
        self.assertIn("Normal traffic", ctx)

    def test_build_mitre_context_critical(self):
        r = {
            "verdict": "ATTACK", "attack_type": "ddos", "confidence": 97.0, "zero_day_flag": False,
            "Flow Bytes/s": 1500000.0, "Dst Port": 53, "Protocol": 17, "Total Fwd Packets": 5, "Total Backward Packets": 200,
            "mitre": {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Network Denial of Service", "technique_id": "T1498", "sub_technique": "Reflection Amplification", "sub_id": "T1498.002", "kill_chain_stage": 7, "kill_chain_name": "Actions on Objectives", "description": "Availability disruption."},
        }
        ctx = build_mitre_context(r)
        self.assertIn("CRITICAL", ctx)
        self.assertIn("T1498", ctx)
        self.assertIn("Stage 7", ctx)

    def test_urgency_ladder(self):
        self.assertEqual(_extract_urgency({"mitre": {"kill_chain_stage": 0}}), "none")
        self.assertEqual(_extract_urgency({"mitre": {"kill_chain_stage": 1}}), "low")
        self.assertEqual(_extract_urgency({"mitre": {"kill_chain_stage": 3}}), "medium")
        self.assertEqual(_extract_urgency({"mitre": {"kill_chain_stage": 5}}), "high")
        self.assertEqual(_extract_urgency({"mitre": {"kill_chain_stage": 7}}), "critical")


class TestFaceCryptoAndValidation(unittest.TestCase):
    def test_descriptor_validation(self):
        ok, _ = face_auth.validate_descriptor([0.0] * 128)
        self.assertFalse(ok)
        # Unit-norm synthetic 128-dim descriptor with non-trivial variance
        raw = [((i % 7) - 3) * 0.1 for i in range(128)]
        norm = math.sqrt(sum(v * v for v in raw))
        vec = [v / norm for v in raw]
        ok, err = face_auth.validate_descriptor(vec)
        self.assertTrue(ok, err)

    def test_aes_gcm_roundtrip(self):
        raw = [((i % 7) - 3) * 0.1 for i in range(128)]
        norm = math.sqrt(sum(v * v for v in raw))
        vec = [v / norm for v in raw]
        ct, iv, tag = face_crypto.encrypt_embedding(vec)
        recovered = face_crypto.decrypt_embedding(ct, iv, tag)
        self.assertEqual(len(recovered), 128)
        for a, b in zip(vec, recovered):
            self.assertAlmostEqual(a, b, places=5)


class TestDatabase(unittest.TestCase):
    def test_temp_db_alert_and_incident(self):
        orig_path = database.DB_PATH
        with tempfile.TemporaryDirectory() as tmpdir:
            database.DB_PATH = Path(tmpdir) / "test_cyberai.db"
            try:
                database.init_db()
                database.save_alert({
                    "id": "TEST-1",
                    "source": "Network",
                    "title": "Test Alert",
                    "reason": "Unit test",
                    "severity": "critical",
                    "confidence": 99.0,
                    "reviewed": False,
                    "mitre": {"technique": "Brute Force", "technique_id": "T1110"},
                    "time": "2026-01-01T00:00:00Z",
                })
                alerts = database.get_alerts()
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["id"], "TEST-1")
                fetched = database.get_alert_by_id("TEST-1")
                self.assertIsNotNone(fetched)
            finally:
                database.DB_PATH = orig_path


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Full FastAPI integration smoke test requiring local model & data artifacts."""
import os
import pickle
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))
os.chdir(BACKEND_DIR)

from fastapi.testclient import TestClient
import main
import pandas as pd


class TestCyberAIIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._ctx = TestClient(main.app)
        cls.client = cls._ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls._ctx.__exit__(None, None, None)

    def test_get_endpoints(self):
        endpoints = [
            "/api/health",
            "/api/dashboard",
            "/api/logs?limit=5",
            "/api/logs?source=SSH&limit=5",
            "/api/logs?source=UEBA&limit=5",
            "/api/logs?source=Network&limit=5",
            "/api/logs?source=HDFS&limit=5",
            "/api/alerts",
            "/api/model/network",
            "/api/model/system",
            "/api/model/auth",
            "/api/model/ueba",
            "/api/analyst/documents",
            "/api/incidents",
            "/api/simulate/status/all",
        ]
        for ep in endpoints:
            with self.subTest(endpoint=ep):
                r = self.client.get(ep)
                self.assertEqual(r.status_code, 200, f"{ep} -> {r.text}")

    def test_source_filters_non_empty(self):
        for src in ("SSH", "UEBA", "Network", "HDFS"):
            r = self.client.get(f"/api/logs?source={src}&limit=5")
            self.assertEqual(r.status_code, 200)
            self.assertGreater(r.json()["total"], 0, f"Expected logs for source={src}")

    def test_network_metrics_macro_f1(self):
        r = self.client.get("/api/model/network")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertGreater(data["macroF1"], 0.5, f"Expected macroF1 > 0.5, got {data['macroF1']}")
        self.assertGreater(data["auc"], 0.95)

    def test_ueba_feature_count(self):
        r = self.client.get("/api/model/ueba")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["features"], 32)

    def test_predict_network(self):
        df = pd.read_parquet("artifacts/network/inference_set.parquet")
        with open("artifacts/network/feature_cols_final.pkl", "rb") as f:
            cols = pickle.load(f)
        atk_row = df[df["label_binary"] == 1].iloc[0][[c for c in cols if c in df.columns]].to_dict()
        atk_row = {k: float(v) for k, v in atk_row.items()}
        r = self.client.post("/api/predict/network", json={"flows": [atk_row]})
        self.assertEqual(r.status_code, 200)
        res = r.json()[0]
        self.assertIn(res["verdict"], ("ATTACK", "ZERO_DAY", "BENIGN"))
        self.assertIn("mitre", res)

    def test_predict_auth(self):
        r = self.client.post(
            "/api/predict/auth",
            json={
                "raw_log": "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user admin from 103.207.39.154 port 51234 ssh2",
                "src_ip": "103.207.39.154",
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(r.json()["verdict"], ("ATTACK", "BENIGN"))

    def test_predict_ueba(self):
        r = self.client.post(
            "/api/predict/ueba",
            json={
                "user_id": "TEST001",
                "window_start": "2026-01-01",
                "window_end": "2026-01-07",
                "daily_features": [{} for _ in range(7)],
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(r.json()["verdict"], ("ATTACK", "BENIGN"))

    def test_face_verify_invalid_descriptor(self):
        r = self.client.post("/api/auth/verify", json={"username": "admin", "descriptor": [0.0] * 128})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["match"])

    def test_websocket_alerts(self):
        with self.client.websocket_connect("/ws/alerts") as ws:
            ws.send_text("pong")


if __name__ == "__main__":
    unittest.main(verbosity=2)

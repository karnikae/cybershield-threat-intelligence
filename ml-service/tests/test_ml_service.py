"""Integration and contract tests for the CyberShield FastAPI ML Service."""

from __future__ import annotations

import json
import shutil
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import MODELS_DIR, app, registry


class TestCyberShieldMLService(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        registry.load_active()
        cls.client = TestClient(app)

    def test_health_endpoint(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "cybershield-ml")
        self.assertTrue(data["models_loaded"])
        self.assertEqual(
            set(data["loaded_models"]),
            {
                "indicator_binary",
                "threat_family",
                "anomaly_detector",
                "volume_forecaster",
                "vulnerability_prioritizer",
            },
        )

    def test_metrics_endpoint_contains_real_evaluations_and_notes(self) -> None:
        resp = self.client.get("/metrics")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("trained_at", data)
        self.assertIn("datasets", data)
        models = data["models"]

        ind = models["indicator_binary"]
        self.assertIn("confusion_matrix", ind["metrics"])
        self.assertIn("false_positive_rate", ind["metrics"])
        self.assertIn("cv_5fold_f1_mean", ind["metrics"])

        fam = models["threat_family"]
        self.assertIn("scope_note", fam)
        self.assertEqual(fam["metrics"]["labels"], ["phishing", "malware", "botnet"])

        vol = models["volume_forecaster"]
        self.assertIn("naive_lag1_baseline_mae", vol["metrics"])
        self.assertIn("scope_note", vol)

    def test_predict_indicator_domain_phishing_ip_and_validation(self) -> None:
        benign_resp = self.client.post("/predict/indicator", json={"indicator": "google.com"})
        self.assertEqual(benign_resp.status_code, 200)
        benign = benign_resp.json()
        self.assertEqual(benign["extracted_host"], "google.com")
        self.assertFalse(benign["is_ip_literal"])
        self.assertLess(benign["malicious_probability"], 0.5)
        self.assertEqual(benign["prediction_category"], "benign")
        self.assertTrue(benign["recommended_action"])
        self.assertEqual(len(benign["top_contributing_features"]), 5)

        phish_resp = self.client.post(
            "/predict/indicator",
            json={"indicator": "https://secure-paypal-verify-login-8821.xyz/auth/account", "source": "unit-test"},
        )
        self.assertEqual(phish_resp.status_code, 200)
        phish = phish_resp.json()
        self.assertGreaterEqual(phish["malicious_probability"], 0.5)
        self.assertIn(phish["risk_level"], ("medium", "high", "critical"))

        ip_resp = self.client.post("/predict/indicator", json={"indicator": "185.220.101.4"})
        self.assertEqual(ip_resp.status_code, 200)
        ip_data = ip_resp.json()
        self.assertTrue(ip_data["is_ip_literal"])
        self.assertIn("probabilities", ip_data["threat_family"])

        bad_resp = self.client.post("/predict/indicator", json={"indicator": "a"})
        self.assertEqual(bad_resp.status_code, 422)

    def test_predict_vulnerability(self) -> None:
        crit_resp = self.client.post(
            "/predict/vulnerability",
            json={
                "cve_id": "CVE-2026-99999",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "description": "Unauthenticated remote code execution vulnerability allows arbitrary command execution over the network.",
                "is_kev": False,
            },
        )
        self.assertEqual(crit_resp.status_code, 200)
        crit = crit_resp.json()
        self.assertIn(crit["priority_level"], ("high", "critical"))
        self.assertGreaterEqual(crit["high_critical_probability"], 0.5)

        kev_resp = self.client.post(
            "/predict/vulnerability",
            json={
                "cve_id": "CVE-2026-88888",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                "description": "Local privilege boundary issue discovered in active campaigns.",
                "is_kev": True,
            },
        )
        self.assertEqual(kev_resp.status_code, 200)
        self.assertEqual(kev_resp.json()["priority_level"], "critical")

    def test_forecast_volume(self) -> None:
        resp = self.client.get("/forecast/volume?horizon=4")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["horizon_weeks"], 4)
        self.assertEqual(len(data["forecasts"]), 4)
        for point in data["forecasts"]:
            self.assertGreaterEqual(point["predicted_kev_count"], 0.0)
        self.assertIn("mae", data["validation_metrics"])
        self.assertEqual(self.client.get("/forecast/volume?horizon=20").status_code, 422)

    def test_retrain_endpoint_and_validation(self) -> None:
        bad_ver = self.client.post("/retrain", json={"version": "../evil", "fetch_fresh": False})
        self.assertEqual(bad_ver.status_code, 422)

        latest_path = MODELS_DIR / "latest.json"
        original_latest = latest_path.read_text(encoding="utf-8")
        test_version_dir = Path(MODELS_DIR / "v_test")
        try:
            resp = self.client.post("/retrain", json={"version": "v_test", "fetch_fresh": False})
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["status"], "retrained")
            self.assertEqual(body["model_version"], "v_test")
            self.assertEqual(registry.active_version, "v_test")
        finally:
            latest_path.write_text(original_latest, encoding="utf-8")
            registry.load_active()
            if test_version_dir.exists():
                shutil.rmtree(test_version_dir)


if __name__ == "__main__":
    unittest.main(verbosity=2)

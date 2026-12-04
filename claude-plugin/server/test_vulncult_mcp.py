"""Unit tests for the VulnCult MCP helpers (run: python3 -m unittest test_vulncult_mcp)."""
from __future__ import annotations

import base64
import hashlib
import json
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import vulncult_mcp as m


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signed_receipt(body_obj=None):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    body = m._canonical(body_obj or {"seq": 1, "statement": {"host": "acme.test"}})
    receipt = {
        "format": "vulncult-receipt/v1",
        "body": body.decode(),
        "entry_hash": hashlib.sha256(body).hexdigest(),
        "signature": b64u(key.sign(body)),
        "key_id": hashlib.sha256(pub).hexdigest()[:16],
    }
    return receipt, {receipt["key_id"]: b64u(pub)}


class ReceiptTests(unittest.TestCase):
    def test_valid_receipt(self):
        receipt, keys = signed_receipt()
        self.assertTrue(m.check_receipt_locally(receipt, keys)["valid"])

    def test_altered_body_fails(self):
        receipt, keys = signed_receipt()
        receipt["body"] = receipt["body"].replace("acme", "evil")
        result = m.check_receipt_locally(receipt, keys)
        self.assertFalse(result["valid"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "signature")["ok"])

    def test_unknown_key_fails(self):
        receipt, _ = signed_receipt()
        self.assertFalse(m.check_receipt_locally(receipt, {})["valid"])


class StatusTests(unittest.TestCase):
    def test_trend_per_host(self):
        runs = [
            {"id": "r3", "target": "https://a.test/", "grade": "A", "created_at": "3"},
            {"id": "r2", "target": "https://b.test", "grade": None, "created_at": "2"},
            {"id": "r1", "target": "https://a.test/login", "grade": "C", "created_at": "1"},
        ]
        with mock.patch.object(m, "_request", return_value={"runs": runs}):
            rows = {r["host"]: r for r in m.security_status()["targets"]}
        self.assertEqual(rows["a.test"]["trend"], "improved")
        self.assertEqual(rows["a.test"]["previous_grade"], "C")
        self.assertEqual(rows["b.test"]["trend"], "new")

    def test_profiles_match_server(self):
        import sys
        from pathlib import Path

        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        try:
            import verifier
        except Exception:  # pragma: no cover - verifier needs its own deps
            self.skipTest("verifier not importable")
        self.assertEqual(m.PROFILES, set(verifier.PROFILES))


class ScanTests(unittest.TestCase):
    def test_scan_result_carries_grade_from_saved_report(self):
        verify_response = {"id": "r1", "summary": {"risk": "low"}, "checks": []}
        saved = {"id": "r1", "summary": {"risk": "low", "posture": {"grade": "A", "score": 97}}, "checks": [], "ledger": {"seq": 4}}

        def fake(method, path, **kwargs):
            return verify_response if path == "/api/v1/verify" else saved

        with mock.patch.object(m, "_request", side_effect=fake):
            out = m.scan_target("http://127.0.0.1:8100", authorized=True, authorization_reference="ref-1")
        self.assertEqual(out["posture"]["grade"], "A")
        self.assertEqual(out["ledger"]["seq"], 4)


class VulnTests(unittest.TestCase):
    def test_check_exposure_passes_through(self):
        payload = {"cve_id": "CVE-2021-41773", "sites": [{"hostname": "a.test", "confidence": "high"}]}
        with mock.patch.object(m, "_request", return_value=payload) as req:
            out = m.check_exposure(" cve-2021-41773 ")
        req.assert_called_once_with("GET", "/api/v1/advisories/CVE-2021-41773/exposure")
        self.assertEqual(out, payload)
        self.assertIn("version", m.check_exposure.__doc__.lower())

    def test_check_exposure_rejects_bad_id(self):
        with self.assertRaises(m.VulnCultError):
            m.check_exposure("../runs")

    def test_get_scan_exposes_possible_vulns_kev_first(self):
        cves = [
            {"cve_id": "CVE-2099-0002", "title": "b", "cvss": 9.8, "severity": "critical", "kev": False,
             "epss": 0.6, "fixed_version": "1.25.0"},
            {"cve_id": "CVE-2099-0001", "title": "a", "cvss": 5.0, "severity": "medium", "kev": True,
             "epss": 0.1, "fixed_version": "1.25.0"},
        ]
        report = {"id": "r1", "summary": {"posture": {"possible_vulns": {"products": 1, "cves": 2, "kev": 1}}},
                  "checks": [{"id": "vuln_nginx", "status": "warn", "severity": "high", "evidence": {
                      "product": "nginx", "version": "1.24.0", "confidence": "medium", "source": "header:server",
                      "cves": cves, "more": 0, "kev_count": 1}}]}
        with mock.patch.object(m, "_request", return_value=report):
            out = m.get_scan("r1")
        self.assertEqual(out["possible_vulns"], {"products": 1, "cves": 2, "kev": 1})
        [vuln] = out["vulnerabilities"]
        self.assertEqual((vuln["product"], vuln["version"], vuln["confidence"]), ("nginx", "1.24.0", "medium"))
        self.assertEqual([c["cve_id"] for c in vuln["top_cves"]], ["CVE-2099-0001", "CVE-2099-0002"])


if __name__ == "__main__":
    unittest.main()

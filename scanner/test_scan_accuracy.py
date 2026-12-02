"""Regression tests for false positives found by auditing real, owner-authorized
sites (Vercel-protected site, Google-hosted app, local dev server)."""
from __future__ import annotations

from unittest import mock

from django.test import SimpleTestCase

import verifier
from verifier import Target


def target(host="example.test", scheme="https", port=443, loopback=False):
    return Target(
        original=f"{scheme}://{host}",
        scheme=scheme,
        host=host,
        port=port,
        base_path="/",
        ips=["127.0.0.1" if loopback else "203.0.113.10"],
        is_loopback=loopback,
        base_url=f"{scheme}://{host}:{port}",
        verify_tls=True,
    )


def resp(status=200, body="", headers=None):
    return {"ok": True, "status": status, "body": body, "headers": headers or {}}


CATCH_ALL = "<!doctype html><html><head><title>My App</title></head><body><div id=app></div></body></html>"
CHALLENGE = "<!doctype html><html><head><title>Vercel Security Checkpoint</title></head><body>checking</body></html>"


class ScanAccuracyTests(SimpleTestCase):
    def setUp(self):
        verifier._MISSING_CACHE.clear()

    def fake(self, routes, default):
        def handler(method, url, **kwargs):
            for suffix, response in routes.items():
                if url.endswith(suffix):
                    return response
            return default
        return mock.patch.object(verifier, "request_once", side_effect=handler)

    # AI endpoints ------------------------------------------------------
    def test_404_and_403_are_not_ai_endpoints(self):
        with self.fake({}, resp(404, "not found")):
            check = verifier.check_ai_feature_risks(target(), {"body_head": "If you are a customer, sign in."})
        self.assertEqual(check.status, "pass")
        self.assertEqual(check.evidence["open_endpoints"], [])

    def test_catch_all_page_is_not_an_ai_endpoint(self):
        with self.fake({}, resp(200, CATCH_ALL)):
            check = verifier.check_ai_feature_risks(target(), {"body_head": ""})
        self.assertEqual(check.status, "pass")

    def test_real_unauthenticated_ai_endpoint_is_reported(self):
        with self.fake({"/api/chat": resp(405, '{"error":"use POST"}')}, resp(404, "nf")):
            check = verifier.check_ai_feature_risks(target(), {"body_head": ""})
        self.assertEqual(check.status, "warn")
        self.assertEqual(check.evidence["open_endpoints"][0]["path"], "/api/chat")

    # Secrets -----------------------------------------------------------
    def test_placeholder_key_is_not_a_secret(self):
        page = "<script>window.GEMINI_API_KEY = 'UNUSED_PLACEHOLDER_FOR_API_KEY';</script>"
        with self.fake({":443/": resp(200, page)}, resp(404, "nf")):
            check = verifier.check_secrets_exposure(target())
        self.assertEqual(check.status, "pass")

    def test_provider_key_in_bundle_is_critical_and_masked(self):
        key = "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        page = '<script src="/assets/app.js"></script>'
        with self.fake({":443/": resp(200, page), "/assets/app.js": resp(200, f'const k="{key}";')}, resp(404, "nf")):
            check = verifier.check_secrets_exposure(target())
        self.assertEqual(check.severity, "critical")
        hit = check.evidence["hits"][0]
        self.assertEqual(hit["type"], "Google API key")
        self.assertNotIn(key, hit["value"])

    # Supply chain ------------------------------------------------------
    def test_challenge_page_is_not_a_package_json(self):
        with self.fake({}, resp(403, CHALLENGE, {"x-vercel-mitigated": "challenge"})):
            check = verifier.check_supply_chain_risks(target())
        self.assertEqual(check.status, "pass")

    def test_exposed_lockfile_is_reported(self):
        lock = '{"name":"x","packages":{"node_modules/a":{},"node_modules/b":{}}}'
        with self.fake({"/package-lock.json": resp(200, lock, {"Content-Type": "application/json"})}, resp(404, "nf")):
            check = verifier.check_supply_chain_risks(target())
        self.assertEqual(check.status, "warn")
        self.assertEqual(check.evidence["exposed"][0]["path"], "/package-lock.json")

    # Auth patterns -----------------------------------------------------
    def test_no_rate_limit_claim_without_a_sign_in_endpoint(self):
        with self.fake({}, resp(404, "nf")):
            check = verifier.check_insecure_auth_patterns(target(), {"body_head": "", "headers": {}, "set_cookie": []})
        self.assertEqual(check.status, "pass")
        self.assertEqual(check.severity, "info")

    # Crypto ------------------------------------------------------------
    def test_good_crypto_and_page_text_are_not_weaknesses(self):
        body = "We use secrets.token_urlsafe and crypto.getRandomValues; our md5 article explains why it is weak."
        check = verifier.check_crypto_weaknesses(target(), {"body_head": body, "headers": {}})
        self.assertEqual(check.status, "pass")

    # Challenges and redirects -------------------------------------------
    def test_vercel_checkpoint_is_a_challenge(self):
        self.assertTrue(verifier._restricted_reason(403, {"x-vercel-mitigated": "challenge"}, ""))
        self.assertTrue(verifier._restricted_reason(200, {}, CHALLENGE))

    def test_apex_to_www_redirect_is_detected(self):
        meta = {"status": 308, "url": "https://drogonclaw.xyz:443/", "headers": {"Location": "https://www.drogonclaw.xyz/"}}
        self.assertEqual(verifier._redirect_elsewhere(target("drogonclaw.xyz"), meta), "https://www.drogonclaw.xyz")
        same = {"status": 301, "url": "http://example.test/", "headers": {"Location": "https://example.test/"}}
        self.assertEqual(verifier._redirect_elsewhere(target(), same), "")

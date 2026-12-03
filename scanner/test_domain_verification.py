"""Domain ownership verification for programme assets."""
from __future__ import annotations

import socket
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

import verifier
from scanner import domain_verification as dv
from scanner.models import Asset

User = get_user_model()


class _Txt:
    def __init__(self, value: str):
        self.strings = [value.encode()]


def public_ip(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]


def private_ip(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]


def resp(status=200, body="", ctype="text/plain"):
    return {"ok": True, "status": status, "body": body, "headers": {"Content-Type": ctype}}


@override_settings(VERIFIER_SCOPE="public")
class DomainVerificationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        self.asset = Asset.objects.create(owner=self.user, hostname="bank.test", target="https://bank.test")
        self.token = dv.issue_token(self.asset)

    def test_issue_token_is_stable_and_instructions_name_it(self):
        self.assertEqual(dv.issue_token(self.asset), self.token)
        info = dv.instructions(self.asset)
        self.assertEqual(info["dns"]["name"], "_vulncult-challenge.bank.test")
        self.assertEqual(info["dns"]["value"], f"vulncult-verify={self.token}")
        self.assertEqual(info["file"]["url"], "https://bank.test/.well-known/vulncult-verification.txt")
        self.assertTrue(info["dns_allowed"])

    def test_dns_txt_verifies(self):
        with mock.patch("dns.resolver.resolve", return_value=[_Txt(f"vulncult-verify={self.token}")]):
            result = dv.verify(self.asset)
        self.asset.refresh_from_db()
        self.assertTrue(result.ok)
        self.assertEqual(result.method, "dns")
        self.assertIsNotNone(self.asset.verified_at)
        self.assertEqual(self.asset.verification_method, "dns")

    def test_file_verifies_when_dns_missing(self):
        import dns.resolver

        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()), \
             mock.patch.object(verifier, "_REAL_GETADDRINFO", side_effect=public_ip), \
             mock.patch.object(verifier, "request_once", return_value=resp(body=f"{self.token}\n")):
            result = dv.verify(self.asset)
        self.assertTrue(result.ok)
        self.assertEqual(result.method, "file")

    def test_ip_asset_uses_file_only(self):
        ip_asset = Asset.objects.create(owner=self.user, hostname="93.184.215.14", target="https://93.184.215.14", kind="host")
        token = dv.issue_token(ip_asset)
        self.assertFalse(dv.instructions(ip_asset)["dns_allowed"])
        with mock.patch("dns.resolver.resolve") as resolver, \
             mock.patch.object(verifier, "request_once", return_value=resp(body=token)):
            result = dv.verify(ip_asset)
        resolver.assert_not_called()
        self.assertTrue(result.ok)

    def test_wrong_token_fails_and_clears_previous_verification(self):
        import dns.resolver

        self.asset.verified_at = timezone.now()
        self.asset.save()
        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()), \
             mock.patch.object(verifier, "_REAL_GETADDRINFO", side_effect=public_ip), \
             mock.patch.object(verifier, "request_once", return_value=resp(body="someone-else")):
            result = dv.verify(self.asset)
        self.asset.refresh_from_db()
        self.assertFalse(result.ok)
        self.assertIsNone(self.asset.verified_at)
        self.assertTrue(self.asset.verification_error)
        self.assertIsNotNone(self.asset.verification_checked_at)

    def test_file_check_refuses_private_address(self):
        import dns.resolver

        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()), \
             mock.patch.object(verifier, "_REAL_GETADDRINFO", side_effect=private_ip), \
             mock.patch.object(verifier, "request_once") as fetch:
            result = dv.verify(self.asset)
        fetch.assert_not_called()
        self.assertFalse(result.ok)

    def test_file_check_ignores_html_catch_all(self):
        import dns.resolver

        page = f"<!doctype html><html><body>{self.token}</body></html>"
        with mock.patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()), \
             mock.patch.object(verifier, "_REAL_GETADDRINFO", side_effect=public_ip), \
             mock.patch.object(verifier, "request_once", return_value=resp(body=page, ctype="text/html")):
            result = dv.verify(self.asset)
        self.assertFalse(result.ok)

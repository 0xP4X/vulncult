"""Hosted MCP endpoint behind the production host name."""
from __future__ import annotations

import importlib.util
import json
from unittest import mock, skipUnless

from django.contrib.auth import get_user_model
from django.test import TransactionTestCase, override_settings

from scanner.models import ApiKey
from scanner.tests import subscribe

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
}


@skipUnless(importlib.util.find_spec("mcp"), "MCP SDK is not installed")
@override_settings(ALLOWED_HOSTS=["vulncult.example", "testserver"], SITE_URL="https://vulncult.example")
class HostedMcpTests(TransactionTestCase):
    serialized_rollback = True  # keep the seeded plans between tests

    def setUp(self):
        user = get_user_model().objects.create_user("mcp@acme.test", "mcp@acme.test", "p" * 16)
        subscribe(user)
        _, self.secret = ApiKey.issue(user)

    def client_for(self):
        from starlette.testclient import TestClient

        from mcp_server.remote import build_application

        async def django_stub(scope, receive, send):
            raise AssertionError("not for /mcp")

        return TestClient(build_application(django_stub), base_url="https://vulncult.example")

    def post(self, client, host="vulncult.example"):
        return client.post(
            "/mcp",
            content=json.dumps(INIT),
            headers={
                "Authorization": f"Bearer {self.secret}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Host": host,
            },
        )

    def test_production_host_accepted_and_unknown_host_refused(self):
        # The SDK's session manager can start once per process, so one app serves both checks.
        with self.client_for() as client:
            ok = self.post(client)
            evil = self.post(client, host="evil.example")
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertIn("vulncult", ok.text)
        self.assertEqual(evil.status_code, 421)

    def test_tools_call_back_through_the_public_site_url(self):
        from mcp_server.remote import _internal_url

        with mock.patch.dict("os.environ", {"VV_MCP_API_URL": ""}):
            self.assertEqual(_internal_url({"server": ("0.0.0.0", 8000)}), "https://vulncult.example")

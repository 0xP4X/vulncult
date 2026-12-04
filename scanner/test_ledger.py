"""Security ledger: signing, chaining, sharing, and detection of tampering."""
from __future__ import annotations

import json

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from scanner import ledger
from scanner.models import LedgerCheckpoint, LedgerEntry, LedgerKey, Run
from scanner.services import save_run
from scanner.tests import subscribe

User = get_user_model()


def report(run_id: str, target="https://acme.test", tls="pass"):
    return {
        "id": run_id,
        "schema_version": "2026.10",
        "created_at": "2026-12-02T10:00:00+00:00",
        "finished_at": "2026-12-02T10:01:00+00:00",
        "target": target,
        "profile": "full",
        "authorized": True,
        "modules": ["tls"],
        "summary": {"risk": "low", "severity_counts": {"high": 0, "low": 1}, "counts": {}},
        "checks": [
            {"id": "tls_protocols", "status": tls, "severity": "info", "title": "TLS", "summary": "", "module": "tls"},
            {"id": "hsts", "status": "warn", "severity": "low", "title": "HSTS", "summary": "", "module": "tls"},
        ],
    }


class LedgerTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user("owner@acme.test", "owner@acme.test", "p" * 16)

    def save(self, run_id, **kw):
        return save_run(report(run_id, **kw), owner=self.owner)

    # Recording ----------------------------------------------------------
    def test_saved_assessment_is_signed_and_chained(self):
        self.save("run-a")
        self.save("run-b")
        a, b = LedgerEntry.objects.order_by("seq")
        self.assertEqual((a.seq, b.seq), (1, 2))
        self.assertEqual(a.prev_hash, ledger.GENESIS)
        self.assertEqual(b.prev_hash, a.entry_hash)
        body = json.loads(b.body)
        self.assertEqual(body["statement"]["host"], "acme.test")
        self.assertEqual(body["statement"]["result"]["checks"]["tls_protocols"], ["pass", "info"])
        stored = Run.objects.get(id="run-b").report
        self.assertEqual(body["statement"]["report_sha256"], ledger.sha256_hex(ledger.canonical(stored)))
        self.assertTrue(ledger.verify_signature(b.key.public_key, b.body.encode(), b.signature))

    def test_anonymous_runs_are_not_recorded_and_runs_are_recorded_once(self):
        save_run(report("anon"), owner=None)
        self.assertFalse(LedgerEntry.objects.exists())
        run = self.save("once")
        ledger.record_run(run)
        self.assertEqual(LedgerEntry.objects.filter(run_id="once").count(), 1)

    def test_entry_survives_report_deletion(self):
        self.save("gone")
        Run.objects.filter(id="gone").delete()
        entry = LedgerEntry.objects.get(run_id="gone")
        self.assertTrue(ledger.verify_receipt(ledger.receipt(entry))["valid"])

    # Verification and tampering -------------------------------------------
    def test_genuine_receipt_verifies(self):
        self.save("ok")
        result = ledger.verify_receipt(ledger.receipt(LedgerEntry.objects.get()))
        self.assertTrue(result["valid"], result)

    def test_edited_statement_fails(self):
        self.save("edit", tls="fail")
        r = ledger.receipt(LedgerEntry.objects.get())
        obj = json.loads(r["body"])
        obj["statement"]["result"]["checks"]["tls_protocols"] = ["pass", "info"]
        r["body"] = ledger.canonical(obj).decode()
        result = ledger.verify_receipt(r)
        self.assertFalse(result["valid"])
        failed = {c["name"] for c in result["checks"] if c["ok"] is False}
        self.assertIn("Signature", failed)
        self.assertIn("Fingerprint", failed)

    def test_forged_signature_fails(self):
        self.save("forge")
        r = ledger.receipt(LedgerEntry.objects.get())
        r["signature"] = ledger.b64u(b"\x00" * 64)
        self.assertFalse(ledger.verify_receipt(r)["valid"])

    def test_non_canonical_body_fails(self):
        self.save("spaces")
        r = ledger.receipt(LedgerEntry.objects.get())
        r["body"] = json.dumps(json.loads(r["body"]), indent=2)
        self.assertFalse(ledger.verify_receipt(r)["valid"])

    def test_receipt_signed_by_an_unknown_key_fails(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.save("rogue")
        r = ledger.receipt(LedgerEntry.objects.get())
        rogue = Ed25519PrivateKey.generate()
        obj = json.loads(r["body"])
        obj["key_id"] = "f" * 16
        body = ledger.canonical(obj)
        r.update(body=body.decode(), signature=ledger.b64u(rogue.sign(body)), entry_hash=ledger.sha256_hex(body))
        self.assertFalse(ledger.verify_receipt(r)["valid"])

    def test_rewritten_history_is_detected(self):
        for i in range(3):
            self.save(f"h{i}")
        ledger.create_checkpoint()
        middle = LedgerEntry.objects.get(seq=2)
        obj = json.loads(middle.body)
        obj["statement"]["result"]["risk"] = "critical"
        LedgerEntry.objects.filter(seq=2).update(body=ledger.canonical(obj).decode())
        ok, bad = ledger.chain_intact(1, 3)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)
        # The receipt for entry 3 is untouched, but the checkpoint period it sits in was rewritten.
        third = ledger.verify_receipt(ledger.receipt(LedgerEntry.objects.get(seq=3)))
        self.assertFalse(third["valid"])
        # The tampered entry itself no longer matches its fingerprint.
        second = ledger.verify_receipt(ledger.receipt(LedgerEntry.objects.get(seq=2)))
        self.assertFalse(second["valid"])

    # Checkpoints and keys -------------------------------------------------
    def test_checkpoint_covers_entries_and_is_signed(self):
        self.save("c1")
        cp = ledger.create_checkpoint()
        self.assertEqual(cp.seq, 1)
        self.assertTrue(ledger.verify_signature(cp.key.public_key, cp.body.encode(), cp.signature))
        self.assertEqual(ledger.create_checkpoint().pk, cp.pk)  # nothing new
        result = ledger.verify_receipt(ledger.receipt(LedgerEntry.objects.get()))
        cover = next(c for c in result["checks"] if c["name"] == "Covered by a published checkpoint")
        self.assertTrue(cover["ok"])

    def test_old_receipts_verify_after_key_rotation(self):
        self.save("before")
        old = LedgerEntry.objects.get()
        with override_settings(LEDGER_SIGNING_KEY=ledger.b64u(b"\x07" * 32)):
            self.save("after")
        self.assertEqual(LedgerKey.objects.count(), 2)
        self.assertTrue(ledger.verify_receipt(ledger.receipt(old))["valid"])
        self.assertTrue(ledger.verify_receipt(ledger.receipt(LedgerEntry.objects.get(run_id="after")))["valid"])

    # HTTP -----------------------------------------------------------------
    def test_share_flow_and_public_verification(self):
        self.save("share-me")
        self.client.force_login(self.owner)
        r = self.client.post("/api/runs/share-me/ledger", data="{}", content_type="application/json")
        self.assertEqual(r.status_code, 200, r.content)
        url = r.json()["entry"]["verify_url"]
        token = url.rsplit("/", 1)[1]

        public = self.client_class()
        receipt = public.get(f"/api/ledger/receipts/{token}")
        self.assertEqual(receipt.status_code, 200)
        self.assertTrue(receipt.json()["verification"]["valid"])
        self.assertEqual(receipt.json()["verification"]["statement"]["host"], "acme.test")

        check = public.post("/api/ledger/verify", data=json.dumps(receipt.json()["receipt"]), content_type="application/json")
        self.assertTrue(check.json()["valid"])

        self.client.delete("/api/runs/share-me/ledger")
        self.assertEqual(public.get(f"/api/ledger/receipts/{token}").status_code, 404)

    def test_only_the_author_can_share(self):
        self.save("mine")
        other = User.objects.create_user("x@y.test", "x@y.test", "q" * 16)
        self.client.force_login(other)
        self.assertEqual(self.client.post("/api/runs/mine/ledger", data="{}", content_type="application/json").status_code, 404)

    def test_public_listings_and_report_detail(self):
        self.save("listed")
        ledger.create_checkpoint()
        self.assertEqual(self.client.get("/api/ledger/keys").json()["keys"][0]["algorithm"], "Ed25519")
        self.assertEqual(self.client.get("/api/ledger/head").json()["entries"], 1)
        self.assertEqual(len(self.client.get("/api/ledger/checkpoints").json()["checkpoints"]), 1)
        subscribe(self.owner)
        self.client.force_login(self.owner)
        detail = self.client.get("/api/runs/listed").json()
        self.assertEqual(detail["ledger"]["seq"], 1)
        signed = self.client.get("/api/runs/listed/signed-report")
        self.assertEqual(ledger.sha256_hex(signed.content), json.loads(LedgerEntry.objects.get().body)["statement"]["report_sha256"])

    def test_signed_report_requires_full_report_entitlement(self):
        self.save("free-run")
        self.client.force_login(self.owner)
        denied = self.client.get("/api/runs/free-run/signed-report")
        self.assertEqual(denied.status_code, 402)
        self.assertNotIn(b"tls_protocols", denied.content)
        # The receipt (a signed summary statement) still works for a free owner.
        entry = self.client.get("/api/runs/free-run/ledger")
        self.assertEqual(entry.status_code, 200)
        self.assertTrue(ledger.verify_receipt(entry.json()["receipt"])["valid"])

    def test_signed_report_for_paid_owner(self):
        self.save("paid-run")
        subscribe(self.owner)
        self.client.force_login(self.owner)
        signed = self.client.get("/api/runs/paid-run/signed-report")
        self.assertEqual(signed.status_code, 200)
        self.assertEqual(json.loads(signed.content)["checks"][0]["id"], "tls_protocols")

    def test_signed_report_hidden_from_paid_outsider(self):
        self.save("someone-elses")
        other = User.objects.create_user("o@other.test", "o@other.test", "q" * 16)
        subscribe(other)
        self.client.force_login(other)
        self.assertEqual(self.client.get("/api/runs/someone-elses/signed-report").status_code, 404)

    def test_bad_input_to_verify(self):
        self.assertFalse(self.client.post("/api/ledger/verify", data="{}", content_type="application/json").json()["valid"])
        self.assertEqual(self.client.post("/api/ledger/verify", data="nope", content_type="application/json").status_code, 400)

    def test_entries_are_recorded_with_time(self):
        before = timezone.now().replace(microsecond=0)
        self.save("t")
        self.assertGreaterEqual(LedgerEntry.objects.get().recorded_at, before)
        self.assertEqual(LedgerCheckpoint.objects.count(), 0)

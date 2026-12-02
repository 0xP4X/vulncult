#!/usr/bin/env python3
"""Verify a VulnCult ledger receipt without trusting VulnCult's servers.

    pip install cryptography
    python3 verify_receipt.py receipt.json [--key <base64url public key>]

Without --key the public key is fetched from https://vulncult.fly.dev/api/ledger/keys
and must match the receipt's key_id (the first 16 hex chars of SHA-256 of the key).
Pin the key yourself (--key) to remove even that dependency.

Checks: the body is canonical JSON, its SHA-256 equals entry_hash, and the
Ed25519 signature over the body is valid. Optionally pass --report report.json
(the signed report download) to confirm it is the exact report the receipt
fingerprints.
"""
import argparse
import base64
import hashlib
import json
import sys
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("receipt")
    parser.add_argument("--key", help="base64url Ed25519 public key to pin")
    parser.add_argument("--keys-url", default="https://vulncult.fly.dev/api/ledger/keys")
    parser.add_argument("--report", help="signed report JSON to compare with the receipt")
    args = parser.parse_args()

    data = json.load(open(args.receipt, encoding="utf-8"))
    data = data.get("receipt", data)
    body_text = data["body"]
    body = body_text.encode("utf-8")
    obj = json.loads(body_text)
    ok = True

    def report(name, passed, detail=""):
        nonlocal ok
        ok = ok and passed
        print(f"[{'PASS' if passed else 'FAIL'}] {name}{': ' + detail if detail else ''}")

    report("canonical body", canonical(obj) == body)
    digest = hashlib.sha256(body).hexdigest()
    report("fingerprint", digest == data.get("entry_hash"), digest)

    key_text = args.key
    if not key_text:
        with urllib.request.urlopen(args.keys_url, timeout=15) as resp:
            keys = {k["key_id"]: k["public_key"] for k in json.load(resp)["keys"]}
        key_text = keys.get(obj.get("key_id"))
        report("key published", bool(key_text), obj.get("key_id", ""))
        if not key_text:
            return 1
    raw = b64u_decode(key_text)
    report("key id matches key", hashlib.sha256(raw).hexdigest()[:16] == obj.get("key_id"))
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64u_decode(data["signature"]), body)
        report("Ed25519 signature", True)
    except (InvalidSignature, ValueError):
        report("Ed25519 signature", False)

    if args.report:
        report_bytes = canonical(json.load(open(args.report, encoding="utf-8")))
        report(
            "report matches",
            hashlib.sha256(report_bytes).hexdigest() == obj["statement"].get("report_sha256"),
        )

    s = obj["statement"]
    print(f"\nEntry #{obj['seq']} recorded {obj['recorded_at']}: {s['host']} scanned {s['scanned_at']}, risk {s['result']['risk']}")
    print("Chain position and checkpoints: compare with /api/ledger/checkpoints or your own archived copies.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

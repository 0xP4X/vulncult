"""VulnCult security ledger: signed, hash-chained statements about assessments.

Every saved assessment of a signed-in customer becomes one ledger entry:

    body = canonical_json({
        "v": 1, "seq": n, "prev": <hash of entry n-1>, "recorded_at": <UTC>,
        "key_id": <signing key id>, "statement": {... what the scan found ...},
    })
    entry_hash = sha256(body)               (hex)
    signature  = Ed25519(private_key, body) (base64url)

Changing, removing or back-dating any entry changes its hash and breaks every
later entry's ``prev`` link. Signed daily checkpoints (seq + head hash) are
published openly, so anyone who keeps a copy can detect a rewritten history.

Receipts contain the body, hash, signature and key id, so they can be checked
offline with only the public key (see tools/verify_receipt.py).

Canonical JSON: UTF-8, keys sorted, no insignificant whitespace, no NaN
(``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

GENESIS = "0" * 64
ENTRY_TYPE = "vulncult.assessment/v1"
CHECKPOINT_TYPE = "vulncult.checkpoint/v1"


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def _private_key():
    """The current signing key.

    ``VV_LEDGER_SIGNING_KEY`` (base64url of a 32-byte Ed25519 seed) when set;
    otherwise derived from SECRET_KEY with HKDF, so every deployment signs
    without extra setup. Public halves are stored in LedgerKey permanently.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    configured = (getattr(settings, "LEDGER_SIGNING_KEY", "") or "").strip()
    if configured:
        seed = b64u_decode(configured)
        if len(seed) != 32:
            raise ValueError("VV_LEDGER_SIGNING_KEY must be 32 bytes (base64url)")
    else:
        seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"vulncult-ledger", info=b"ed25519-v1").derive(
            settings.SECRET_KEY.encode("utf-8")
        )
    return Ed25519PrivateKey.from_private_bytes(seed)


def _public_raw(private) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def key_id_for(public_raw: bytes) -> str:
    return sha256_hex(public_raw)[:16]


def current_key():
    """(private key, LedgerKey row) for signing; registers the public key on first use."""
    from scanner.models import LedgerKey

    private = _private_key()
    raw = _public_raw(private)
    kid = key_id_for(raw)
    row, _ = LedgerKey.objects.get_or_create(key_id=kid, defaults={"public_key": b64u(raw)})
    return private, row


def verify_signature(public_key_b64u: str, body: bytes, signature_b64u: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(b64u_decode(public_key_b64u)).verify(b64u_decode(signature_b64u), body)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Statements
# ---------------------------------------------------------------------------

def statement_for_run(run) -> dict[str, Any]:
    """What the ledger asserts about one assessment. Only facts from the stored report."""
    report = run.report if isinstance(run.report, dict) else {}
    summary = report.get("summary") or {}
    checks = {}
    for check in report.get("checks") or []:
        if isinstance(check, dict) and check.get("id"):
            checks[str(check["id"])] = [str(check.get("status") or ""), str(check.get("severity") or "")]
    raw_target = report.get("target")
    if isinstance(raw_target, dict):
        raw_target = raw_target.get("url")
    target_url = str(raw_target or run.target)
    return {
        "type": ENTRY_TYPE,
        "run_id": str(run.id),
        "target": target_url,
        "host": (urlsplit(target_url).hostname or target_url)[:255],
        "profile": str(report.get("profile") or run.profile),
        "scanned_at": str(report.get("created_at") or run.created_at.isoformat()),
        "finished_at": str(report.get("finished_at") or ""),
        "schema_version": str(report.get("schema_version") or run.report_version),
        "engine_version": str(settings.SERVICE_VERSION),
        "result": {
            "risk": str(summary.get("risk") or run.risk),
            "severity_counts": {k: int(v) for k, v in (summary.get("severity_counts") or {}).items()},
            "checks": checks,
        },
        "report_sha256": sha256_hex(canonical(report)),
    }


# ---------------------------------------------------------------------------
# Appending
# ---------------------------------------------------------------------------

def _append(statement: dict[str, Any], *, run_id: str, owner, host: str):
    from scanner.models import LedgerEntry

    private, key_row = current_key()
    for attempt in range(5):
        try:
            with transaction.atomic():
                last = LedgerEntry.objects.select_for_update().order_by("-seq").first()
                seq = (last.seq + 1) if last else 1
                prev = last.entry_hash if last else GENESIS
                recorded_at = timezone.now().replace(microsecond=0)
                body_obj = {
                    "v": 1,
                    "seq": seq,
                    "prev": prev,
                    "recorded_at": recorded_at.isoformat().replace("+00:00", "Z"),
                    "key_id": key_row.key_id,
                    "statement": statement,
                }
                body = canonical(body_obj)
                return LedgerEntry.objects.create(
                    seq=seq,
                    entry_hash=sha256_hex(body),
                    prev_hash=prev,
                    body=body.decode("utf-8"),
                    signature=b64u(private.sign(body)),
                    key=key_row,
                    recorded_at=recorded_at,
                    run_id=run_id,
                    owner=owner,
                    host=host,
                )
        except IntegrityError:
            # Another writer took this sequence number first; read the new head and retry.
            if attempt == 4:
                raise
    return None


def record_run(run):
    """Append a ledger entry for a saved assessment (once per run). Never raises."""
    from scanner.models import LedgerEntry

    try:
        if not getattr(run, "owner_id", None):
            return None
        existing = LedgerEntry.objects.filter(run_id=str(run.id)).first()
        if existing:
            return existing
        maybe_checkpoint()
        statement = statement_for_run(run)
        return _append(statement, run_id=str(run.id), owner=run.owner, host=statement["host"])
    except Exception:
        logger.exception("ledger: could not record run %s", getattr(run, "id", "?"))
        return None


# ---------------------------------------------------------------------------
# Checkpoints
# ---------------------------------------------------------------------------

def create_checkpoint():
    """Sign the current head. Skips when nothing was added since the last checkpoint."""
    from scanner.models import LedgerCheckpoint, LedgerEntry

    head = LedgerEntry.objects.order_by("-seq").first()
    if head is None:
        return None
    latest = LedgerCheckpoint.objects.order_by("-seq").first()
    if latest and latest.seq >= head.seq:
        return latest  # nothing new to cover
    private, key_row = current_key()
    now = timezone.now().replace(microsecond=0)
    body = canonical(
        {
            "type": CHECKPOINT_TYPE,
            "seq": head.seq,
            "head": head.entry_hash,
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "key_id": key_row.key_id,
        }
    )
    try:
        return LedgerCheckpoint.objects.create(
            seq=head.seq,
            head_hash=head.entry_hash,
            body=body.decode("utf-8"),
            signature=b64u(private.sign(body)),
            key=key_row,
            created_at=now,
        )
    except IntegrityError:
        return LedgerCheckpoint.objects.filter(seq=head.seq).first()


def maybe_checkpoint() -> None:
    """Seal new entries at most once per 24 hours. Cheap when there is nothing to do; never raises."""
    from scanner.models import LedgerCheckpoint

    try:
        latest = LedgerCheckpoint.objects.order_by("-created_at").first()
        if latest is None or timezone.now() - latest.created_at >= timedelta(hours=24):
            create_checkpoint()
    except Exception:
        logger.exception("ledger: automatic checkpoint failed")


# ---------------------------------------------------------------------------
# Receipts and verification
# ---------------------------------------------------------------------------

def receipt(entry) -> dict[str, Any]:
    """Everything needed to verify one entry offline."""
    return {
        "format": "vulncult-receipt/v1",
        "seq": entry.seq,
        "entry_hash": entry.entry_hash,
        "body": entry.body,
        "signature": entry.signature,
        "key_id": entry.key_id,
        "public_key": entry.key.public_key,
        "algorithm": entry.key.algorithm,
    }


def verify_receipt(data: dict[str, Any]) -> dict[str, Any]:
    """Check a receipt against the signature, the stored chain and the checkpoints.

    Returns {"valid": bool, "checks": [{"name", "ok", "detail"}], ...}.
    """
    from scanner.models import LedgerCheckpoint, LedgerEntry, LedgerKey

    results: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> bool:
        results.append({"name": name, "ok": bool(ok), "detail": detail})
        return ok

    body_text = data.get("body")
    if not isinstance(body_text, str):
        add("Receipt format", False, "The receipt has no signed body.")
        return {"valid": False, "checks": results}
    body = body_text.encode("utf-8")
    try:
        body_obj = json.loads(body_text)
    except ValueError:
        add("Receipt format", False, "The signed body is not valid JSON.")
        return {"valid": False, "checks": results}
    if canonical(body_obj) != body:
        add("Receipt format", False, "The body is not in canonical form, so it was altered after signing.")
        return {"valid": False, "checks": results}

    computed = sha256_hex(body)
    add(
        "Fingerprint",
        computed == data.get("entry_hash"),
        "The SHA-256 of the body matches the stated fingerprint."
        if computed == data.get("entry_hash")
        else "The body's SHA-256 does not match the stated fingerprint.",
    )

    key = LedgerKey.objects.filter(key_id=str(body_obj.get("key_id") or "")).first()
    if key is None:
        add("Signature", False, "The signing key is not one VulnCult has published.")
    else:
        ok = verify_signature(key.public_key, body, str(data.get("signature") or ""))
        add(
            "Signature",
            ok,
            f"Signed with VulnCult key {key.key_id} (Ed25519)." if ok else "The signature does not match VulnCult's published key.",
        )

    seq = body_obj.get("seq")
    stored = LedgerEntry.objects.filter(seq=seq).first() if isinstance(seq, int) else None
    in_ledger = bool(stored and stored.entry_hash == computed)
    add(
        "Recorded in the ledger",
        in_ledger,
        f"Entry #{seq} in the ledger has exactly this fingerprint." if in_ledger else "The ledger holds no entry with this fingerprint at that position.",
    )

    chain_ok = False
    if stored is not None:
        prev = LedgerEntry.objects.filter(seq=stored.seq - 1).first()
        expected_prev = prev.entry_hash if prev else GENESIS
        chain_ok = body_obj.get("prev") == expected_prev and stored.prev_hash == expected_prev
    add(
        "Linked to the previous entry",
        chain_ok,
        "Its 'prev' field equals the fingerprint of the entry before it." if chain_ok else "Its link to the previous entry is broken.",
    )

    checkpoint = LedgerCheckpoint.objects.filter(seq__gte=seq if isinstance(seq, int) else 0).order_by("seq").first()
    covered = False
    if checkpoint is not None and in_ledger:
        # Check the whole segment this checkpoint seals: from just after the
        # previous checkpoint up to this one, so tampering anywhere in it shows.
        previous = LedgerCheckpoint.objects.filter(seq__lt=checkpoint.seq).order_by("-seq").first()
        segment_start = previous.seq + 1 if previous else 1
        covered = chain_intact(segment_start, checkpoint.seq)[0] and checkpoint.head_hash == (
            LedgerEntry.objects.filter(seq=checkpoint.seq).values_list("entry_hash", flat=True).first()
        ) and verify_signature(
            checkpoint.key.public_key, checkpoint.body.encode("utf-8"), checkpoint.signature
        )
        add(
            "Covered by a published checkpoint",
            covered,
            f"The chain from this entry to checkpoint #{checkpoint.seq} ({checkpoint.created_at:%d %b %Y}) is intact and the checkpoint is signed."
            if covered
            else "The chain between this entry and the next checkpoint does not verify.",
        )
    elif in_ledger:
        results.append({"name": "Covered by a published checkpoint", "ok": None, "detail": "Recorded after the latest checkpoint; it will be covered by the next one (within 24 hours of activity)."})

    hard = [r for r in results if r["ok"] is not None]
    return {
        "valid": all(r["ok"] for r in hard),
        "checks": results,
        "statement": body_obj.get("statement"),
        "seq": seq,
        "recorded_at": body_obj.get("recorded_at"),
        "checkpoint": checkpoint_public(checkpoint) if covered else None,
    }


def chain_intact(start_seq: int, end_seq: int) -> tuple[bool, int | None]:
    """Recompute hashes and links from start to end. Returns (ok, first bad seq)."""
    from scanner.models import LedgerEntry

    prev_entry = LedgerEntry.objects.filter(seq=start_seq - 1).only("entry_hash").first()
    prev = prev_entry.entry_hash if prev_entry else (GENESIS if start_seq == 1 else None)
    for entry in LedgerEntry.objects.filter(seq__gte=start_seq, seq__lte=end_seq).order_by("seq").iterator():
        body = entry.body.encode("utf-8")
        try:
            obj = json.loads(entry.body)
        except ValueError:
            return False, entry.seq
        if sha256_hex(body) != entry.entry_hash or obj.get("seq") != entry.seq:
            return False, entry.seq
        if prev is not None and (obj.get("prev") != prev or entry.prev_hash != prev):
            return False, entry.seq
        prev = entry.entry_hash
    return True, None


def checkpoint_public(cp) -> dict[str, Any]:
    return {
        "seq": cp.seq,
        "head": cp.head_hash,
        "created_at": cp.created_at.isoformat(),
        "body": cp.body,
        "signature": cp.signature,
        "key_id": cp.key_id,
    }


def new_share_token() -> str:
    return secrets.token_urlsafe(18)

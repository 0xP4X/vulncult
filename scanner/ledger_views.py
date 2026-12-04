"""HTTP API for the security ledger (see scanner/ledger.py).

Public, no sign-in: keys, checkpoints, head, a shared receipt, and verify.
Signed-in: a report's ledger entry, sharing it, and downloading the exact
report the entry fingerprints.
"""
from __future__ import annotations

import json

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_safe

from scanner import ledger
from scanner.models import LedgerCheckpoint, LedgerEntry, LedgerKey
from scanner.entitlements import has_full_report
from scanner.views import _can_view_full_run, _run_for_viewer, error, require_same_origin


def _public(response: JsonResponse, cache: int = 60) -> JsonResponse:
    response["Cache-Control"] = f"public, max-age={cache}"
    response["Access-Control-Allow-Origin"] = "*"
    return response


@require_safe
def keys(request: HttpRequest) -> JsonResponse:
    return _public(
        JsonResponse(
            {
                "keys": [
                    {
                        "key_id": k.key_id,
                        "algorithm": k.algorithm,
                        "public_key": k.public_key,
                        "encoding": "base64url, raw 32-byte Ed25519 public key",
                        "created_at": k.created_at.isoformat(),
                        "retired_at": k.retired_at.isoformat() if k.retired_at else None,
                    }
                    for k in LedgerKey.objects.all()
                ]
            }
        ),
        cache=300,
    )


@require_safe
def checkpoints(request: HttpRequest) -> JsonResponse:
    ledger.maybe_checkpoint()
    rows = LedgerCheckpoint.objects.select_related("key").order_by("-seq")[:200]
    return _public(JsonResponse({"checkpoints": [ledger.checkpoint_public(c) for c in rows]}))


@require_safe
def head(request: HttpRequest) -> JsonResponse:
    ledger.maybe_checkpoint()
    last = LedgerEntry.objects.order_by("-seq").only("seq", "entry_hash", "recorded_at").first()
    cp = LedgerCheckpoint.objects.order_by("-seq").first()
    return _public(
        JsonResponse(
            {
                "entries": last.seq if last else 0,
                "head": last.entry_hash if last else ledger.GENESIS,
                "head_recorded_at": last.recorded_at.isoformat() if last else None,
                "latest_checkpoint": ledger.checkpoint_public(cp) if cp else None,
            }
        ),
        cache=30,
    )


def _shared_entry(token: str):
    if not token or len(token) > 64:
        return None
    return LedgerEntry.objects.select_related("key").filter(share_token=token).first()


@require_safe
def shared_receipt(request: HttpRequest, token: str) -> JsonResponse:
    entry = _shared_entry(token)
    if entry is None:
        return error("This proof link is not valid or was withdrawn.", 404)
    ledger.maybe_checkpoint()
    receipt = ledger.receipt(entry)
    response = JsonResponse(
        {
            "receipt": receipt,
            "verification": ledger.verify_receipt(receipt),
            "shared_at": entry.shared_at.isoformat() if entry.shared_at else None,
            "verify_url": f"{settings.SITE_URL}/verify/{token}",
        }
    )
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@csrf_exempt  # read-only check of data the caller supplies; no session state involved
@require_http_methods(["POST"])
def verify(request: HttpRequest) -> JsonResponse:
    """Verify any receipt. No sign-in or same-origin check: auditors can call it from anywhere."""
    if len(request.body or b"") > 200_000:
        return error("receipt too large", 413)
    try:
        data = json.loads(request.body or b"{}")
    except ValueError:
        return error("send the receipt as JSON", 400)
    if isinstance(data, dict) and isinstance(data.get("receipt"), dict):
        data = data["receipt"]
    if not isinstance(data, dict):
        return error("send the receipt as JSON", 400)
    result = ledger.verify_receipt(data)
    response = JsonResponse(result)
    response["Access-Control-Allow-Origin"] = "*"
    response["Cache-Control"] = "no-store"
    return response


def _entry_for_run(request: HttpRequest, run_id: str):
    run, failure = _run_for_viewer(request, run_id)
    if failure is not None:
        return None, None, failure
    if not run.owner_id:
        return run, None, error("Only reports saved to an account are signed.", 404)
    entry = LedgerEntry.objects.select_related("key").filter(run_id=str(run.id)).first()
    return run, entry, None


def entry_public(entry, *, can_share: bool) -> dict:
    return {
        "seq": entry.seq,
        "entry_hash": entry.entry_hash,
        "recorded_at": entry.recorded_at.isoformat(),
        "key_id": entry.key_id,
        "shared": bool(entry.share_token),
        "verify_url": f"{settings.SITE_URL}/verify/{entry.share_token}" if entry.share_token else None,
        "can_share": can_share,
        "checkpointed": LedgerCheckpoint.objects.filter(seq__gte=entry.seq).exists(),
    }


@require_http_methods(["GET", "POST", "DELETE"])
@require_same_origin
def run_entry(request: HttpRequest, run_id: str) -> JsonResponse:
    """GET: the report's ledger entry. POST: create a public proof link. DELETE: withdraw it."""
    run, entry, failure = _entry_for_run(request, run_id)
    if failure is not None:
        return failure
    is_author = bool(request.user.is_authenticated and run.owner_id == request.user.pk)
    if entry is None and request.method == "GET":
        return JsonResponse({"entry": None})
    if entry is None:
        entry = ledger.record_run(run)
        if entry is None:
            return error("This report could not be signed. Try again.", 503)
    if request.method == "GET":
        return JsonResponse({"entry": entry_public(entry, can_share=is_author), "receipt": ledger.receipt(entry)})
    if not is_author:
        return error("Only the person who ran this assessment can share its proof.", 403)
    if request.method == "POST":
        if not entry.share_token:
            entry.share_token = ledger.new_share_token()
            entry.shared_at = timezone.now()
            entry.save(update_fields=["share_token", "shared_at"])
    else:
        entry.share_token = None
        entry.shared_at = None
        entry.save(update_fields=["share_token", "shared_at"])
    return JsonResponse({"entry": entry_public(entry, can_share=True)})


@require_safe
def run_signed_report(request: HttpRequest, run_id: str) -> HttpResponse:
    """The exact stored report whose SHA-256 the ledger entry records.

    This is the full report (every check and its evidence), so it carries the
    same gate as the brief: an active full-report plan and full access to the run.
    The receipt (a signed summary statement) stays available without it.
    """
    run, entry, failure = _entry_for_run(request, run_id)
    if failure is not None:
        return failure
    if not has_full_report(request.user):
        return error("an active full-report subscription is required", 402)
    if not _can_view_full_run(run, request.user):
        return error("run not found", 404)
    response = HttpResponse(ledger.canonical(run.report), content_type="application/json; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="vulncult-report-{run.id}.json"'
    response["Cache-Control"] = "no-store"
    return response

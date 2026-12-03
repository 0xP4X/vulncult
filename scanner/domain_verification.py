"""Domain ownership verification.

An asset proves its owner controls it by publishing a token either as a DNS
TXT record at ``_vulncult-challenge.<host>`` (value ``vulncult-verify=<token>``)
or as the exact body of ``https://<host>/.well-known/vulncult-verification.txt``.
IP-address assets can only use the file method.

The file fetch goes through the scanner's scope check (public addresses only,
whatever the deployment's scan scope) and pinned DNS, so it cannot be pointed at
private or internal addresses.

A failure is *transient* when the answer could not be obtained (DNS timeout,
connection error); only a definite answer (no record, wrong token, HTTP error,
wrong body) withdraws an earlier verification.
"""
from __future__ import annotations

import ipaddress
import secrets
from dataclasses import dataclass

from django.conf import settings
from django.utils import timezone

import verifier
from scanner.models import Asset

TXT_PREFIX = "vulncult-verify="
FILE_PATH = "/.well-known/vulncult-verification.txt"


@dataclass
class VerificationResult:
    ok: bool
    method: str
    detail: str
    transient: bool = False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def issue_token(asset: Asset) -> str:
    if not asset.verification_token:
        asset.verification_token = secrets.token_urlsafe(24)
        asset.save(update_fields=["verification_token"])
    return asset.verification_token


def instructions(asset: Asset) -> dict:
    token = issue_token(asset)
    host = asset.hostname
    return {
        "dns": {"name": f"_vulncult-challenge.{host}", "type": "TXT", "value": f"{TXT_PREFIX}{token}"},
        "file": {"url": f"https://{host}{FILE_PATH}", "content": token},
        "dns_allowed": not _is_ip(host),
    }


def _check_dns(host: str, token: str) -> str:
    """'match', 'absent' (a definite no) or 'error' (no answer obtained)."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return "error"
    try:
        answers = dns.resolver.resolve(f"_vulncult-challenge.{host}", "TXT", lifetime=5.0)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "absent"
    except Exception:
        return "error"
    for answer in answers:
        value = b"".join(getattr(answer, "strings", []) or []).decode("utf-8", "replace").strip()
        if value == f"{TXT_PREFIX}{token}":
            return "match"
    return "absent"


def _scope() -> str:
    return "loopback" if settings.VERIFIER_SCOPE == "loopback" else "public"


def _check_file(host: str, token: str) -> tuple[str, str]:
    """('match' | 'absent' | 'error', detail)."""
    try:
        target = verifier.parse_target(f"https://{host}", scope=_scope())
    except verifier.ScopeError as exc:
        return "absent", f"Address not allowed: {exc}"
    with verifier.pinned_dns(target):
        response = verifier.request_once("GET", f"https://{host}{FILE_PATH}", timeout=8.0, verify_tls=True)
    if not response.get("status"):
        return "error", f"Could not reach the site ({response.get('error') or 'no response'})"
    if int(response.get("status") or 0) != 200:
        return "absent", f"File not found (HTTP {response.get('status')})"
    if (response.get("body") or "").strip() != token:
        return "absent", "File found but its content is not the verification token"
    return "match", "File matches"


def verify(asset: Asset) -> VerificationResult:
    token = issue_token(asset)
    host = asset.hostname
    now = timezone.now()
    dns_state = "absent" if _is_ip(host) else _check_dns(host, token)
    if dns_state == "match":
        result = VerificationResult(True, "dns", "DNS TXT record matches")
    else:
        file_state, detail = _check_file(host, token)
        if file_state == "match":
            result = VerificationResult(True, "file", detail)
        else:
            if not _is_ip(host):
                dns_note = "DNS lookup did not answer." if dns_state == "error" else "No matching DNS record."
                detail = f"{dns_note} {detail}"
            result = VerificationResult(False, "file", detail, transient="error" in (dns_state, file_state))
    asset.verification_checked_at = now
    if result.ok:
        asset.verified_at = asset.verified_at or now
        asset.verification_method = result.method
        asset.verification_error = ""
    elif result.transient:
        asset.verification_error = f"Check could not complete: {result.detail}"[:255]
    else:
        asset.verified_at = None
        asset.verification_error = result.detail[:255]
    asset.save(update_fields=["verification_checked_at", "verified_at", "verification_method", "verification_error"])
    return result

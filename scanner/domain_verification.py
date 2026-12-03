"""Domain ownership verification.

An asset proves its owner controls it by publishing a token either as a DNS
TXT record at ``_vulncult-challenge.<host>`` (value ``vulncult-verify=<token>``)
or as the exact body of ``https://<host>/.well-known/vulncult-verification.txt``.
IP-address assets can only use the file method.

The file fetch goes through the scanner's scope check and pinned DNS, so it
cannot be pointed at private or internal addresses.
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


def _check_dns(host: str, token: str) -> bool:
    import dns.resolver

    try:
        answers = dns.resolver.resolve(f"_vulncult-challenge.{host}", "TXT", lifetime=5.0)
    except Exception:
        return False
    for answer in answers:
        value = b"".join(getattr(answer, "strings", []) or []).decode("utf-8", "replace").strip()
        if value == f"{TXT_PREFIX}{token}":
            return True
    return False


def _check_file(host: str, token: str) -> tuple[bool, str]:
    try:
        target = verifier.parse_target(f"https://{host}", scope=settings.VERIFIER_SCOPE)
    except verifier.ScopeError as exc:
        return False, f"Address not allowed: {exc}"
    with verifier.pinned_dns(target):
        response = verifier.request_once("GET", f"https://{host}{FILE_PATH}", timeout=8.0, verify_tls=True)
    if not response.get("ok") or int(response.get("status") or 0) != 200:
        return False, f"File not found (HTTP {response.get('status') or 'error'})"
    if (response.get("body") or "").strip() != token:
        return False, "File found but its content is not the verification token"
    return True, "File matches"


def verify(asset: Asset) -> VerificationResult:
    token = issue_token(asset)
    host = asset.hostname
    now = timezone.now()
    if not _is_ip(host) and _check_dns(host, token):
        result = VerificationResult(True, "dns", "DNS TXT record matches")
    else:
        ok, detail = _check_file(host, token)
        result = VerificationResult(ok, "file", detail if ok else (detail if _is_ip(host) else f"No matching DNS record. {detail}"))
    asset.verification_checked_at = now
    if result.ok:
        asset.verified_at = asset.verified_at or now
        asset.verification_method = result.method
        asset.verification_error = ""
    else:
        asset.verified_at = None
        asset.verification_error = result.detail[:255]
    asset.save(update_fields=["verification_checked_at", "verified_at", "verification_method", "verification_error"])
    return result

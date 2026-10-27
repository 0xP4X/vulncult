from __future__ import annotations

import re
from pathlib import Path

import markdown
from django.conf import settings


class LegalDocumentNotFound(LookupError):
    pass


LEGAL_DOCUMENTS = {
    "terms": {
        "title": "Terms of Service",
        "summary": "The contract for using VulnCult, plans, payments, and authorized assessments.",
        "category": "Legal",
    },
    "refund": {
        "title": "Refund Policy",
        "summary": "Cancellation, refund eligibility, chargebacks, and how to request a refund.",
        "category": "Legal",
    },
    "privacy": {
        "title": "Privacy Policy",
        "summary": "What personal data we process, why, where it goes, and how long we keep it.",
        "category": "Legal",
    },
    "cookies": {
        "title": "Cookie Policy",
        "summary": "Essential, consent-based analytics, retention, and how to change your choice.",
        "category": "Legal",
    },
    "acceptable-use": {
        "title": "Acceptable Use Policy",
        "summary": "Authorization, prohibited targets, safe testing, disclosure, and enforcement.",
        "category": "Legal",
    },
    "dpa": {
        "title": "Data Processing Addendum",
        "summary": "Processor obligations, subprocessors, transfers, security, and deletion.",
        "category": "Legal",
    },
    "security": {
        "title": "Security",
        "summary": "Security controls and reporting limits.",
        "category": "Trust",
    },
    "ai-policy": {
        "title": "AI and Orchestration Policy",
        "summary": "How deterministic orchestration works and where model assistance is bounded.",
        "category": "Trust",
    },
    "subprocessors": {
        "title": "Subprocessors",
        "summary": "How we manage service providers for the hosted Service.",
        "category": "Trust",
    },
    "disclosure": {
        "title": "Responsible Disclosure Policy",
        "summary": "How to report a vulnerability, safe harbor, and disclosure expectations.",
        "category": "Trust",
    },
}

_LEGAL_TOKEN_RE = re.compile(r"\{\{(legal_entity|legal_email|privacy_email|security_email|legal_version)\}\}")


def legal_dir() -> Path:
    return Path(settings.LEGAL_DIR)


def _substitute(text: str) -> str:
    values = {
        "legal_entity": settings.LEGAL_ENTITY,
        "legal_email": settings.LEGAL_EMAIL,
        "privacy_email": settings.PRIVACY_EMAIL,
        "security_email": settings.SECURITY_EMAIL,
        "legal_version": settings.LEGAL_VERSION,
    }
    return _LEGAL_TOKEN_RE.sub(lambda match: values[match.group(1)], text)


def _title(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def _summary(text: str) -> str:
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "|", "-", "*", "```", ">", "**")):
            continue
        value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
        value = re.sub(r"[*_`]", "", value)
        value = re.sub(r"\s+", " ", value).strip()
        if value:
            return value[:177].rstrip() + "..." if len(value) > 180 else value
    return ""


def list_legal_documents() -> list[dict[str, str]]:
    documents: list[dict[str, str]] = []
    for slug, meta in LEGAL_DOCUMENTS.items():
        path = legal_dir() / f"{slug}.md"
        if not path.is_file():
            continue
        text = _substitute(path.read_text(encoding="utf-8"))
        documents.append(
            {
                "slug": slug,
                "title": _title(text, meta["title"]),
                "summary": _summary(text) or meta["summary"],
                "category": meta["category"],
                "version": settings.LEGAL_VERSION,
            }
        )
    return documents


def render_legal_document(slug: str) -> dict[str, str]:
    if slug not in LEGAL_DOCUMENTS:
        raise LegalDocumentNotFound(slug)
    path = legal_dir() / f"{slug}.md"
    if not path.is_file():
        raise LegalDocumentNotFound(slug)
    text = _substitute(path.read_text(encoding="utf-8"))
    html = markdown.markdown(
        text,
        extensions=["fenced_code", "tables", "toc", "sane_lists"],
    )
    return {
        "slug": slug,
        "title": _title(text, LEGAL_DOCUMENTS[slug]["title"]),
        "summary": _summary(text) or LEGAL_DOCUMENTS[slug]["summary"],
        "category": LEGAL_DOCUMENTS[slug]["category"],
        "version": settings.LEGAL_VERSION,
        "html": html,
    }

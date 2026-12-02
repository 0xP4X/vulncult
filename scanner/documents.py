from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings


class DocumentNotFound(LookupError):
    pass


# Publication order is explicit so the index and sidebar stay stable. Each
# document lives in ``docs/<slug>.json`` as typed sections; the Markdown
# sources were converted once at build time.
DOCUMENTS: tuple[dict[str, object], ...] = (
    {
        "slug": "platform-overview",
        "title": "Platform overview",
        "category": "Get started",
        "order": 10,
    },
    {
        "slug": "verification-method",
        "title": "Verification method",
        "category": "Get started",
        "order": 20,
    },
    {
        "slug": "module-reference",
        "title": "Module reference",
        "category": "Product",
        "order": 30,
    },
    {
        "slug": "api-reference",
        "title": "API reference",
        "category": "API",
        "order": 40,
    },
    {
        "slug": "api-access",
        "title": "API access",
        "category": "API",
        "order": 50,
    },
    {
        "slug": "ai-and-mcp",
        "title": "AI and MCP integration",
        "category": "AI and MCP",
        "order": 60,
    },
    {
        "slug": "verify-proof",
        "title": "Verify a proof of assessment",
        "category": "Trust",
        "order": 65,
    },
    {
        "slug": "responsible-use",
        "title": "Responsible use",
        "category": "Operations",
        "order": 70,
    },
    {
        "slug": "cli-reference",
        "title": "CLI reference",
        "category": "CLI",
        "order": 80,
    },
    {
        "slug": "design-system",
        "title": "Design system",
        "category": "Operations",
        "order": 90,
    },
)

CATEGORIES: tuple[str, ...] = (
    "Get started",
    "Product",
    "API",
    "AI and MCP",
    "Trust",
    "Operations",
    "CLI",
)

_BY_SLUG = {str(document["slug"]): document for document in DOCUMENTS}

# Older filenames still work so bookmarks built from the previous ".md" URLs
# keep resolving after the format change.
_LEGACY_NAMES = {
    "00-OVERVIEW.md": "platform-overview",
    "01-VERIFICATION.md": "verification-method",
    "02-MODULES.md": "module-reference",
    "03-API.md": "api-reference",
    "04-API-ACCESS.md": "api-access",
    "05-RESPONSIBLE-USE.md": "responsible-use",
    "06-AI-AND-MCP.md": "ai-and-mcp",
    "07-RESOURCES.md": "security-resources",
    "08-DESIGN-SYSTEM.md": "design-system",
}


def docs_dir() -> Path:
    return Path(settings.DOCS_DIR)


def list_categories() -> list[dict[str, object]]:
    grouped: list[dict[str, object]] = []
    for category in CATEGORIES:
        documents = [document for document in DOCUMENTS if document["category"] == category]
        if not documents:
            continue
        grouped.append(
            {
                "name": category,
                "documents": [
                    {"slug": str(document["slug"]), "title": str(document["title"])}
                    for document in documents
                ],
            }
        )
    return grouped


def list_documents() -> list[dict[str, object]]:
    documents = []
    for document in sorted(DOCUMENTS, key=lambda item: int(item["order"])):  # type: ignore[call-overload]
        slug = str(document["slug"])
        path = docs_dir() / f"{slug}.json"
        summary = ""
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                data = {}
            summary = str(data.get("summary") or "")
        documents.append(
            {
                "slug": slug,
                "title": str(document["title"]),
                "summary": summary,
                "category": str(document["category"]),
                "category_order": CATEGORIES.index(str(document["category"])),
                "order": document["order"],
            }
        )
    return documents


def _resolve(name: str) -> str:
    if name in _BY_SLUG:
        return name
    if name in _LEGACY_NAMES:
        return _LEGACY_NAMES[name]
    if name.endswith(".json") and name[:-5] in _BY_SLUG:
        return name[:-5]
    raise DocumentNotFound(name)


def render_document(name: str) -> dict[str, object]:
    slug = _resolve(name)
    path = docs_dir() / f"{slug}.json"
    if not path.is_file():
        raise DocumentNotFound(name)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise DocumentNotFound(name) from exc
    document = _BY_SLUG[slug]
    return {
        "slug": slug,
        "title": str(data.get("title") or document["title"]),
        "category": str(document["category"]),
        "summary": str(data.get("summary") or ""),
        "sections": data.get("sections", []),
    }

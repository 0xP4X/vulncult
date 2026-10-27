from __future__ import annotations

import re
from pathlib import Path

import markdown
from django.conf import settings


class DocumentNotFound(LookupError):
    pass


PUBLIC_DOCUMENTS = frozenset(
    {
        "00-OVERVIEW.md",
        "01-VERIFICATION.md",
        "02-MODULES.md",
        "03-API.md",
        "04-API-ACCESS.md",
        "05-RESPONSIBLE-USE.md",
        "06-AI-AND-MCP.md",
        "07-RESOURCES.md",
        "08-DESIGN-SYSTEM.md",
    }
)


def docs_dir() -> Path:
    return Path(settings.DOCS_DIR)


def doc_excerpt(text: str) -> str:
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "|", "-", "*", "```", ">")):
            continue
        value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
        value = re.sub(r"[*_`]", "", value)
        value = re.sub(r"\s+", " ", value).strip()
        if not value:
            continue
        if len(value) > 180:
            value = value[:177].rstrip() + "..."
        return value
    return ""


def list_documents() -> list[dict[str, str]]:
    docs = []
    for path in sorted(docs_dir().glob("*.md")):
        if path.name not in PUBLIC_DOCUMENTS:
            continue
        text = path.read_text(encoding="utf-8")
        title = path.stem
        for line in text.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                break
        docs.append({"slug": path.name, "title": title, "summary": doc_excerpt(text)})
    return docs


def render_document(name: str) -> dict[str, str]:
    safe_name = Path(name).name
    if safe_name != name or safe_name not in PUBLIC_DOCUMENTS:
        raise DocumentNotFound(name)
    path = docs_dir() / safe_name
    if not path.is_file():
        raise DocumentNotFound(name)
    text = path.read_text(encoding="utf-8")
    html = markdown.markdown(text, extensions=["fenced_code", "tables", "toc"])
    html = re.sub(
        r"(<table>.*?</table>)",
        r'<div class="table-scroll">\1</div>',
        html,
        flags=re.DOTALL,
    )
    title = safe_name
    for line in text.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
            break
    return {"slug": name, "title": title, "html": html}

"""CISA KEV feed parsing and storage (shared by the sync and import_cisa_kev)."""
from __future__ import annotations

from datetime import date, datetime, time as dt_time, timezone as datetime_timezone
from typing import Any

from django.utils import timezone

from scanner.models import Advisory
from scanner.vulns.store import Fetch, merge_unique

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def _kev_date(value: object) -> date | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _day_start(value: date | None):
    if value is None:
        return None
    return timezone.make_aware(datetime.combine(value, dt_time.min), datetime_timezone.utc)


def parse_kev(data: Any) -> list[dict] | None:
    """KEV entries with a CVE id, newest first; None when the feed has no vulnerabilities array."""
    vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulnerabilities, list):
        return None
    entries = [entry for entry in vulnerabilities if str(entry.get("cveID") or "").startswith("CVE-")]
    entries.sort(key=lambda entry: str(entry.get("dateAdded") or ""), reverse=True)
    return entries


def kev_values(entry: dict) -> dict:
    """Advisory field values for one KEV entry."""
    cve_id = str(entry["cveID"]).strip()
    added = _kev_date(entry.get("dateAdded"))
    product = f"{entry.get('vendorProject', '').strip()}: {entry.get('product', '').strip()}".strip(": ")
    return {
        "title": str(entry.get("vulnerabilityName") or cve_id),
        "description": str(entry.get("shortDescription") or ""),
        "published": _day_start(added),
        "modified": _day_start(added),
        "products": [product] if product else [],
        "affected": [
            {
                "vendor": str(entry.get("vendorProject") or ""),
                "product": str(entry.get("product") or ""),
                "source": "cisa-kev",
            }
        ],
        "references": [
            {"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "source": "nvd"},
            {"url": KEV_CATALOG_URL, "source": "cisa-kev"},
        ],
        "known_exploited": True,
        "known_ransomware": str(entry.get("knownRansomwareCampaignUse") or "").lower() == "known",
        "exploit_added": added,
        "kev_due_date": _kev_date(entry.get("dueDate")),
        "required_action": str(entry.get("requiredAction") or ""),
        "notes": str(entry.get("notes") or ""),
        "source": "cisa-kev",
        "source_url": KEV_CATALOG_URL,
    }


def apply_kev_entry(entry: dict) -> bool:
    """Create or update the advisory for one KEV entry; True when it was created."""
    cve_id = str(entry["cveID"]).strip()
    values = kev_values(entry)
    advisory = Advisory.objects.filter(cve_id=cve_id).first()
    if advisory is None:
        Advisory.objects.create(cve_id=cve_id, **values)
        return True
    for field in ("known_exploited", "known_ransomware", "exploit_added", "kev_due_date", "required_action"):
        setattr(advisory, field, values[field])
    if not advisory.description:
        advisory.description = values["description"]
    if not advisory.published:
        advisory.published = values["published"]
    advisory.products = merge_unique(advisory.products, values["products"])
    advisory.affected = merge_unique(advisory.affected, values["affected"])
    advisory.references = merge_unique(advisory.references, values["references"])
    if values["notes"]:
        lines = [line for line in advisory.notes.splitlines() if line]
        if values["notes"] not in lines:
            lines.append(values["notes"])
        advisory.notes = "\n".join(lines)
    advisory.save()
    return False


def sync_kev(fetch: Fetch) -> int:
    entries = parse_kev(fetch(KEV_URL, {}))
    if entries is None:
        raise ValueError("KEV feed has no vulnerabilities array")
    for entry in entries:
        apply_kev_entry(entry)
    return len(entries)

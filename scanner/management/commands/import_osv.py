from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import requests
from django.core.management.base import BaseCommand, CommandError

from scanner.models import Advisory

logger = logging.getLogger(__name__)

OSV_API_URL = "https://api.osv.dev/v1"


def _parse_osv_raw(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Extract the advisory payload from an OSV envelope."""
    advisory_data = raw.get("vulnerability")
    if not isinstance(advisory_data, dict):
        return None
    return advisory_data.get("affected") and advisory_data or None


class Command(BaseCommand):
    help = "Import vulnerability data from the OSV open-source vulnerability API and update advisories."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=0,
            help="Maximum advisories to process (0 means all matching advisories).",
        )
        parser.add_argument(
            "--cve-id",
            action="append",
            default=[],
            help="Exact CVE ID to import (repeatable). If omitted, processes all advisories with source=nvd.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Parse and report without writing to the database.",
        )

    def handle(self, *args, **options):
        cve_ids = options["cve_id"]
        limit = max(0, int(options["limit"]))

        # Build the set of CVE IDs to process
        if cve_ids:
            target_ids = {str(cid).strip().upper() for cid in cve_ids}
        else:
            target_ids = None

        advisories_qs = Advisory.objects.all()
        if target_ids:
            advisories_qs = advisories_qs.filter(cve_id__in=target_ids)

        if target_ids and not advisories_qs.exists():
            raise CommandError("None of the specified CVE IDs were found in the advisory database.")

        dry_run = options["dry_run"]
        processed = 0
        matched = 0
        updated = 0

        for advisory in advisories_qs.iterator():
            cve_id_match = str(advisory.cve_id).upper()
            if target_ids and cve_id_match not in target_ids:
                continue

            # Search OSV for this CVE
            try:
                osv_response = requests.post(
                    f"{OSV_API_URL}/query",
                    json={"ids": [cve_id_match]},
                    timeout=30,
                )
                osv_response.raise_for_status()
                osv_data = osv_response.json()
            except requests.RequestException as exc:
                logger.warning("OSV API request failed for %s: %s", cve_id_match, exc)
                processed += 1
                continue

            # OSV wraps results under osv: [{cve_id, ...}, ...]
            osv_advisory = _parse_osv_raw(osv_data)
            if not osv_advisory:
                processed += 1
                continue

            matched += 1

            # Extract fields
            osv_cve = osv_advisory.get("cve_id", advisory.cve_id)
            # OSV-affected entries
            affected = osv_advisory.get("affected") or []
            products = []
            fixed = []
            severities_by_module = {}
            for af in affected:
                vendor = af.get("vendor", "").strip()
                product_name = af.get("product", "").strip()
                if vendor or product_name:
                    products.append(f"{vendor}: {product_name}".strip(": "))
                for version_range in af.get("versions", []) or []:
                    status = (version_range.get("status") or "").lower()
                    version_str = version_range.get("version", "")
                    if status == "affected":
                        # Collect affected version ranges
                        fixed.append(version_str)  # we'll invert this: if you're NOT in these, you're fixed

            # Try to get CVSS/severity from the OSV payload
            # OSV often has cvss field at top level or in configuration
            cvss_score = None
            osv_cvss = osv_advisory.get("cvss")
            if isinstance(osv_cvss, dict):
                cvss_score = osv_cvss.get("score")
            elif isinstance(osv_cvss, (int, float)):
                cvss_score = float(osv_cvss)

            # Determine severity
            osv_severity = None
            if cvss_score is not None:
                if cvss_score >= 9.0:
                    osv_severity = "critical"
                elif cvss_score >= 7.0:
                    osv_severity = "high"
                elif cvss_score >= 4.0:
                    osv_severity = "medium"
                else:
                    osv_severity = "low"

            # Build references from OSV
            references = osv_advisory.get("references", [])
            refs = []
            seen_urls: set[str] = set()
            for ref in references:
                url = str(ref.get("url") or "").strip()
                if url and url not in seen_urls:
                    seen_urls.add(url)
                    source = ref.get("source", "osv-dev")
                    refs.append({"url": url, "source": source})

            # Get already-synced data
            already_known_exploited = advisory.known_exploited

            if dry_run:
                self.stdout.write(
                    f"DRY {advisory.cve_id} osv_severity={osv_severity} "
                    f"cvss={cvss_score} products={products[:3] if products else '-'} "
                    f"refs={len(refs)}"
                )
                processed += 1
                continue

            # Update advisory fields
            if advisory.known_exploited != already_known_exploited:
                # leave known_exploited unchanged from OSV import
                pass

            if cvss_score is not None and advisory.cvss_score != cvss_score:
                advisory.cvss_score = cvss_score

            if osv_severity is not None and advisory.severity != osv_severity:
                advisory.severity = osv_severity

            if products:
                # merge with existing
                existing = advisory.products or []
                merged = list(existing)
                for p in products:
                    if p not in merged:
                        merged.append(p)
                advisory.products = merged

            if refs:
                existing_refs = advisory.references or []
                merged_refs = list(existing_refs)
                for r in refs:
                    if r["url"] not in [x.get("url", "") for x in merged_refs]:
                        merged_refs.append(r)
                advisory.references = merged_refs

            # Store OSV source marker
            if advisory.source != "osv":
                advisory.source = "osv"
                advisory.source_url = f"https://osv.dev/vuln/{advisory.cve_id}"

            advisory.save(
                update_fields=[
                    "cvss_score",
                    "severity",
                    "products",
                    "references",
                    "source",
                    "source_url",
                ]
            )
            updated += 1
            processed += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Processed {processed} advisories; matched {matched}; updated {updated}."
            )
        )
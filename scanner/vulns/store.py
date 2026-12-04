"""Shared storage helpers for the catalogue sources."""
from __future__ import annotations

from typing import Any, Callable, Iterable

from scanner.models import Advisory, AffectedRange

Fetch = Callable[[str, dict], Any]
VERSION_MAX = 64  # AffectedRange version field length
PRUNE_GUARD = 5  # an empty feed never prunes a product holding more ranges than this
MAX_CONSECUTIVE_FAILURES = 10  # a source stops after this many products fail in a row
BREAKER_MESSAGE = f"stopped after {MAX_CONSECUTIVE_FAILURES} consecutive failures"


class TruncatedFeed(Exception):
    """A paged feed stopped before the total it announced."""


def fits_version(value: str) -> bool:
    return len(value) <= VERSION_MAX


def replace_ranges(advisory: Advisory, source: str, product_keys: Iterable[str], ranges: Iterable[dict]) -> None:
    """Replace this source's ranges for these products with ``ranges`` (deduplicated)."""
    advisory.ranges.filter(source=source, product_key__in=list(product_keys)).delete()
    unique: dict[tuple, dict] = {}
    for item in ranges:
        key = (
            item["product_key"],
            item["version_start"],
            item["start_inclusive"],
            item["version_end"],
            item["end_inclusive"],
        )
        unique.setdefault(key, item)
    AffectedRange.objects.bulk_create(
        [AffectedRange(advisory=advisory, source=source, **item) for item in unique.values()]
    )


def merge_unique(current: list[Any], incoming: list[Any]) -> list[Any]:
    merged = list(current or [])
    for item in incoming:
        if item not in merged:
            merged.append(item)
    return merged


def prune_ranges(source: str, product_key: str, returned: Iterable[str], problems: list[str]) -> None:
    """Delete ``source`` ranges of ``product_key`` whose CVE is not in ``returned``.

    Call only after every query for the product completed. An empty answer for a
    product that holds more than ``PRUNE_GUARD`` ranges is treated as a feed
    fault: nothing is deleted and the refusal is added to ``problems``.
    """
    returned = set(returned)
    held = AffectedRange.objects.filter(source=source, product_key=product_key)
    if not returned and held.count() > PRUNE_GUARD:
        problems.append(f"refusing to prune {product_key}: feed returned nothing")
        return
    held.exclude(advisory__cve_id__in=returned).delete()


def summarize_problems(problems: list[str], keep: int = 5) -> str:
    """One line for ``CatalogueSync.errors``: the first ``keep`` problems and how many more."""
    text = "; ".join(problems[:keep])
    if len(problems) > keep:
        text += f"; (+{len(problems) - keep} more)"
    return text

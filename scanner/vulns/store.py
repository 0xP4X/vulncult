"""Shared storage helpers for the catalogue sources."""
from __future__ import annotations

from typing import Any, Callable, Iterable

from scanner.models import Advisory, AffectedRange

Fetch = Callable[[str, dict], Any]
VERSION_MAX = 64  # AffectedRange version field length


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

"""Lenient version parsing and range checks for detected software versions.

Scanners see versions like "2.4.41-ubuntu", "1.12.4.min", "v3" or
"7.2.5 build 1517". We keep the numeric dotted core plus an optional build
number and compare padded tuples. Nothing here raises on odd input: an
unparseable version yields None so callers can treat the match as unknown.
"""
from __future__ import annotations

import re

_MAX_LEN = 200
_CORE = re.compile(r"\s*[vV]?(\d{1,15}(?:\.\d{1,15})*)")
_BUILD = re.compile(r"[\s._-]*(?:build|b)[\s._-]*(\d{1,15})", re.IGNORECASE)
_BUILD_MARK = "build"


def parse_version(text: str) -> tuple[int | str, ...] | None:
    """Return (core..., ["build", n]) or None when there is no leading number."""
    if not isinstance(text, str) or not text:
        return None
    text = text[:_MAX_LEN]
    core = _CORE.match(text)
    if not core:
        return None
    parts: list[int | str] = [int(p) for p in core.group(1).split(".")]
    build = _BUILD.match(text, core.end())
    if build:
        parts += [_BUILD_MARK, int(build.group(1))]
    return tuple(parts)


def _split(parsed: tuple[int | str, ...]) -> tuple[tuple[int, ...], int]:
    if _BUILD_MARK in parsed:
        i = parsed.index(_BUILD_MARK)
        return tuple(parsed[:i]), int(parsed[i + 1])
    return tuple(parsed), 0


def _compare(a: tuple[int | str, ...], b: tuple[int | str, ...]) -> int:
    (core_a, build_a), (core_b, build_b) = _split(a), _split(b)
    width = max(len(core_a), len(core_b))
    key_a = core_a + (0,) * (width - len(core_a)) + (build_a,)
    key_b = core_b + (0,) * (width - len(core_b)) + (build_b,)
    return (key_a > key_b) - (key_a < key_b)


def in_range(version: str, *, start: str | None, start_inclusive: bool,
             end: str | None, end_inclusive: bool) -> bool | None:
    """Whether version lies within [start, end] (inclusivity per bound).

    None when the version, or a bound that was given, cannot be parsed.
    """
    v = parse_version(version)
    if v is None:
        return None
    if start is not None:
        s = parse_version(start)
        if s is None:
            return None
        c = _compare(v, s)
        if c < 0 or (c == 0 and not start_inclusive):
            return False
    if end is not None:
        e = parse_version(end)
        if e is None:
            return None
        c = _compare(v, e)
        if c > 0 or (c == 0 and not end_inclusive):
            return False
    return True

"""Lenient version parsing and range checks for detected software versions.

Scanners see versions like "2.4.41-ubuntu", "1.12.4.min", "v3", "1.1.1w",
"2.0.0-rc1" or "7.2.5 build 1517". ``parse_version`` keeps the numeric
dotted core and tags what follows: an OpenSSL-style letter, a pre-release,
a build number, or an unrecognised suffix. Known-benign suffixes (distro
tags, ".min", "~deb", "+meta", "p1") are dropped. Nothing here raises on
odd input; when the answer cannot be known, ``in_range`` returns None.

Callers must compare versions through ``in_range``: raw tuples of
different shapes are not a total order (and may raise TypeError).
"""
from __future__ import annotations

import re

_MAX_LEN = 200
_CORE = re.compile(r"\s*[vV]?(\d{1,15}(?:\.\d{1,15})*)")
# OpenSSL style: "1.1.1w", "1.0.2zf" (letters glued to the core, nothing after but a separator)
_LETTER = re.compile(r"([a-z]{1,2})(?![a-z0-9])")
_PRE = re.compile(
    r"(?:[-._ ]?(dev|alpha|beta|preview|pre|rc)(?![a-z])[-._ ]?(\d{1,15})?|-(a|b)(\d{1,15}))(?![a-z])",
    re.IGNORECASE,
)
_PRE_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "pre": 3, "preview": 3, "rc": 3}
_BUILD = re.compile(r"[\s,._-]*build[\s._-]*(\d{1,15})", re.IGNORECASE)
_BENIGN = re.compile(
    r"(?:[~+(\s]"  # Debian "~deb", semver "+meta", "(Ubuntu)", trailing words
    r"|[-._]?(?:p\d|min\b|ubuntu|debian|deb\d|el\d|fc\d|centos|rhel|alpine|final\b|release\b|ga\b|lts\b|stable\b)"
    r"|-\d+(?:ubuntu|deb|\.?el|build|\.fc))",
    re.IGNORECASE,
)

LETTER, PRE, BUILD, SUFFIX = "letter", "pre", "build", "suffix"


def parse_version(text: str) -> tuple[int | str, ...] | None:
    """Return (core..., [tag, value...]...) or None when there is no leading number.

    Tags, in order when present: ("letter", s), ("pre", rank, n), ("build", n),
    ("suffix", s) for anything unrecognised.
    """
    if not isinstance(text, str) or not text:
        return None
    text = text[:_MAX_LEN]
    m = _CORE.match(text)
    if not m:
        return None
    parts: list[int | str] = [int(p) for p in m.group(1).split(".")]
    pos = m.end()
    if (m := _LETTER.match(text, pos)):
        parts += [LETTER, m.group(1)]
        pos = m.end()
    if (m := _PRE.match(text, pos)):
        word = (m.group(1) or m.group(3)).lower()
        parts += [PRE, _PRE_RANK[word], int(m.group(2) or m.group(4) or 0)]
        pos = m.end()
    if (m := _BUILD.match(text, pos)):
        parts += [BUILD, int(m.group(1))]
        pos = m.end()
    rest = text[pos:]
    if rest and not _BENIGN.match(rest):
        parts += [SUFFIX, rest.strip().lower()]
    return tuple(parts)


def _fields(parsed: tuple[int | str, ...]) -> dict:
    out: dict = {"core": []}
    i = 0
    while i < len(parsed) and isinstance(parsed[i], int):
        out["core"].append(parsed[i])
        i += 1
    while i < len(parsed):
        tag = parsed[i]
        if tag == PRE:
            out[PRE] = (parsed[i + 1], parsed[i + 2])
            i += 3
        else:
            out[tag] = parsed[i + 1]
            i += 2
    return out


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def _compare(version: tuple, bound: tuple) -> int | None:
    """-1/0/1 for version vs bound, or None when the order is unknown."""
    v, b = _fields(version), _fields(bound)
    width = max(len(v["core"]), len(b["core"]))
    c = _cmp(v["core"] + [0] * (width - len(v["core"])), b["core"] + [0] * (width - len(b["core"])))
    if c:
        return c
    # A letter sorts after the bare core ("1.1.1w" > "1.1.1"), then by length and alphabet.
    lv, lb = v.get(LETTER), b.get(LETTER)
    if lv != lb:
        if lv is None or lb is None:
            return -1 if lv is None else 1
        return _cmp((len(lv), lv), (len(lb), lb))
    if v.get(SUFFIX) != b.get(SUFFIX):
        return None
    # A pre-release sorts before its release.
    pv, pb = v.get(PRE), b.get(PRE)
    if pv != pb:
        if pv is None or pb is None:
            return 1 if pv is None else -1
        return _cmp(pv, pb)
    # Builds: a bound without one covers every build of that core; a version
    # without one cannot be placed against a bound that has one.
    if BUILD not in b:
        return 0
    if BUILD not in v:
        return None
    return _cmp(v[BUILD], b[BUILD])


def in_range(version: str, *, start: str | None, start_inclusive: bool,
             end: str | None, end_inclusive: bool) -> bool | None:
    """Whether version lies within [start, end] (inclusivity per bound).

    None when the version or a given bound cannot be parsed, or when the
    order against a bound cannot be determined.
    """
    v = parse_version(version)
    if v is None:
        return None
    unknown = False
    for bound, inclusive, sign in ((start, start_inclusive, -1), (end, end_inclusive, 1)):
        if bound is None:
            continue
        parsed = parse_version(bound)
        if parsed is None:
            return None
        c = _compare(v, parsed)
        if c is None:
            unknown = True
        elif c == sign or (c == 0 and not inclusive):
            return False
    return None if unknown else True

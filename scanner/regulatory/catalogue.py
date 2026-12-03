"""Versioned regulatory catalogues.

A catalogue lists a directive's sections, what VulnCult can evidence for each
(``coverage``), and the testing frequency per institution tier where the
directive's text states one. Data is seeded from code so every report and
examiner pack can name the exact catalogue version it used.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

TIERS = (1, 2, 3, 4, 5)
Coverage = Literal["automated", "partial", "none"]
Kind = Literal["testing", "programme"]


@dataclass(frozen=True)
class Requirement:
    ref: str
    title: str
    part: str
    kind: Kind = "programme"
    summary: str = ""
    coverage: Coverage = "none"
    frequency_days: dict[int, int | None] = field(default_factory=lambda: {t: None for t in TIERS})
    pending_annexure_h: bool = False
    check_ids: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    not_covered: str = ""
    proportionality: dict[int, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Framework:
    id: str
    name: str
    version: str
    source_url: str
    tier_institutions: dict[int, str]
    requirements: tuple[Requirement, ...]

    def by_ref(self, ref: str) -> Requirement:
        for requirement in self.requirements:
            if requirement.ref == ref:
                return requirement
        raise KeyError(ref)


def _validate(framework: Framework) -> Framework:
    refs = [r.ref for r in framework.requirements]
    if len(refs) != len(set(refs)):
        raise ValueError(f"{framework.id}: duplicate requirement refs")
    for r in framework.requirements:
        if set(r.frequency_days) != set(TIERS):
            raise ValueError(f"{framework.id} {r.ref}: frequency_days must cover tiers 1-5")
        if r.coverage == "partial" and not (r.not_covered and (r.check_ids or r.modules)):
            raise ValueError(f"{framework.id} {r.ref}: partial coverage needs mapping and a gap note")
    return framework


def _load() -> dict[str, Framework]:
    from scanner.regulatory.bog_cisd_2026 import FRAMEWORK as bog

    return {fw.id: _validate(fw) for fw in (bog,)}


FRAMEWORKS: dict[str, Framework] = _load()


def get_framework(framework_id: str) -> Framework:
    return FRAMEWORKS[framework_id]

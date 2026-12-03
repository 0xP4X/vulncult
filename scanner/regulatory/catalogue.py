"""Versioned compliance framework catalogues.

A catalogue lists a framework's requirements, what VulnCult can evidence for
each (``coverage``), and the testing frequency per tier where the framework
states one. Data is seeded from code so every report can name the exact
catalogue version it used.

No frameworks are built in yet; ``FRAMEWORKS`` is empty until global
frameworks are added. Every framework registered here is validated at import.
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
    frequency_pending: bool = False  # the framework sets a frequency not yet transcribed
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


def validate_framework(framework: Framework) -> Framework:
    refs = [r.ref for r in framework.requirements]
    if len(refs) != len(set(refs)):
        raise ValueError(f"{framework.id}: duplicate requirement refs")
    for r in framework.requirements:
        if set(r.frequency_days) != set(TIERS):
            raise ValueError(f"{framework.id} {r.ref}: frequency_days must cover tiers 1-5")
        if r.coverage == "partial" and not (r.not_covered and (r.check_ids or r.modules)):
            raise ValueError(f"{framework.id} {r.ref}: partial coverage needs mapping and a gap note")
    return framework


BUILT_IN: tuple[Framework, ...] = ()


def _load() -> dict[str, Framework]:
    return {fw.id: validate_framework(fw) for fw in BUILT_IN}


FRAMEWORKS: dict[str, Framework] = _load()


def get_framework(framework_id: str) -> Framework:
    return FRAMEWORKS[framework_id]

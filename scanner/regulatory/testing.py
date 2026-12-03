"""A neutral, test-only framework for exercising the compliance engine.

It is never registered in ``FRAMEWORKS`` outside tests. Its requirements
reproduce every coverage case the engine handles: a full-profile scan with
per-tier frequencies (pending for one tier), module subsets, partial coverage
and register-only rows.
"""
from __future__ import annotations

from unittest import mock

from scanner.regulatory.catalogue import FRAMEWORKS, Framework, Requirement, validate_framework

TEST_FRAMEWORK_ID = "test-framework"

# Refs used by the tests.
GOVERNANCE = "1"          # register only, programme kind
MONITORING = "2"          # register only, programme kind
WEBSITE = "3"             # partial, modules subset, no frequency
SCANNING = "10"           # profile:full, per-tier frequencies, tier 3 pending
CONFIGURATION = "11"      # tls + headers, every 90 days
WEB_TESTING = "12"        # web modules, quarterly for tiers 1-2
PENTEST = "13"            # web_vulns + active_exploits, never automated
THIRD_PARTY = "14"        # register only, frequency pending


def _freq(t1=None, t2=None, t3=None, t4=None, t5=None) -> dict[int, int | None]:
    return {1: t1, 2: t2, 3: t3, 4: t4, 5: t5}


TEST_FRAMEWORK = validate_framework(Framework(
    id=TEST_FRAMEWORK_ID,
    name="Test Security Framework",
    version="1.0",
    source_url="https://framework.example/test",
    tier_institutions={1: "Tier one", 2: "Tier two", 3: "Tier three", 4: "Tier four", 5: "Tier five"},
    requirements=(
        Requirement(ref=GOVERNANCE, title="Security governance", part="Governance",
                    proportionality={2: "May share the role with risk management."}),
        Requirement(ref=MONITORING, title="Security monitoring", part="Operations"),
        Requirement(
            ref=WEBSITE, title="Website protection", part="Operations", coverage="partial",
            modules=("headers", "tls", "csp_deep", "clickjacking", "cdn_waf"),
            not_covered="WAF configuration and server-side controls.",
        ),
        Requirement(
            ref=SCANNING, title="Vulnerability scanning", part="Testing", kind="testing", coverage="partial",
            frequency_days=_freq(30, 30, None, 182, 182), frequency_pending=True,
            check_ids=("profile:full",), not_covered="Internal systems.",
        ),
        Requirement(
            ref=CONFIGURATION, title="Configuration review", part="Testing", kind="testing", coverage="partial",
            frequency_days=_freq(90, 90, 90, 90, 90), modules=("tls", "headers"),
            not_covered="Internal baselines.",
        ),
        Requirement(
            ref=WEB_TESTING, title="Web application testing", part="Testing", kind="testing", coverage="partial",
            frequency_days=_freq(90, 90, None, None, None), frequency_pending=True,
            modules=("web_vulns", "headers", "cors", "cookies", "api_discovery"),
            not_covered="Authenticated testing and SAST.",
        ),
        Requirement(
            ref=PENTEST, title="Penetration testing", part="Testing", kind="testing", coverage="partial",
            frequency_days=_freq(182, 182, 365, 365, 365), modules=("web_vulns", "active_exploits"),
            not_covered="Manual testing by a qualified tester.",
        ),
        Requirement(ref=THIRD_PARTY, title="Third-party assessment", part="Testing", kind="testing", frequency_pending=True),
    ),
))


def registered():
    """Register the test framework for the duration of a test (context manager / decorator)."""
    return mock.patch.dict(FRAMEWORKS, {TEST_FRAMEWORK_ID: TEST_FRAMEWORK})


class TestFrameworkMixin:
    """TestCase mixin: the test framework is registered for every test."""

    def setUp(self):
        patcher = registered()
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()

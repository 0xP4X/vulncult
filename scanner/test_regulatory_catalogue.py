"""The catalogue engine: no built-in frameworks, and every registered framework is validated."""
from __future__ import annotations

from django.test import SimpleTestCase

from scanner.regulatory.catalogue import FRAMEWORKS, Framework, Requirement, get_framework, validate_framework
from scanner.regulatory.testing import SCANNING, TEST_FRAMEWORK, TEST_FRAMEWORK_ID, registered


def framework(*requirements):
    return Framework(id="x", name="X", version="1", source_url="https://x.example", tier_institutions={}, requirements=requirements)


class CatalogueTests(SimpleTestCase):
    def test_no_built_in_frameworks(self):
        self.assertEqual(FRAMEWORKS, {})

    def test_unknown_framework(self):
        with self.assertRaises(KeyError):
            get_framework("nope")

    def test_registered_framework_is_found(self):
        with registered():
            self.assertIs(get_framework(TEST_FRAMEWORK_ID), TEST_FRAMEWORK)
            self.assertEqual(get_framework(TEST_FRAMEWORK_ID).by_ref(SCANNING).frequency_days[1], 30)
        self.assertNotIn(TEST_FRAMEWORK_ID, FRAMEWORKS)

    def test_by_ref_unknown(self):
        with self.assertRaises(KeyError):
            TEST_FRAMEWORK.by_ref("999")

    def test_duplicate_refs_rejected(self):
        with self.assertRaises(ValueError):
            validate_framework(framework(Requirement(ref="1", title="a", part="p"), Requirement(ref="1", title="b", part="p")))

    def test_frequencies_must_cover_every_tier(self):
        with self.assertRaises(ValueError):
            validate_framework(framework(Requirement(ref="1", title="a", part="p", frequency_days={1: 30})))

    def test_partial_coverage_needs_mapping_and_gap_note(self):
        with self.assertRaises(ValueError):
            validate_framework(framework(Requirement(ref="1", title="a", part="p", coverage="partial", modules=("tls",))))
        with self.assertRaises(ValueError):
            validate_framework(framework(Requirement(ref="1", title="a", part="p", coverage="partial", not_covered="gap")))

    def test_test_framework_modules_exist_in_engine(self):
        import verifier

        modules = {m["id"] for m in verifier.MODULE_CATALOG}
        for r in TEST_FRAMEWORK.requirements:
            self.assertTrue(set(r.modules) <= modules, (r.ref, set(r.modules) - modules))

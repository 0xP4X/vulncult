"""The Bank of Ghana CISD 2026 catalogue is complete, honest about coverage, and
uses only the testing frequencies the directive's body text states."""
from __future__ import annotations

from django.test import SimpleTestCase

from scanner.regulatory.catalogue import get_framework


class CatalogueTests(SimpleTestCase):
    def test_framework_metadata(self):
        fw = get_framework("bog-cisd-2026")
        self.assertEqual(fw.version, "2026.03")
        self.assertTrue(fw.source_url.startswith("https://www.bog.gov.gh/"))

    def test_unknown_framework(self):
        with self.assertRaises(KeyError):
            get_framework("nope")

    def test_every_section_1_to_129_present_once(self):
        fw = get_framework("bog-cisd-2026")
        sections = {r.ref.split(".")[0] for r in fw.requirements}
        self.assertEqual(sections, {str(n) for n in range(1, 130)})
        self.assertEqual(len({r.ref for r in fw.requirements}), len(fw.requirements))

    def test_known_frequencies(self):
        fw = get_framework("bog-cisd-2026")
        self.assertEqual(fw.by_ref("116").frequency_days[1], 30)
        self.assertEqual(fw.by_ref("116").frequency_days[5], 182)
        self.assertIsNone(fw.by_ref("116").frequency_days[3])
        self.assertTrue(fw.by_ref("116").pending_annexure_h)
        self.assertEqual(fw.by_ref("120").frequency_days[2], 182)
        self.assertEqual(fw.by_ref("118").frequency_days[3], 90)
        self.assertEqual(fw.by_ref("117").frequency_days[4], 90)
        self.assertEqual(fw.by_ref("121").frequency_days[5], 1095)

    def test_every_frequency_has_all_five_tiers(self):
        for r in get_framework("bog-cisd-2026").requirements:
            self.assertEqual(set(r.frequency_days), {1, 2, 3, 4, 5}, r.ref)

    def test_pentest_never_automated_and_128_register_only(self):
        fw = get_framework("bog-cisd-2026")
        self.assertNotEqual(fw.by_ref("120").coverage, "automated")
        self.assertEqual(fw.by_ref("128").coverage, "none")

    def test_partial_rows_explain_what_is_missing(self):
        for r in get_framework("bog-cisd-2026").requirements:
            if r.coverage == "partial":
                self.assertTrue(r.not_covered.strip(), r.ref)
                self.assertTrue(r.check_ids or r.modules, r.ref)

    def test_mapped_modules_exist_in_engine(self):
        import verifier

        modules = {m["id"] for m in verifier.MODULE_CATALOG}
        for r in get_framework("bog-cisd-2026").requirements:
            self.assertTrue(set(r.modules) <= modules, (r.ref, set(r.modules) - modules))

    def test_testing_part_is_testing_kind(self):
        fw = get_framework("bog-cisd-2026")
        for n in range(116, 130):
            self.assertEqual(fw.by_ref(str(n)).kind, "testing", n)
        self.assertEqual(fw.by_ref("5").kind, "programme")

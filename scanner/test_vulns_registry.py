"""Product registry and version comparison for CVE intelligence."""
from django.test import SimpleTestCase

from scanner.vulns.products import PRODUCTS, by_cpe, by_osv
from scanner.vulns.versions import in_range, parse_version


class RegistryTests(SimpleTestCase):
    def test_registry_covers_priority_products(self):
        for key in ("apache_httpd", "nginx", "iis", "php", "openssl", "wordpress", "drupal", "joomla",
                    "cpanel", "phpmyadmin", "fortios", "panos", "citrix_adc", "ivanti_ics", "f5_bigip",
                    "exchange", "confluence", "jquery", "bootstrap", "angularjs", "lodash"):
            self.assertIn(key, PRODUCTS)
        self.assertGreaterEqual(len(PRODUCTS), 70)
        self.assertEqual(by_cpe("apache:http_server").key, "apache_httpd")
        self.assertEqual(by_osv("npm", "jquery").key, "jquery")

    def test_registry_entries_are_well_formed_and_unique(self):
        seen_cpes, seen_osv = set(), set()
        for key, product in PRODUCTS.items():
            self.assertEqual(product.key, key)
            self.assertTrue(product.name and product.family)
            self.assertTrue(product.cpes or product.osv, key)
            for cpe in product.cpes:
                self.assertRegex(cpe, r"^[a-z0-9_.\-]+:[a-z0-9_.\-\\!]+$", key)
                self.assertNotIn(cpe, seen_cpes, cpe)
                seen_cpes.add(cpe)
            for pair in product.osv:
                self.assertNotIn(pair, seen_osv, pair)
                seen_osv.add(pair)

    def test_lookups_miss_cleanly_and_ignore_case(self):
        self.assertIsNone(by_cpe("nobody:nothing"))
        self.assertIsNone(by_osv("npm", "not-a-real-package"))
        self.assertEqual(by_cpe("Fortinet:FortiOS").key, "fortios")
        self.assertEqual(by_osv("PyPI", "django").key, "django")


class VersionTests(SimpleTestCase):
    def test_parse_and_compare(self):
        self.assertLess(parse_version("2.4.9"), parse_version("2.4.41"))
        self.assertEqual(parse_version("2.4.41-ubuntu")[:3], (2, 4, 41))
        self.assertEqual(parse_version("1.12.4.min")[:3], (1, 12, 4))
        self.assertLess(parse_version("7.2.5 build 1517"), parse_version("7.2.5 build 1600"))
        self.assertEqual(parse_version("v3")[:1], (3,))
        self.assertIsNone(parse_version(""))
        self.assertIsNone(parse_version("unknown"))

    def test_parse_never_raises_on_odd_input(self):
        for text in (None, 5, "...", "v", "1..2", " 1.2 ", "1.2b3", "\x00", "9" * 400):
            parse_version(text)  # must not raise

    def test_ranges(self):
        self.assertTrue(in_range("2.4.49", start="2.4.0", start_inclusive=True, end="2.4.50", end_inclusive=False))
        self.assertFalse(in_range("2.4.50", start=None, start_inclusive=True, end="2.4.50", end_inclusive=False))
        self.assertTrue(in_range("2.4.50", start=None, start_inclusive=True, end="2.4.50", end_inclusive=True))
        self.assertIsNone(in_range("garbage", start=None, start_inclusive=True, end="1.0", end_inclusive=False))

    def test_range_padding_and_bounds(self):
        # "2.4" equals "2.4.0" when padded
        self.assertTrue(in_range("2.4", start="2.4.0", start_inclusive=True, end=None, end_inclusive=False))
        self.assertFalse(in_range("2.4", start="2.4.0", start_inclusive=False, end=None, end_inclusive=False))
        self.assertFalse(in_range("2.3.9", start="2.4", start_inclusive=True, end="3", end_inclusive=False))
        # build numbers order within the same core
        self.assertTrue(in_range("7.2.5 build 1517", start=None, start_inclusive=True,
                                 end="7.2.5 build 1600", end_inclusive=False))
        # a bound without a build covers every build of that core
        self.assertTrue(in_range("7.2.5 build 1517", start=None, start_inclusive=True,
                                 end="7.2.5", end_inclusive=True))
        self.assertFalse(in_range("7.2.5 build 1517", start=None, start_inclusive=True,
                                  end="7.2.5", end_inclusive=False))
        # a version without a build cannot be placed against a bound with one
        self.assertIsNone(in_range("7.2.5", start=None, start_inclusive=True,
                                   end="7.2.5 build 1517", end_inclusive=False))
        self.assertFalse(in_range("7.2.6", start=None, start_inclusive=True,
                                  end="7.2.5 build 1517", end_inclusive=False))
        # an unparseable bound means the answer is unknown, never a guess
        self.assertIsNone(in_range("1.0", start="garbage", start_inclusive=True, end="2.0", end_inclusive=False))
        # no bounds at all: every parseable version is in range
        self.assertTrue(in_range("0.1", start=None, start_inclusive=True, end=None, end_inclusive=False))

    def test_openssl_letter_suffixes(self):
        self.assertEqual(parse_version("1.1.1w")[:3], (1, 1, 1))
        self.assertFalse(in_range("1.1.1w", start="1.1.1", start_inclusive=True, end="1.1.1t", end_inclusive=True))
        self.assertTrue(in_range("1.1.1k", start="1.1.1", start_inclusive=True, end="1.1.1t", end_inclusive=False))
        self.assertFalse(in_range("1.1.1t", start=None, start_inclusive=True, end="1.1.1t", end_inclusive=False))
        self.assertTrue(in_range("1.1.1", start=None, start_inclusive=True, end="1.1.1a", end_inclusive=False))
        self.assertTrue(in_range("1.0.2zf", start="1.0.2z", start_inclusive=False, end=None, end_inclusive=False))
        self.assertTrue(in_range("1.0.2zf", start=None, start_inclusive=True, end="1.0.3", end_inclusive=False))

    def test_pre_releases_sort_before_release(self):
        self.assertTrue(in_range("2.0.0-rc1", start=None, start_inclusive=True, end="2.0.0", end_inclusive=False))
        self.assertFalse(in_range("2.0.0", start=None, start_inclusive=True, end="2.0.0-rc1", end_inclusive=True))
        self.assertTrue(in_range("2.0.0-rc1", start=None, start_inclusive=True, end="2.0.0-rc2", end_inclusive=False))
        self.assertTrue(in_range("2.0.0-beta3", start=None, start_inclusive=True, end="2.0.0-rc1", end_inclusive=False))
        self.assertTrue(in_range("2.0.0-alpha", start="1.9", start_inclusive=True, end="2.0.0-beta", end_inclusive=False))
        # "-b2" is a beta, not build 2
        self.assertTrue(in_range("1.0.0-b2", start=None, start_inclusive=True, end="1.0.0", end_inclusive=False))
        self.assertNotIn("build", parse_version("1.0.0-b2"))

    def test_benign_and_unknown_suffixes(self):
        for text in ("2.4.41-ubuntu", "2.4.41-4ubuntu3.14", "2.4.41 (Ubuntu)", "1.12.4.min",
                     "8.9p1", "1.18.0~deb11", "2.4.41+meta"):
            self.assertTrue(in_range(text, start="2.4.41", start_inclusive=True, end=None, end_inclusive=False)
                            if text.startswith("2.4") else in_range(text, start=None, start_inclusive=True,
                                                                     end=None, end_inclusive=False), text)
            self.assertNotIn("suffix", parse_version(text), text)
        self.assertTrue(in_range("8.9p1", start=None, start_inclusive=True, end="8.9", end_inclusive=True))
        # an unrecognised suffix on a tied core is unknown, but a differing core still decides
        self.assertIsNone(in_range("2.0.0-weird", start=None, start_inclusive=True, end="2.0.0", end_inclusive=False))
        self.assertFalse(in_range("3.0.0-weird", start=None, start_inclusive=True, end="2.0.0", end_inclusive=False))

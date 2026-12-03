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
        # an unparseable bound means the answer is unknown, never a guess
        self.assertIsNone(in_range("1.0", start="garbage", start_inclusive=True, end="2.0", end_inclusive=False))
        # no bounds at all: every parseable version is in range
        self.assertTrue(in_range("0.1", start=None, start_inclusive=True, end=None, end_inclusive=False))

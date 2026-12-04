"""NVD records in both shapes: CPE configurations and the CVE 5 ``affected`` block."""
from __future__ import annotations

from django.test import SimpleTestCase

from scanner.nvd import parse_cve
from scanner.vulns.nvd_source import cve_ranges
from server.database import database_config

CPE_CONFIG = [
    {
        "nodes": [
            {
                "cpeMatch": [
                    {
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.4.0",
                        "versionEndExcluding": "2.4.51",
                    },
                    {
                        "vulnerable": False,
                        "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*",
                    },
                ]
            }
        ]
    }
]

CVE5_AFFECTED = [
    {
        "source": "cna@example.org",
        "affectedData": [
            {
                "vendor": "Apache Software Foundation",
                "product": "Apache HTTP Server",
                "versions": [
                    {"version": "2.4.49", "lessThan": "2.4.51", "status": "affected", "versionType": "semver"},
                    {"version": "9a6d1fe3", "status": "unaffected", "versionType": "git"},
                ],
            }
        ],
    }
]


def record(*, configurations=None, affected=None):
    cve = {
        "id": "CVE-2021-41773",
        "descriptions": [{"lang": "en", "value": "Path traversal in Apache HTTP Server 2.4.49."}],
        "published": "2021-10-05T09:15:00.000",
        "lastModified": "2026-01-01T00:00:00.000",
        "metrics": {},
    }
    if configurations is not None:
        cve["configurations"] = configurations
    if affected is not None:
        cve["affected"] = affected
    return cve


class NvdFormatTests(SimpleTestCase):
    def ranges(self, cve):
        parsed = parse_cve({"cve": cve})
        return cve_ranges(cve, parsed["affected"])[0]

    def test_cpe_configurations_used_even_when_cve5_affected_is_present(self):
        ranges = self.ranges(record(configurations=CPE_CONFIG, affected=CVE5_AFFECTED))
        self.assertEqual(
            [(r["product_key"], r["version_start"], r["version_end"], r["end_inclusive"]) for r in ranges],
            [("apache_httpd", "2.4.0", "2.4.51", False)],
        )

    def test_cve5_affected_used_when_there_are_no_cpe_configurations(self):
        ranges = self.ranges(record(affected=CVE5_AFFECTED))
        self.assertEqual(len(ranges), 1)
        r = ranges[0]
        self.assertEqual(
            (r["product_key"], r["version_start"], r["start_inclusive"], r["version_end"], r["end_inclusive"], r["fixed_version"]),
            ("apache_httpd", "2.4.49", True, "2.4.51", False, "2.4.51"),
        )

    def test_cve5_unknown_products_git_versions_and_unbounded_entries_are_skipped(self):
        affected = [
            {
                "affectedData": [
                    {"vendor": "Nobody", "product": "Unknown Thing", "versions": [{"version": "1.0", "lessThan": "1.2", "status": "affected"}]},
                    {
                        "vendor": "nginx",
                        "product": "nginx",
                        "versions": [
                            {"version": "0", "status": "affected", "versionType": "semver"},
                            {"version": "abc123", "lessThan": "def456", "status": "affected", "versionType": "git"},
                            {"version": "1.25.0", "lessThanOrEqual": "1.25.3", "status": "affected", "versionType": "semver"},
                        ],
                    },
                ]
            }
        ]
        ranges = self.ranges(record(affected=affected))
        self.assertEqual(
            [(r["product_key"], r["version_start"], r["version_end"], r["end_inclusive"]) for r in ranges],
            [("nginx", "1.25.0", "1.25.3", True)],
        )

    def test_postgres_connections_avoid_server_side_cursors(self):
        config = database_config("postgres://u:p@db.example.test:5432/vulncult", "/tmp/x.sqlite3")
        self.assertTrue(config["DISABLE_SERVER_SIDE_CURSORS"])

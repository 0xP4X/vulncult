"""Passive software fingerprinting from what a scan already fetched."""
import socket
from unittest import mock
from urllib.parse import urlsplit

from django.test import SimpleTestCase

import verifier
from scanner.vulns import fingerprint
from scanner.vulns.fingerprint import Detection, detect, probe_gateways
from scanner.vulns.products import PRODUCTS
from verifier import parse_target

_PUBLIC_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def one(detections, key):
    matches = [d for d in detections if d.product_key == key]
    assert len(matches) == 1, (key, detections)
    return matches[0]


def public_target(raw="https://bank.test"):
    with mock.patch("verifier.socket.getaddrinfo", return_value=_PUBLIC_DNS):
        return parse_target(raw, scope="public")


class DetectTests(SimpleTestCase):
    def test_server_header(self):
        d = one(detect({"headers": {"Server": "Apache/2.4.49"}, "body_head": ""}), "apache_httpd")
        self.assertEqual((d.version, d.confidence, d.source), ("2.4.49", "high", "header:Server"))

    def test_distribution_banner_is_low_confidence(self):
        d = one(detect({"headers": {"Server": "Apache/2.4.41 (Ubuntu)"}, "body_head": ""}), "apache_httpd")
        self.assertEqual(d.confidence, "low")

    def test_distribution_tokens_cover_the_whole_banner(self):
        banners = {
            "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16": ("apache_httpd", "openssl", "php"),
            "Apache/2.4.37 (Red Hat Enterprise Linux)": ("apache_httpd",),
            "nginx/1.20.1 el8": ("nginx",),
            "Apache/2.4.38 (Debian)": ("apache_httpd",),
            "Apache/2.4.57 (Fedora Linux)": ("apache_httpd",),
            "nginx/1.22.1 (Alpine)": ("nginx",),
            "Apache/2.4.58 (Amazon Linux)": ("apache_httpd",),
        }
        for banner, keys in banners.items():
            found = {d.product_key: d for d in detect({"headers": {"Server": banner}, "body_head": ""})}
            for key in keys:
                self.assertEqual(found[key].confidence, "low", (banner, key))
        for powered in ("PHP/7.3.31-1~deb10u1", "PHP/7.4.33+deb11u3", "PHP/8.0.30.amzn2", "PHP/7.4.3-4ubuntu2.18"):
            d = one(detect({"headers": {"X-Powered-By": powered}, "body_head": ""}), "php")
            self.assertEqual(d.confidence, "low", powered)

    def test_unix_banner_stays_high_and_carries_all_products(self):
        found = {d.product_key: d for d in detect(
            {"headers": {"server": "Apache/2.4.54 (Unix) OpenSSL/1.1.1q PHP/8.1.10"}, "body_head": ""})}
        self.assertEqual(found["apache_httpd"].version, "2.4.54")
        self.assertEqual((found["openssl"].version, found["openssl"].confidence), ("1.1.1q", "high"))
        self.assertEqual(found["php"].version, "8.1.10")

    def test_script_url_versions(self):
        body = '<script src="/js/jquery-1.12.4.min.js"></script><link href="/wp-includes/css/x.css?ver=6.1.1">'
        found = {d.product_key: d for d in detect({"headers": {}, "body_head": body})}
        self.assertEqual((found["jquery"].version, found["jquery"].confidence), ("1.12.4", "medium"))
        self.assertEqual(found["wordpress"].version, "6.1.1")

    def test_wordpress_bundled_library_ver_is_the_library_version(self):
        body = ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.1"></script>'
                '<script src="/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.3.2"></script>'
                '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.1.1"></script>'
                '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.1.1">'
                '<link href="/wp-includes/css/dashicons.min.css?ver=1.0">')
        found = {d.product_key: d for d in detect({"headers": {}, "body_head": body})}
        self.assertEqual(found["jquery"].version, "3.6.1")
        self.assertEqual(found["jquery_migrate"].version, "3.3.2")
        self.assertEqual(found["wordpress"].version, "6.1.1")

    def test_cdn_paths(self):
        body = ('<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.5.1/jquery.min.js"></script>'
                '<script src="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.6.0/js/bootstrap.min.js">'
                '</script><script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>'
                '<script src="https://code.jquery.com/ui/1.12.1/jquery-ui.min.js"></script>')
        found = {d.product_key: d.version for d in detect({"headers": {}, "body_head": body})}
        self.assertEqual(found["jquery"], "3.5.1")
        self.assertEqual(found["bootstrap"], "4.6.0")
        self.assertEqual(found["lodash"], "4.17.20")
        self.assertEqual(found["jquery_ui"], "1.12.1")

    def test_jquery_plugins_are_not_jquery(self):
        body = '<script src="/js/jquery-ui-1.13.2.min.js"></script><script src="/js/jquery-migrate-3.4.0.js"></script>'
        found = {d.product_key: d.version for d in detect({"headers": {}, "body_head": body})}
        self.assertNotIn("jquery", found)
        self.assertEqual(found["jquery_ui"], "1.13.2")
        self.assertEqual(found["jquery_migrate"], "3.4.0")

    def test_presence_without_version(self):
        d = one(detect({"headers": {"Server": "nginx"}, "body_head": ""}), "nginx")
        self.assertIsNone(d.version)

    def test_major_only_version_is_not_a_version(self):
        d = one(detect({"headers": {"X-Generator": "Drupal 9 (https://www.drupal.org)"}, "body_head": ""}), "drupal")
        self.assertIsNone(d.version)

    def test_php_powered_by_and_meta_generator(self):
        found = {d.product_key: d for d in detect({"headers": {"X-Powered-By": "PHP/7.4.3"},
                 "body_head": '<meta name="generator" content="Joomla! 4.2.7">'})}
        self.assertEqual(found["php"].version, "7.4.3")
        self.assertEqual(found["joomla"].version, "4.2.7")

    def test_meta_generator_with_content_first(self):
        body = "<meta content='WordPress 6.4.2' name='generator' />"
        d = one(detect({"headers": {}, "body_head": body}), "wordpress")
        self.assertEqual((d.version, d.source), ("6.4.2", "meta:generator"))

    def test_product_owned_headers(self):
        found = {d.product_key: d for d in detect({"headers": {
            "Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319", "X-OWA-Version": "15.2.986.14",
        }, "body_head": ""})}
        self.assertEqual((found["iis"].version, found["iis"].confidence), ("10.0", "high"))
        self.assertEqual(found["aspnet"].version, "4.0.30319")
        self.assertEqual((found["exchange"].version, found["exchange"].source), ("15.2.986.14", "header:X-OWA-Version"))

    def test_gateway_markers_are_presence(self):
        cases = {
            "fortios": '<title>FortiGate</title><form action="/remote/logincheck">',
            "panos": '<a href="/global-protect/login.esp">GlobalProtect Portal</a>',
            "citrix_gateway": '<script src="/vpn/js/gateway_login_view.js"></script><a href="/vpn/index.html">',
            "ivanti_ics": '<form action="/dana-na/auth/url_default/login.cgi">',
        }
        for key, body in cases.items():
            d = one(detect({"headers": {}, "body_head": body}), key)
            self.assertIsNone(d.version, key)
            self.assertEqual(d.confidence, "medium", key)

    def test_highest_confidence_wins_one_per_product(self):
        meta = {"headers": {"Server": "Apache/2.4.41 (Ubuntu)"}, "body_head": "",
                "extra_pages": [{"url": "https://h.test:8443/", "headers": {"Server": "Apache/2.4.58"}, "body_head": ""}]}
        detections = detect(meta)
        d = one(detections, "apache_httpd")
        self.assertEqual((d.version, d.confidence), ("2.4.58", "high"))
        self.assertIn("https://h.test:8443/", d.evidence)

    def test_versioned_beats_versionless_at_equal_confidence(self):
        body = '<link href="/wp-content/themes/x/style.css"><link href="/wp-includes/css/a.css?ver=6.2">'
        self.assertEqual(one(detect({"headers": {}, "body_head": body}), "wordpress").version, "6.2")

    def test_wordpress_version_ignores_vendored_assets(self):
        body = ('<script src="/wp-includes/js/dist/vendor/wp-polyfill.min.js?ver=3.15.0"></script>'
                '<script src="/wp-includes/js/wp-embed.min.js?ver=6.4.2"></script>')
        d = one(detect({"headers": {}, "body_head": body}), "wordpress")
        self.assertEqual(d.version, "6.4.2")
        only_vendor = '<script src="/wp-includes/js/dist/vendor/wp-polyfill.min.js?ver=3.15.0"></script>'
        self.assertIsNone(one(detect({"headers": {}, "body_head": only_vendor}), "wordpress").version)

    def test_meta_generator_overrides_query_string_wordpress_version(self):
        body = ('<meta name="generator" content="WordPress 6.4.3">'
                '<link href="/wp-includes/css/a.css?ver=6.4.2"><link href="/wp-includes/css/b.css?ver=6.4.2">')
        self.assertEqual(one(detect({"headers": {}, "body_head": body}), "wordpress").version, "6.4.3")

    def test_library_query_version_outside_wp_includes_is_low(self):
        d = one(detect({"headers": {}, "body_head": '<script src="/js/bootstrap.min.js?v=4.6.2"></script>'}),
                "bootstrap")
        self.assertEqual((d.version, d.confidence), ("4.6.2", "low"))
        d = one(detect({"headers": {}, "body_head": '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1">'}),
                "jquery")
        self.assertEqual((d.version, d.confidence), ("3.7.1", "medium"))

    def test_library_query_cache_busters_are_discarded(self):
        d = one(detect({"headers": {}, "body_head": '<script src="/js/chart.min.js?v=1"></script>'}), "chartjs")
        self.assertEqual((d.version, d.confidence, d.source), (None, "medium", "asset:filename"))
        body = ('<meta name="generator" content="WordPress 6.4.2">'
                '<script src="/wp-content/themes/t/js/bootstrap.min.js?ver=6.4.2"></script>')
        d = one(detect({"headers": {}, "body_head": body}), "bootstrap")
        self.assertIsNone(d.version)

    def test_library_file_without_version_is_presence(self):
        d = one(detect({"headers": {}, "body_head": '<script src="/assets/jquery.min.js"></script>'}), "jquery")
        self.assertEqual((d.version, d.source, d.confidence), (None, "asset:filename", "medium"))

    def test_bare_gateway_paths_on_the_main_page_are_not_presence(self):
        body = ('<a href="/remote/login">Customer login</a><link href="/vpn/resources/x.css">'
                '<a href="/global-protect/login.esp">')
        keys = {d.product_key for d in detect({"headers": {}, "body_head": body})}
        self.assertFalse(keys & {"fortios", "citrix_adc", "citrix_gateway", "panos"})
        page = {"url": "https://bank.test:10443/remote/login", "headers": {},
                "body_head": '<form action="/remote/logincheck">'}
        keys = {d.product_key for d in detect({"headers": {}, "body_head": "", "extra_pages": [page]})}
        self.assertIn("fortios", keys)

    def test_odd_input_never_raises(self):
        for meta in ({}, {"headers": None, "body_head": None}, {"headers": "x", "body_head": 42},
                     {"headers": {"Server": 5, None: "x", "X-Powered-By": ["PHP/8.2.1"]}, "body_head": b"<html>"},
                     {"headers": {}, "body_head": "", "extra_pages": [None, "x", {"headers": 1, "body_head": []}]},
                     {"headers": {}, "body_head": "", "extra_pages": "nope"},
                     None):
            self.assertIsInstance(detect(meta), list)
        huge = "<script src=" + "a" * 3_000_000 + ' src="/jquery-3.1.0.js">'
        self.assertIsInstance(detect({"headers": {}, "body_head": huge}), list)

    def test_every_rule_names_a_registered_product(self):
        for key in fingerprint.rule_product_keys():
            self.assertIn(key, PRODUCTS)

    def test_detection_round_trip(self):
        d = Detection(product_key="nginx", version="1.18.0", source="header:Server",
                      evidence="Server: nginx/1.18.0", confidence="high")
        self.assertEqual(Detection.from_dict(d.to_dict()), d)
        bare = Detection(product_key="nginx", version=None, source="header:Server", evidence="nginx", confidence="low")
        self.assertEqual(Detection.from_dict(bare.to_dict()), bare)


class ProbeGatewayTests(SimpleTestCase):
    def test_gateway_probe_stays_on_target_host(self):
        target = public_target()
        with mock.patch.object(verifier, "request_once", return_value={"ok": True, "status": 200, "headers": {}, "body": "<title>FortiGate</title> /remote/login"}) as fetch:
            pages = probe_gateways(target, ports=(443, 10443))
        self.assertTrue(fetch.call_args_list)
        self.assertTrue(all(urlsplit(call.args[1]).hostname == "bank.test" for call in fetch.call_args_list))
        self.assertIn("fortios", {d.product_key for d in detect({"headers": {}, "body_head": "", "extra_pages": pages})})

    def test_probe_covers_every_path_and_port_read_only_without_credentials(self):
        target = public_target()
        target.auth_bearer = "secret"
        with mock.patch.object(verifier, "request_once", return_value={"ok": True, "status": 404, "headers": {}, "body": ""}) as fetch:
            pages = probe_gateways(target, ports=(443, 4443))
        urls = {call.args[1] for call in fetch.call_args_list}
        for port in (443, 4443):
            for path in ("/remote/login", "/global-protect/login.esp", "/vpn/index.html",
                         "/dana-na/auth/url_default/welcome.cgi"):
                self.assertIn(f"https://bank.test:{port}{path}", urls)
        for call in fetch.call_args_list:
            self.assertEqual(call.args[0], "GET")
            self.assertNotIn("target", call.kwargs)
            self.assertNotIn("data", call.kwargs)
        self.assertEqual(pages, [])

    def test_probe_runs_under_pinned_dns(self):
        target = public_target()
        seen = []

        def fake(method, url, **kwargs):
            seen.append(getattr(verifier._DNS_STATE, "pinned", None))
            return {"ok": True, "status": 200, "headers": {}, "body": "ok"}

        with mock.patch.object(verifier, "request_once", side_effect=fake):
            probe_gateways(target, ports=(443,))
        self.assertTrue(seen)
        for pinned in seen:
            self.assertIsNotNone(pinned)
            self.assertIn("bank.test", pinned[0])
            self.assertEqual(tuple(pinned[1]), ("93.184.216.34",))

    def test_probe_failures_return_nothing_and_skip_dead_ports(self):
        target = public_target()
        calls = []

        def fake(method, url, **kwargs):
            calls.append(url)
            if ":4443" in url:
                return {"ok": False, "status": None, "headers": {}, "body": "", "error": "connection error: refused"}
            raise RuntimeError("boom")

        with mock.patch.object(verifier, "request_once", side_effect=fake):
            self.assertEqual(probe_gateways(target, ports=(4443, 10443)), [])
        self.assertEqual(sum(":4443" in url for url in calls), 1)

    def test_probe_ignores_redirects(self):
        target = public_target()
        with mock.patch.object(verifier, "request_once", return_value={
                "ok": True, "status": 302, "headers": {"Location": "https://evil.test/remote/login"},
                "body": "/remote/login"}) as fetch:
            self.assertEqual(probe_gateways(target, ports=(443,)), [])
        self.assertTrue(all(urlsplit(c.args[1]).hostname == "bank.test" for c in fetch.call_args_list))

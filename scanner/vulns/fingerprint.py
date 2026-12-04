"""Passive software fingerprinting from what a scan already fetched.

``detect`` turns a scan's ``meta`` (response headers, the head of the HTML,
optional extra pages) into one ``Detection`` per product in ``PRODUCTS``.
Rules are tables, grouped by where they look: response headers, the meta
generator tag, asset URLs (file names, CDN paths, ``?ver=``) and gateway
login-page markers. ``probe_gateways`` fetches the well-known VPN gateway
login pages on the target's own host so their markers can be matched too.

Confidence: ``high`` for product-owned headers and the generator tag,
``medium`` for file names, query strings and page markers, and ``low``
whenever a banner carries a distribution token, because distribution
builds backport fixes without changing the upstream version.
A product seen without a usable version gets ``version=None``; a bare
major number ("Drupal 9") is not a usable version.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

import verifier

from .products import PRODUCTS

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_MAX_BODY = 512 * 1024
_MAX_HEADER = 2048
_MAX_EVIDENCE = 200
_MAX_URLS = 2000

# Dotted version, optional OpenSSL-style letter or pre-release tag.
_V = r"(\d{1,6}(?:\.\d{1,9}){1,5}(?:[a-z]{1,2}(?![a-z0-9]))?(?:-(?:rc|beta|alpha|dev)\.?\d{0,4})?)"
_VOPT = r"\d{1,6}(?:\.\d{1,9}){0,5}"  # tolerant capture, dropped later if it has no dot

_DISTRO = re.compile(
    r"ubuntu|debian|raspbian|centos|red\s?hat|rhel|fedora|alpine|amazon\s?linux|amzn|suse"
    r"|(?<![a-z])el[5-9](?![0-9])|[~+]?(?<![a-z])deb(?:\d|u\d|(?![a-z]))",
    re.IGNORECASE,
)


@dataclass
class Detection:
    product_key: str
    version: str | None
    source: str
    evidence: str
    confidence: str  # high|medium|low

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Detection":
        confidence = d.get("confidence")
        return cls(
            product_key=str(d.get("product_key") or ""),
            version=str(d["version"]) if d.get("version") else None,
            source=str(d.get("source") or ""),
            evidence=str(d.get("evidence") or ""),
            confidence=confidence if confidence in CONFIDENCE_RANK else "low",
        )


# ---- Rule tables -----------------------------------------------------------
# Header rules: (header name, pattern, product). Group 1, when present, is the version.
_HEADER_RULES: tuple[tuple[str, str, str], ...] = (
    ("server", rf"\bApache(?:/{_V})?(?![\w-])", "apache_httpd"),
    ("server", rf"\bnginx(?:/{_V})?", "nginx"),
    ("server", rf"\bopenresty(?:/{_V})?", "openresty"),
    ("server", rf"\bMicrosoft-IIS(?:/{_V})?", "iis"),
    ("server", r"\bLiteSpeed\b", "litespeed"),
    ("server", rf"\blighttpd(?:/{_V})?", "lighttpd"),
    ("server", r"\bCaddy\b", "caddy"),
    ("server", rf"\bOpenSSL(?:/{_V})?", "openssl"),
    ("server", rf"\bPHP(?:/{_V})?", "php"),
    ("server", rf"\bJetty(?:\({_V})?", "jetty"),
    ("server", r"\bApache-Coyote\b", "tomcat"),
    ("server", r"\bKestrel\b", "aspnet"),
    ("server", rf"\bOpenSSH(?:[_/]{_V})?", "openssh"),
    ("x-powered-by", rf"\bPHP(?:/{_V})?", "php"),
    ("x-powered-by", r"\bASP\.NET\b", "aspnet"),
    ("x-powered-by", r"^Express$", "express"),
    ("x-powered-by", rf"\bNext\.js(?: {_V})?", "nextjs"),
    ("x-powered-by", r"\bPlesk(?:Lin|Win)\b", "plesk"),
    ("x-aspnet-version", rf"^{_V}", "aspnet"),
    ("x-owa-version", rf"^{_V}", "exchange"),
    ("x-jenkins", rf"^{_V}", "jenkins"),
    ("microsoftsharepointteamservices", rf"^{_V}", "sharepoint"),
    ("x-drupal-cache", r".", "drupal"),
    ("x-drupal-dynamic-cache", r".", "drupal"),
    ("x-confluence-request-time", r".", "confluence"),
)

# Generator rules (X-Generator header and <meta name="generator">): (pattern, product).
_GENERATOR_RULES: tuple[tuple[str, str], ...] = (
    (rf"^WordPress(?: ({_VOPT}))?", "wordpress"),
    (rf"^Joomla!?(?: ({_VOPT}))?", "joomla"),
    (rf"^Drupal(?: ({_VOPT}))?", "drupal"),
    (rf"^TYPO3(?: CMS)?(?: ({_VOPT}))?", "typo3"),
    (rf"^Ghost(?: ({_VOPT}))?", "ghost"),
    (rf"^WooCommerce(?: ({_VOPT}))?", "woocommerce"),
    (rf"^PrestaShop(?: ({_VOPT}))?", "prestashop"),
    (r"^Odoo", "odoo"),
    (rf"^Moodle(?: ({_VOPT}))?", "moodle"),
)

# Library file stems -> product, for "<stem>-1.2.3.min.js" and "<stem>.min.js?ver=1.2.3".
_FILE_STEMS: dict[str, str] = {
    "jquery": "jquery", "jquery-ui": "jquery_ui", "jquery-migrate": "jquery_migrate",
    "jquery.validate": "jquery_validation", "bootstrap": "bootstrap", "angular": "angularjs",
    "lodash": "lodash", "underscore": "underscore", "moment": "moment", "vue": "vue",
    "react": "react", "react-dom": "react_dom", "handlebars": "handlebars", "purify": "dompurify",
    "axios": "axios", "tinymce": "tinymce", "chart": "chartjs", "select2": "select2",
    "knockout": "knockout", "backbone": "backbone", "ember": "ember", "mustache": "mustache",
    "highcharts": "highcharts", "sweetalert2": "sweetalert2", "swiper": "swiper",
    "video": "videojs", "plupload": "plupload", "summernote": "summernote", "marked": "marked",
    "socket.io": "socketio", "prototype": "prototypejs", "jquery.datatables": "datatables",
}

# CDN package names (cdnjs/googleapis /libs/<name>/<ver>/, jsDelivr/unpkg <name>@<ver>)
# that differ from the npm names in PRODUCTS.
_CDN_ALIASES: dict[str, str] = {
    "jqueryui": "jquery_ui", "twitter-bootstrap": "bootstrap", "angular.js": "angularjs",
    "angularjs": "angularjs", "lodash.js": "lodash", "underscore.js": "underscore",
    "moment.js": "moment", "handlebars.js": "handlebars", "chart.js": "chartjs",
    "backbone.js": "backbone", "ember.js": "ember", "mustache.js": "mustache",
    "knockout": "knockout", "datatables": "datatables", "jquery-validate": "jquery_validation",
    "video.js": "videojs", "socket.io": "socketio", "prototype": "prototypejs", "ui": "jquery_ui",
}
_NPM: dict[str, str] = {pkg.lower(): p.key for p in PRODUCTS.values() for eco, pkg in p.osv if eco == "npm"}

# URL path rules: (pattern, product). Group 1, when present, is the version.
_PATH_RULES: tuple[tuple[str, str], ...] = (
    (rf"/core/(?:misc|assets|modules)/[^?#]*\?v={_V}", "drupal"),
    (r"/sites/(?:default|all)/(?:files|themes|modules)/", "drupal"),
    (r"/wp-(?:content|includes)/", "wordpress"),
    (r"/media/(?:jui|system)/js/", "joomla"),
    (r"/static/version\d+/frontend/", "magento"),
)

# WordPress core assets whose ?ver= is the WordPress version (vendored and library files excluded).
_WP_CORE_RX = re.compile(
    r"/wp-includes/(?:css/(?!dist/vendor/)[^?#]*\.css|js/wp-emoji-release(?:\.min)?\.js|js/wp-embed(?:\.min)?\.js)$",
    re.IGNORECASE,
)

_CITRIX = r"NetScaler Gateway|Citrix Gateway|/vpn/js/gateway_login"
_CITRIX_PATHS = r"/vpn/(?:index\.html|resources/)"

# Page markers (presence only): (pattern, product, probe_only). Vendor-specific tokens apply
# to every page; bare login paths only to extra pages (what probe_gateways fetched), since an
# ordinary site may link to "/remote/login" or "/vpn/" for its own reasons.
_MARKER_RULES: tuple[tuple[str, str, bool], ...] = (
    (r"fgt_lang|ftnt-fortinet|<title>\s*FortiGate", "fortios", False),
    (r"/remote/(?:login|logincheck)\b", "fortios", True),
    (r"GlobalProtect Portal", "panos", False),
    (r"/global-protect/(?:login\.esp|portal)", "panos", True),
    # A NetScaler login page is served by an ADC running the Gateway role; CVEs list both.
    (_CITRIX, "citrix_gateway", False),
    (_CITRIX, "citrix_adc", False),
    (_CITRIX_PATHS, "citrix_gateway", True),
    (_CITRIX_PATHS, "citrix_adc", True),
    (r"/dana-na/|/dana-cached/|Pulse Connect Secure|Ivanti Connect Secure", "ivanti_ics", False),
    (r"/owa/auth/(?:logon\.aspx|[\d.]+/themes/)", "exchange", False),
)

_C = re.IGNORECASE
_HEADER_RX = tuple((h, re.compile(p, _C), k) for h, p, k in _HEADER_RULES)
_GENERATOR_RX = tuple((re.compile(p, _C), k) for p, k in _GENERATOR_RULES)
_PATH_RX = tuple((re.compile(p, _C), k) for p, k in _PATH_RULES)
_MARKER_RX = tuple((re.compile(p, _C), k, probe_only) for p, k, probe_only in _MARKER_RULES)
_STEM_ALT = "|".join(re.escape(s) for s in sorted(_FILE_STEMS, key=len, reverse=True))
_FILE_VERSION_RX = re.compile(rf"(?:^|/)({_STEM_ALT})[-.@]v?{_V}(?:\.(?:slim|bundle|full|min))*\.(?:js|css)$", _C)
_FILE_NAME_RX = re.compile(rf"(?:^|/)({_STEM_ALT})(?:\.(?:slim|bundle|full|min))*\.(?:js|css)$", _C)
_CDN_LIBS_RX = re.compile(rf"/(?:ajax/)?libs/([\w.-]{{1,40}})/{_V}/", _C)
_CDN_NPM_RX = re.compile(rf"/(?:npm/)?(@?[\w.-]{{1,40}}(?:/[\w.-]{{1,40}})?)@{_V}(?:/|$)", _C)
_JQUERY_CDN_RX = re.compile(rf"code\.jquery\.com/(ui)/{_V}/", _C)
_QUERY_VER_RX = re.compile(rf"[?&](?:ver|v|version)={_V}(?:&|$)", _C)
_ATTR_URL_RX = re.compile(r"""(?:src|href)\s*=\s*["']([^"'<>\s]{1,2048})["']""", _C)
_META_RX = re.compile(r"<meta\b[^>]{0,1024}>", _C)
_META_GEN_RX = re.compile(r"""\bname\s*=\s*["']?generator["'\s>/]""", _C)
_META_CONTENT_RX = re.compile(r"""\bcontent\s*=\s*(["'])(.{0,300}?)\1""", _C | re.DOTALL)


def rule_product_keys() -> set[str]:
    """Every product key a rule can emit (tests check they are registered)."""
    keys = {k for _, _, k in _HEADER_RULES} | {k for _, k in _GENERATOR_RULES}
    keys |= {k for _, k in _PATH_RULES} | {k for _, k, _ in _MARKER_RULES}
    return keys | set(_FILE_STEMS.values()) | set(_CDN_ALIASES.values()) | set(_NPM.values())


# ---- Helpers ---------------------------------------------------------------
def _text(value: Any, limit: int) -> str:
    if isinstance(value, bytes):
        value = value[:limit].decode("utf-8", "replace")
    elif isinstance(value, (list, tuple)):
        value = ", ".join(v for v in value if isinstance(v, str))
    return value[:limit] if isinstance(value, str) else ""


def _headers(raw: Any) -> list[tuple[str, str]]:
    if not isinstance(raw, dict):
        return []
    out = []
    for name, value in raw.items():
        text = _text(value, _MAX_HEADER)
        if isinstance(name, str) and text:
            out.append((name, text))
    return out


def _version(raw: str | None) -> str | None:
    """A version usable for range matching, or None (absent or a bare major)."""
    return raw if raw and "." in raw else None


def _det(key, version, source, evidence, confidence, where) -> Detection:
    evidence = f"{where}: {evidence}" if where else evidence
    return Detection(key, _version(version), source, evidence[:_MAX_EVIDENCE], confidence)


def _from_headers(headers, where):
    for name, value in headers:
        lowered = name.lower()
        distro = bool(_DISTRO.search(value))
        for header, rx, key in _HEADER_RX:
            if header != lowered:
                continue
            for match in rx.finditer(value):
                version = match.group(1) if rx.groups else None
                conf = "low" if distro else "high"
                yield _det(key, version, f"header:{name}", f"{name}: {value}", conf, where)
        if lowered == "x-generator":
            yield from _from_generator(value, f"header:{name}", where)


def _from_generator(content, source, where):
    content = content.strip()
    for rx, key in _GENERATOR_RX:
        match = rx.search(content)
        if match:
            version = match.group(1) if rx.groups else None
            yield _det(key, version, source, content, "high", where)


def _from_url(url, where):
    path = urlsplit(url).path if "://" in url or url.startswith("//") else url.split("?", 1)[0].split("#", 1)[0]
    query_match = _QUERY_VER_RX.search(url)
    library = False
    match = _FILE_VERSION_RX.search(path)
    if match:
        library = True
        yield _det(_FILE_STEMS[match.group(1).lower()], match.group(2), "asset:filename", url, "medium", where)
    match = _FILE_NAME_RX.search(path)
    if match and not library:
        library = True
        key = _FILE_STEMS[match.group(1).lower()]
        qver = _version(query_match.group(1)) if query_match else None
        if qver:
            # WordPress bundles real library versions under /wp-includes/js/; elsewhere ?ver= is
            # often a site cache-buster (detect() also drops one equal to the WordPress version).
            conf = "medium" if "/wp-includes/js/" in path.lower() else "low"
            yield _det(key, qver, "asset:query", url, conf, where)
        else:
            yield _det(key, None, "asset:filename", url, "medium", where)
    for rx in (_JQUERY_CDN_RX, _CDN_LIBS_RX, _CDN_NPM_RX):
        for match in rx.finditer(url):
            name = match.group(1).lower()
            key = _CDN_ALIASES.get(name) or _NPM.get(name)
            if key:
                library = True
                yield _det(key, match.group(2), "asset:cdn", url, "medium", where)
    for rx, key in _PATH_RX:
        match = rx.search(url)
        if match:
            version = match.group(1) if rx.groups else None
            if key == "wordpress" and query_match and not library and _WP_CORE_RX.search(path):
                version = query_match.group(1)
            yield _det(key, version, "asset:query" if version else "asset:path", url, "medium", where)


def _from_body(body, where, probed):
    for tag in _META_RX.finditer(body):
        if _META_GEN_RX.search(tag.group(0)):
            content = _META_CONTENT_RX.search(tag.group(0))
            if content:
                yield from _from_generator(content.group(2), "meta:generator", where)
    for count, match in enumerate(_ATTR_URL_RX.finditer(body)):
        if count >= _MAX_URLS:
            break
        yield from _from_url(match.group(1), where)
    for rx, key, probe_only in _MARKER_RX:
        match = rx.search(body) if probed or not probe_only else None
        if match:
            yield _det(key, None, "body:marker", match.group(0), "medium", where)


def _pages(meta: dict):
    yield "", meta.get("headers"), meta.get("body_head"), False
    extra = meta.get("extra_pages")
    if isinstance(extra, (list, tuple)):
        for page in extra:
            if isinstance(page, dict):
                yield _text(page.get("url"), 512) or "extra page", page.get("headers"), page.get("body_head"), True


def _best(found: list[Detection]) -> dict[str, Detection]:
    seen = Counter((d.product_key, d.version) for d in found)
    best: dict[str, Detection] = {}
    for d in found:
        score = (CONFIDENCE_RANK[d.confidence], d.version is not None, seen[(d.product_key, d.version)])
        current = best.get(d.product_key)
        if current is None or score > (CONFIDENCE_RANK[current.confidence], current.version is not None,
                                       seen[(current.product_key, current.version)]):
            best[d.product_key] = d
    return best


def _drop_cache_busters(found: list[Detection]) -> list[Detection]:
    """A library ?ver= equal to the page's WordPress version is WordPress's, not the library's."""
    wp = _best([d for d in found if d.product_key == "wordpress"]).get("wordpress")
    if wp is None or wp.version is None:
        return found
    return [Detection(d.product_key, None, "asset:filename", d.evidence, "medium")
            if d.source == "asset:query" and d.product_key != "wordpress" and d.version == wp.version else d
            for d in found]


def detect(meta: dict[str, Any]) -> list[Detection]:
    """One detection per product: highest confidence, then versioned, then most-seen version."""
    if not isinstance(meta, dict):
        return []
    found: list[Detection] = []
    for where, headers, body, probed in _pages(meta):
        found.extend(_from_headers(_headers(headers), where))
        found.extend(_from_body(_text(body, _MAX_BODY), where, probed))
    best = _best(_drop_cache_busters(found))
    return [best[key] for key in sorted(best)]


# ---- Gateway probe ---------------------------------------------------------
GATEWAY_PATHS = (
    "/remote/login",
    "/global-protect/login.esp",
    "/vpn/index.html",
    "/dana-na/auth/url_default/welcome.cgi",
)


def probe_gateways(target: "verifier.Target", *, ports: tuple[int, ...]) -> list[dict]:
    """Read-only GETs of gateway login pages on the target's own host.

    Returns ``{"url", "headers", "body_head"}`` pages (2xx only) for ``extra_pages``.
    Redirects are never followed, credentials are never sent, DNS stays pinned
    to the addresses the scope check approved, and failures yield no page.
    """
    host = target.host
    host_part = f"[{host}]" if ":" in host else host
    pages = []
    for port in ports:
        for path in GATEWAY_PATHS:
            url = f"https://{host_part}:{port}{path}"
            try:
                with verifier.pinned_dns(target):
                    resp = verifier.request_once("GET", url, timeout=6.0, max_body=65536,
                                                 verify_tls=False)
            except Exception:
                continue
            if not isinstance(resp, dict) or not resp.get("ok"):
                break  # nothing listening on this port: skip its other paths
            status = resp.get("status")
            if isinstance(status, int) and 200 <= status < 300:
                pages.append({"url": url, "headers": resp.get("headers") or {},
                              "body_head": _text(resp.get("body"), 65536)})
    return pages

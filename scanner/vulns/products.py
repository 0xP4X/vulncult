"""Registry of products VulnCult can fingerprint and match against CVE data.

Each product names its NVD CPE ``vendor:product`` pairs (as they appear in
``cpe:2.3:<part>:<vendor>:<product>:...``) and, for packaged software, its
OSV ``(ecosystem, package)`` pairs. The list targets what is common on the
external attack surface of banks, fintechs and SMBs in Ghana and Nigeria.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    key: str
    name: str
    cpes: tuple[str, ...]  # "vendor:product"
    osv: tuple[tuple[str, str], ...]  # (ecosystem, package)
    family: str


def _p(key, name, family, cpes=(), osv=()):
    return Product(key=key, name=name, cpes=tuple(cpes), osv=tuple(osv), family=family)


_ALL = (
    # Web servers and proxies
    _p("apache_httpd", "Apache HTTP Server", "web_server", ["apache:http_server"]),
    _p("nginx", "nginx", "web_server", ["nginx:nginx", "f5:nginx_open_source", "f5:nginx_plus"]),
    _p("iis", "Microsoft IIS", "web_server",
       ["microsoft:internet_information_services", "microsoft:iis"]),
    _p("litespeed", "LiteSpeed Web Server", "web_server",
       ["litespeedtech:litespeed_web_server", "litespeedtech:openlitespeed"]),
    _p("openresty", "OpenResty", "web_server", ["openresty:openresty"]),
    _p("lighttpd", "lighttpd", "web_server", ["lighttpd:lighttpd"]),
    _p("caddy", "Caddy", "web_server", ["caddyserver:caddy"], [("Go", "github.com/caddyserver/caddy/v2")]),
    _p("haproxy", "HAProxy", "web_server", ["haproxy:haproxy"]),
    _p("varnish", "Varnish Cache", "web_server", ["varnish-cache:varnish_cache"]),
    _p("tomcat", "Apache Tomcat", "web_server", ["apache:tomcat"],
       [("Maven", "org.apache.tomcat:tomcat-catalina"), ("Maven", "org.apache.tomcat.embed:tomcat-embed-core")]),
    _p("jetty", "Eclipse Jetty", "web_server", ["eclipse:jetty"], [("Maven", "org.eclipse.jetty:jetty-server")]),
    _p("weblogic", "Oracle WebLogic Server", "web_server", ["oracle:weblogic_server"]),
    # Runtimes and crypto libraries
    _p("php", "PHP", "runtime", ["php:php"]),
    _p("openssl", "OpenSSL", "runtime", ["openssl:openssl"]),
    _p("aspnet", "ASP.NET", "runtime", ["microsoft:asp.net_core", "microsoft:asp.net"]),
    _p("nodejs", "Node.js", "runtime", ["nodejs:node.js"]),
    _p("openssh", "OpenSSH", "runtime", ["openbsd:openssh"]),
    # CMS and shops
    _p("wordpress", "WordPress", "cms", ["wordpress:wordpress"]),
    _p("drupal", "Drupal", "cms", ["drupal:drupal"], [("Packagist", "drupal/core")]),
    _p("joomla", "Joomla!", "cms", ["joomla:joomla\\!"], [("Packagist", "joomla/joomla-cms")]),
    _p("magento", "Magento / Adobe Commerce", "cms",
       ["magento:magento", "adobe:magento_open_source", "adobe:commerce"], [("Packagist", "magento/magento2-base")]),
    _p("opencart", "OpenCart", "cms", ["opencart:opencart"], [("Packagist", "opencart/opencart")]),
    _p("prestashop", "PrestaShop", "cms", ["prestashop:prestashop"], [("Packagist", "prestashop/prestashop")]),
    _p("moodle", "Moodle", "cms", ["moodle:moodle"], [("Packagist", "moodle/moodle")]),
    _p("woocommerce", "WooCommerce", "cms", ["woocommerce:woocommerce"]),
    _p("typo3", "TYPO3", "cms", ["typo3:typo3"], [("Packagist", "typo3/cms-core")]),
    _p("ghost", "Ghost", "cms", ["ghost:ghost"], [("npm", "ghost")]),
    _p("strapi", "Strapi", "cms", ["strapi:strapi"], [("npm", "@strapi/strapi")]),
    _p("odoo", "Odoo", "cms", ["odoo:odoo"]),
    _p("nextcloud", "Nextcloud Server", "collab", ["nextcloud:nextcloud_server"]),
    # Hosting panels and admin tools
    _p("cpanel", "cPanel", "panel", ["cpanel:cpanel"]),
    _p("plesk", "Plesk", "panel", ["parallels:parallels_plesk_panel", "plesk:obsidian", "plesk:onyx"]),
    _p("webmin", "Webmin", "panel", ["webmin:webmin"]),
    _p("phpmyadmin", "phpMyAdmin", "panel", ["phpmyadmin:phpmyadmin"], [("Packagist", "phpmyadmin/phpmyadmin")]),
    _p("roundcube", "Roundcube Webmail", "mail", ["roundcube:webmail"], [("Packagist", "roundcube/roundcubemail")]),
    _p("zabbix", "Zabbix", "panel", ["zabbix:zabbix"]),
    # Edge and VPN gateways
    _p("fortios", "Fortinet FortiOS", "gateway", ["fortinet:fortios"]),
    _p("fortiproxy", "Fortinet FortiProxy", "gateway", ["fortinet:fortiproxy"]),
    _p("fortiweb", "Fortinet FortiWeb", "gateway", ["fortinet:fortiweb"]),
    _p("panos", "Palo Alto Networks PAN-OS", "gateway", ["paloaltonetworks:pan-os"]),
    _p("citrix_adc", "Citrix NetScaler ADC", "gateway",
       ["citrix:netscaler_application_delivery_controller", "citrix:application_delivery_controller_firmware",
        "citrix:adc"]),
    _p("citrix_gateway", "Citrix NetScaler Gateway", "gateway",
       ["citrix:netscaler_gateway", "citrix:gateway", "citrix:netscaler_gateway_firmware"]),
    _p("ivanti_ics", "Ivanti Connect Secure", "gateway",
       ["ivanti:connect_secure", "pulsesecure:pulse_connect_secure"]),
    _p("ivanti_ps", "Ivanti Policy Secure", "gateway", ["ivanti:policy_secure", "pulsesecure:pulse_policy_secure"]),
    _p("f5_bigip", "F5 BIG-IP", "gateway",
       ["f5:big-ip_local_traffic_manager", "f5:big-ip_access_policy_manager",
        "f5:big-ip_application_security_manager", "f5:big-ip_advanced_web_application_firewall"]),
    _p("sonicwall_sma", "SonicWall SMA", "gateway",
       ["sonicwall:sma_100_firmware", "sonicwall:sma_200_firmware", "sonicwall:sma_210_firmware",
        "sonicwall:sma_400_firmware", "sonicwall:sma_410_firmware", "sonicwall:sma_500v_firmware",
        "sonicwall:sma1000_firmware"]),
    _p("sonicos", "SonicWall SonicOS", "gateway", ["sonicwall:sonicos"]),
    _p("cisco_asa", "Cisco ASA", "gateway",
       ["cisco:adaptive_security_appliance_software", "cisco:firepower_threat_defense"]),
    # Mail and collaboration
    _p("exchange", "Microsoft Exchange Server", "mail", ["microsoft:exchange_server"]),
    _p("sharepoint", "Microsoft SharePoint Server", "collab", ["microsoft:sharepoint_server"]),
    _p("zimbra", "Zimbra Collaboration", "mail",
       ["zimbra:collaboration", "zimbra:collaboration_suite", "synacor:zimbra_collaboration_suite"]),
    _p("confluence", "Atlassian Confluence", "collab",
       ["atlassian:confluence", "atlassian:confluence_server", "atlassian:confluence_data_center"]),
    _p("jira", "Atlassian Jira", "collab",
       ["atlassian:jira", "atlassian:jira_server", "atlassian:jira_data_center"]),
    _p("gitlab", "GitLab", "collab", ["gitlab:gitlab"]),
    _p("jenkins", "Jenkins", "collab", ["jenkins:jenkins"], [("Maven", "org.jenkins-ci.main:jenkins-core")]),
    _p("grafana", "Grafana", "collab", ["grafana:grafana"], [("Go", "github.com/grafana/grafana")]),
    _p("kibana", "Kibana", "collab", ["elastic:kibana"]),
    _p("keycloak", "Keycloak", "collab", ["redhat:keycloak"], [("Maven", "org.keycloak:keycloak-core")]),
    # Frameworks
    _p("laravel", "Laravel", "framework", ["laravel:framework"], [("Packagist", "laravel/framework")]),
    _p("symfony", "Symfony", "framework", ["sensiolabs:symfony"],
       [("Packagist", "symfony/symfony"), ("Packagist", "symfony/http-kernel")]),
    _p("codeigniter", "CodeIgniter", "framework", ["codeigniter:codeigniter"],
       [("Packagist", "codeigniter4/framework")]),
    _p("yii", "Yii", "framework", ["yiiframework:yii"], [("Packagist", "yiisoft/yii2")]),
    _p("django", "Django", "framework", ["djangoproject:django"], [("PyPI", "django")]),
    _p("flask", "Flask", "framework", ["palletsprojects:flask"], [("PyPI", "flask")]),
    _p("rails", "Ruby on Rails", "framework", ["rubyonrails:rails", "rubyonrails:ruby_on_rails"],
       [("RubyGems", "rails"), ("RubyGems", "actionpack")]),
    _p("spring", "Spring Framework", "framework", ["vmware:spring_framework", "pivotal_software:spring_framework"],
       [("Maven", "org.springframework:spring-core"), ("Maven", "org.springframework:spring-webmvc"),
        ("Maven", "org.springframework:spring-web")]),
    _p("spring_boot", "Spring Boot", "framework", ["vmware:spring_boot"],
       [("Maven", "org.springframework.boot:spring-boot")]),
    _p("struts", "Apache Struts", "framework", ["apache:struts"], [("Maven", "org.apache.struts:struts2-core")]),
    _p("express", "Express", "framework", ["expressjs:express", "openjsf:express"], [("npm", "express")]),
    _p("nextjs", "Next.js", "framework", ["vercel:next.js"], [("npm", "next")]),
    _p("nuxt", "Nuxt", "framework", ["nuxt:nuxt"], [("npm", "nuxt")]),
    # Client libraries commonly bundled into pages
    _p("jquery", "jQuery", "js_library", ["jquery:jquery"], [("npm", "jquery")]),
    _p("jquery_ui", "jQuery UI", "js_library", ["jqueryui:jquery_ui"], [("npm", "jquery-ui")]),
    _p("jquery_migrate", "jQuery Migrate", "js_library", [], [("npm", "jquery-migrate")]),
    _p("jquery_validation", "jQuery Validation", "js_library", ["jqueryvalidation:jquery_validation"],
       [("npm", "jquery-validation")]),
    _p("bootstrap", "Bootstrap", "js_library", ["getbootstrap:bootstrap"], [("npm", "bootstrap")]),
    _p("angularjs", "AngularJS", "js_library", ["angularjs:angular.js"], [("npm", "angular")]),
    _p("angular", "Angular", "js_library", [], [("npm", "@angular/core")]),
    _p("lodash", "Lodash", "js_library", ["lodash:lodash"], [("npm", "lodash")]),
    _p("underscore", "Underscore.js", "js_library", ["underscorejs:underscore"], [("npm", "underscore")]),
    _p("moment", "Moment.js", "js_library", ["momentjs:moment"], [("npm", "moment")]),
    _p("vue", "Vue.js", "js_library", ["vuejs:vue.js"], [("npm", "vue")]),
    _p("react", "React", "js_library", ["facebook:react"], [("npm", "react")]),
    _p("react_dom", "React DOM", "js_library", [], [("npm", "react-dom")]),
    _p("handlebars", "Handlebars", "js_library", ["handlebarsjs:handlebars"], [("npm", "handlebars")]),
    _p("dompurify", "DOMPurify", "js_library", ["cure53:dompurify"], [("npm", "dompurify")]),
    _p("axios", "Axios", "js_library", ["axios:axios"], [("npm", "axios")]),
    _p("tinymce", "TinyMCE", "js_library", ["tiny:tinymce"], [("npm", "tinymce")]),
    _p("ckeditor4", "CKEditor 4", "js_library", ["ckeditor:ckeditor"], [("npm", "ckeditor4")]),
    _p("chartjs", "Chart.js", "js_library", ["chartjs:chart.js"], [("npm", "chart.js")]),
    _p("datatables", "DataTables", "js_library", ["datatables:datatables.net"], [("npm", "datatables.net")]),
    _p("select2", "Select2", "js_library", ["select2:select2"], [("npm", "select2")]),
    _p("marked", "Marked", "js_library", ["marked_project:marked"], [("npm", "marked")]),
    _p("socketio", "Socket.IO", "js_library", ["socket:socket.io"], [("npm", "socket.io")]),
    _p("prototypejs", "Prototype", "js_library", ["prototypejs:prototype"], [("npm", "prototype")]),
    _p("knockout", "Knockout", "js_library", ["knockoutjs:knockout"], [("npm", "knockout")]),
    _p("backbone", "Backbone.js", "js_library", ["backbonejs:backbone"], [("npm", "backbone")]),
    _p("ember", "Ember.js", "js_library", ["emberjs:ember.js"], [("npm", "ember-source")]),
    _p("mustache", "mustache.js", "js_library", [], [("npm", "mustache")]),
    _p("highcharts", "Highcharts", "js_library", ["highcharts:highcharts"], [("npm", "highcharts")]),
    _p("sweetalert2", "SweetAlert2", "js_library", [], [("npm", "sweetalert2")]),
    _p("swiper", "Swiper", "js_library", ["swiperjs:swiper"], [("npm", "swiper")]),
    _p("videojs", "Video.js", "js_library", ["videojs:video.js"], [("npm", "video.js")]),
    _p("plupload", "Plupload", "js_library", ["plupload:plupload"], [("npm", "plupload")]),
    _p("froala", "Froala Editor", "js_library", ["froala:froala_editor"], [("npm", "froala-editor")]),
    _p("summernote", "Summernote", "js_library", ["summernote:summernote"], [("npm", "summernote")]),
)

PRODUCTS: dict[str, Product] = {p.key: p for p in _ALL}

_BY_CPE: dict[str, Product] = {cpe.lower(): p for p in _ALL for cpe in p.cpes}
_BY_OSV: dict[tuple[str, str], Product] = {
    (eco.lower(), pkg.lower()): p for p in _ALL for eco, pkg in p.osv
}


def by_cpe(vendor_product: str) -> Product | None:
    """Product for an NVD ``vendor:product`` pair (case-insensitive)."""
    if not isinstance(vendor_product, str):
        return None
    return _BY_CPE.get(vendor_product.strip().lower())


def by_osv(ecosystem: str, package: str) -> Product | None:
    """Product for an OSV ``(ecosystem, package)`` pair (case-insensitive)."""
    if not isinstance(ecosystem, str) or not isinstance(package, str):
        return None
    return _BY_OSV.get((ecosystem.strip().lower(), package.strip().lower()))

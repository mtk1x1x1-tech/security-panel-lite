#!/usr/bin/env python3
"""網站技術指紋分析（Wappalyzer 式；搬自完整版 service_monitor.py）

只做兩件事：
1. 抓取網站首頁（headers / cookies / HTML）比對技術指紋
2. 對「已偵測但缺版本」的技術做二次版本分析（資源 URL、WordPress feed、banner）

對外只有一個函式：

    analyze_url("https://example.com") -> {
        "url": ..., "host": ..., "technologies": [...],
        "error": None, "analyzed_at": ..., "analyzed_date": ...
    }

每個技術項目：{"name", "category", "version", "version_source", "needs_analysis"}
"""

import gzip
import logging
import re
import ssl
import urllib.error
import urllib.request
import zlib
from datetime import datetime
from urllib.parse import urljoin, urlparse

from utils import ssrf_safe_urlopen

_logger = logging.getLogger("fingerprint")

# ── HTTP 抓取共用（偵測 / 指紋分析共用）───────────────────────────────
# 瀏覽器 UA：多數 WAF / CDN（Cloudflare、Akamai 等）會直接封鎖非瀏覽器
# UA，造成「人工可開、偵測抓不到」的假故障，故偵測一律使用瀏覽器 UA。
CHECK_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)


def _ssl_unverified_context():
    """不驗證憑證的 SSL context（自簽憑證 / 主機名稱不相符等情境）"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _is_ssl_verify_error(exc):
    """判斷例外是否為 TLS 憑證驗證失敗（可改用寬鬆模式重試）"""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return True
        return "CERTIFICATE_VERIFY_FAILED" in str(reason or "")
    return False


def _tolerant_urlopen(req, timeout):
    """先以標準 TLS 憑證驗證抓取；憑證驗證失敗（自簽、主機名稱不符、
    含底線的主機名稱不符萬用字元憑證等）時改用寬鬆模式重試一次。

    瀏覽器可比照開啟的網站不應因憑證問題而無法監控；憑證狀態另由
    get_ssl_expiry（到期天數）檢查呈報。回傳 (resp, ssl_bypassed)。

    所有請求（含重新導向的每一跳、頁面內找到的資源 URL）都經過
    `ssrf_safe_urlopen`，擋掉私有／loopback／link-local 位址。
    """
    url = getattr(req, "full_url", None)
    if not url:
        raise ValueError("缺少請求網址")
    headers = {k: v for k, v in req.header_items()}
    try:
        return ssrf_safe_urlopen(url, timeout=timeout, headers=headers), False
    except urllib.error.URLError as e:
        if not _is_ssl_verify_error(e):
            raise
        _logger.debug("TLS 憑證驗證失敗，改用寬鬆模式重試: %s", url)
    return (
        ssrf_safe_urlopen(
            url,
            timeout=timeout,
            headers=headers,
            ssl_context=_ssl_unverified_context(),
        ),
        True,
    )


def _decode_body(raw, content_encoding):
    """依 Content-Encoding（gzip/deflate）解壓縮並解碼回應內容"""
    encoding = (content_encoding or "").lower()
    if encoding:
        try:
            if "gzip" in encoding:
                raw = gzip.decompress(raw)
            elif "deflate" in encoding:
                try:
                    raw = zlib.decompress(raw)
                except zlib.error:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
        except Exception:
            _logger.debug("回應內容解壓縮失敗（Content-Encoding: %s）", encoding)
    return raw.decode("utf-8", errors="replace")

# ── 技術指紋（Wappalyzer 式分析，每日固定更新一次）────────────────


FINGERPRINT_BODY_LIMIT = 512 * 1024  # 每站最多讀取的 HTML 大小
FINGERPRINT_USER_AGENT = CHECK_USER_AGENT  # 瀏覽器 UA（避免被 WAF 封鎖造成分析失敗）

# 二次版本分析（deep probe）預算：每日一次背景執行，可用較長時間換取精確版本
FINGERPRINT_ASSET_FETCH_LIMIT = 3  # 每站最多下載的靜態資源檔數
FINGERPRINT_ASSET_TIMEOUT = 5  # 每個資源檔下載逾時（秒）
FINGERPRINT_ASSET_BODY_LIMIT = 256 * 1024  # 資源檔最多讀取大小（版本宣告通常在檔頭）
FINGERPRINT_FEED_BODY_LIMIT = 128 * 1024  # WordPress feed 探測最多讀取大小

# (技術名稱, 分類, HTTP header, 比對 pattern, 版本擷取 group — None 表示無版本)
_HEADER_RULES = [
    ("Apache Tomcat", "Web server", "Server", re.compile(r"coyote|tomcat", re.I), None),
    ("Nginx", "Web server", "Server", re.compile(r"nginx(?:/([\d.]+))?", re.I), 1),
    ("OpenResty", "Web server", "Server", re.compile(r"openresty(?:/([\d.]+))?", re.I), 1),
    ("Apache HTTP Server", "Web server", "Server", re.compile(r"apache(?!-)(?:/([\d.]+))?", re.I), 1),
    ("Microsoft IIS", "Web server", "Server", re.compile(r"microsoft-iis(?:/([\d.]+))?", re.I), 1),
    ("LiteSpeed", "Web server", "Server", re.compile(r"litespeed", re.I), None),
    ("Caddy", "Web server", "Server", re.compile(r"caddy(?:/([\d.]+))?", re.I), 1),
    ("PHP", "Programming language", "Server", re.compile(r"php/?([\d.]+)?", re.I), 1),
    ("PHP", "Programming language", "X-Powered-By", re.compile(r"php/?([\d.]+)?", re.I), 1),
    ("ASP.NET", "Web framework", "X-Powered-By", re.compile(r"asp\.net", re.I), None),
    ("Express", "Web framework", "X-Powered-By", re.compile(r"express(?:\s*\(?v?([\d.]+)?)?", re.I), 1),
    ("Next.js", "Web framework", "X-Powered-By", re.compile(r"next\.js", re.I), None),
    ("ASP.NET", "Web framework", "X-AspNet-Version", re.compile(r"([\d.]+)", re.I), 1),
    ("ASP.NET MVC", "Web framework", "X-AspNetMvc-Version", re.compile(r"([\d.]+)", re.I), 1),
    ("Drupal", "CMS", "X-Generator", re.compile(r"drupal\s*([\d.]+)?", re.I), 1),
    ("Drupal", "CMS", "X-Drupal-Cache", re.compile(r".", re.I), None),
    ("Redmine", "Project management", "X-Redmine-Version", re.compile(r"([\d.]+)", re.I), 1),
    ("Cloudflare", "CDN", "Cf-Ray", re.compile(r".", re.I), None),
    ("Amazon CloudFront", "CDN", "X-Amz-Cf-Id", re.compile(r".", re.I), None),
    ("Amazon S3", "Misc", "X-Amz-Bucket-Region", re.compile(r".", re.I), None),
    ("Varnish", "Cache tool", "Via", re.compile(r"varnish(?:\s*\(\s*varnish)?\s*/\s*v?([\d.]+)", re.I), 1),
    ("Varnish", "Cache tool", "Via", re.compile(r"varnish", re.I), None),
    ("Amazon AWS", "Misc", "X-Amzn-Requestid", re.compile(r".", re.I), None),
    ("Sucuri", "Web firewall", "X-Sucuri-Id", re.compile(r".", re.I), None),
]

# (技術名稱, 分類, Cookie 名稱 pattern)
_COOKIE_RULES = [
    ("PHP", "Programming language", re.compile(r"^PHPSESSID$", re.I)),
    ("Java", "Programming language", re.compile(r"^JSESSIONID$", re.I)),
    ("ASP.NET", "Web framework", re.compile(r"^ASP\.NET_SessionId$|^\.ASPXAUTH$", re.I)),
    ("WordPress", "CMS", re.compile(r"^wp-?settings|^wordpress_(?:logged_in|test_cookie)", re.I)),
    ("Laravel", "Web framework", re.compile(r"^laravel_session$|^XSRF-TOKEN$", re.I)),
    ("CodeIgniter", "Web framework", re.compile(r"^ci_session$", re.I)),
    ("CakePHP", "Web framework", re.compile(r"^CAKEPHP$", re.I)),
    ("Django", "Web framework", re.compile(r"^csrftoken$|^sessionid$", re.I)),
    ("Express", "Web framework", re.compile(r"^connect\.sid$|^express_", re.I)),
    ("Cloudflare", "CDN", re.compile(r"^__cf_bm$|^__cfduid$", re.I)),
    ("F5 BIG-IP", "Load balancer", re.compile(r"^BIGipServer", re.I)),
]

# (技術名稱, 分類, HTML 內容 pattern, 版本擷取 group)
_HTML_RULES = [
    ("WordPress", "CMS", re.compile(r"wp-content|wp-includes|wp-json", re.I), None),
    ("WooCommerce", "E-commerce", re.compile(r"woocommerce", re.I), None),
    ("Drupal", "CMS", re.compile(r"sites/default/files|Drupal\.settings", re.I), None),
    ("Joomla", "CMS", re.compile(r"/media/jui/|Joomla!", re.I), None),
    ("Shopify", "E-commerce", re.compile(r"cdn\.shopify\.com|shopify\.theme", re.I), None),
    ("Magento", "E-commerce", re.compile(r"Mage\.(?:cookie|cooky)|Magento", re.I), None),
    ("Next.js", "Web framework", re.compile(r"__NEXT_DATA__", re.I), None),
    ("Nuxt.js", "Web framework", re.compile(r"__NUXT__|window\.__NUXT", re.I), None),
    ("Angular", "JS framework", re.compile(r'ng-version="([\d.]+)"', re.I), 1),
    ("React", "JS library", re.compile(r"react(?:-dom)?(?:[.-]v?[\d.]+)?(?:\.min)?\.js|data-reactroot", re.I), None),
    ("Vue.js", "JS library", re.compile(r"vue(?:\.(?:global|runtime|prod|dev|min))*\.js|data-v-\w{8}", re.I), None),
    (
        "jQuery",
        "JS library",
        re.compile(r"jquery(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js", re.I),
        1,
    ),
    (
        "Bootstrap",
        "UI framework",
        re.compile(r"bootstrap(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.(?:js|css)", re.I),
        1,
    ),
    ("Google Analytics", "Analytics", re.compile(r"googletagmanager\.com|google-analytics\.com|\bgtag\(", re.I), None),
    ("Facebook Pixel", "Analytics", re.compile(r"connect\.facebook\.net|fbevents\.js", re.I), None),
    # ASP.NET / ASP（副檔名與表單特徵）
    ("ASP.NET", "Web framework", re.compile(r"\.aspx(?:[\"'?#/]|\b)|__VIEWSTATE|__doPostBack", re.I), None),
    ("ASP", "Web framework", re.compile(r"\.asp(?:[\"'?#]|\b)", re.I), None),
    # AngularJS（ng-app 屬性；ng-version 由 Angular 規則處理）
    (
        "AngularJS",
        "JS framework",
        re.compile(r"ng-app|angular(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js", re.I),
        1,
    ),
    # 常見前端函式庫 / UI 元件（含相對路徑的本地引入，如 scripts/slick/slick.js）
    (
        "Swiper",
        "JS library",
        re.compile(
            r'class="swiper(?:-wrapper|-container|-slide)?[" ]'
            r"|swiper(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.bundle)?(?:\.min)?\.js",
            re.I,
        ),
        1,
    ),
    (
        "Slick",
        "JS library",
        re.compile(
            r"slick(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.(?:js|css)"
            r'|jquery\.slick|class="[^\"]*\bslick-slider\b',
            re.I,
        ),
        1,
    ),
    (
        "Owl Carousel",
        "JS library",
        re.compile(
            r"owl[\-\.]carousel(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.(?:js|css)"
            r'|class="[^\"]*\bowl-carousel\b',
            re.I,
        ),
        1,
    ),
    (
        "Masonry",
        "JS library",
        re.compile(r"masonry(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.pkgd)?(?:\.min)?\.js", re.I),
        1,
    ),
    (
        "Font Awesome",
        "UI framework",
        re.compile(
            r"font[\-_]?awesome(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.(?:css|js)"
            r'|class="[^\"]*\bfa-[a-z]',
            re.I,
        ),
        1,
    ),
    (
        "GSAP",
        "JS library",
        re.compile(r"gsap(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js|TweenMax|ScrollTrigger", re.I),
        1,
    ),
    (
        "Modernizr",
        "JS library",
        re.compile(r"modernizr(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js", re.I),
        1,
    ),
    (
        "Moment.js",
        "JS library",
        re.compile(r"moment(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js", re.I),
        1,
    ),
    (
        "Lodash",
        "JS library",
        re.compile(r"lodash(?:[\-.\@/]v?(\d+(?:\.\d+){0,3}))?(?:\.min)?\.js", re.I),
        1,
    ),
    ("Google Fonts", "Font script", re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com", re.I), None),
]

_GENERATOR_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']'
    r'|<meta[^>]+content=["\']([^"\']+)["\'][^>]*name=["\']generator["\']',
    re.I,
)

_GENERATOR_NAME_MAP = {
    "wordpress": "WordPress",
    "drupal": "Drupal",
    "joomla": "Joomla",
    "joomla!": "Joomla",
    "hugo": "Hugo",
    "gatsby": "Gatsby",
    "wix.com": "Wix",
    "squarespace": "Squarespace",
    "typo3": "TYPO3",
    "shopify": "Shopify",
    "craft cms": "Craft CMS",
}

# <script src> / <link href> 蒐集（供二次版本分析）
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_LINK_HREF_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)["\']', re.I)

# 資源 URL 內的版本標記（?ver=、name-1.2.3.min.js、npm @tag）— (技術名稱, pattern)
_ASSET_URL_RULES = [
    (
        "jQuery",
        re.compile(
            r"jquery[\-.\@/](?:v|ver)?(\d+(?:\.\d+){0,3})|jquery[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Bootstrap",
        re.compile(
            r"bootstrap[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|bootstrap[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Vue.js",
        re.compile(
            r"vue[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|vue[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "React",
        re.compile(
            r"react(?:-dom)?[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|react[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Angular",
        re.compile(
            r"angular[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|angular[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Swiper",
        re.compile(
            r"swiper[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|swiper[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Slick",
        re.compile(
            r"slick[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|slick[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Masonry",
        re.compile(
            r"masonry[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|masonry[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Font Awesome",
        re.compile(
            r"font[\-_]?awesome[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|font[\-_]?awesome[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "GSAP",
        re.compile(
            r"gsap[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|gsap[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Moment.js",
        re.compile(
            r"moment[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|moment[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Lodash",
        re.compile(
            r"lodash[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|lodash[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
    (
        "Modernizr",
        re.compile(
            r"modernizr[\-.\@/](?:v)?(\d+(?:\.\d+){0,3})|modernizr[^\"']*[?&](?:ver|v)=(\d[\w.\-]*)",
            re.I,
        ),
    ),
]

# 資源檔內的版本宣告（banner comment / 版本常數）— product_key(小寫) -> pattern
_BANNER_RULES = {
    "jquery": re.compile(r"jQuery\s+(?:JavaScript Library\s+)?v(\d+(?:\.\d+){0,3})", re.I),
    "bootstrap": re.compile(r"Bootstrap\s+v(\d+(?:\.\d+){0,3})", re.I),
    "vue.js": re.compile(r"Vue(?:\.js)?\s+v(\d+(?:\.\d+){0,3})", re.I),
    "react": re.compile(
        r'ReactVersion[\'"]?\s*[:=]\s*[\'"](\d+(?:\.\d+){0,3})|@license\s+React\s+v(\d+(?:\.\d+){0,3})', re.I
    ),
    "angular": re.compile(r"Angular(?:JS)?\s+v(\d+(?:\.\d+){0,3})", re.I),
    "swiper": re.compile(r"Swiper\s+v?(\d+(?:\.\d+){0,3})", re.I),
    "font awesome": re.compile(r"Font\s*Awesome\s+v?(\d+(?:\.\d+){0,3})", re.I),
    "gsap": re.compile(r"GSAP\s+v?(\d+(?:\.\d+){0,3})", re.I),
    "moment.js": re.compile(r"moment\.js[^*\n]{0,20}v?(\d+(?:\.\d+){0,3})", re.I),
    "lodash": re.compile(r"[Ll]odash\s+v?(\d+(?:\.\d+){0,3})"),
}

# 從資源 URL 清單中挑選要下載的候選（product_key(小寫) -> asset URL pattern）
_PRODUCT_ASSET_MATCH = {
    "jquery": re.compile(r"jquery[^/]*\.js", re.I),
    "bootstrap": re.compile(r"bootstrap[^/]*\.(?:js|css)", re.I),
    "vue.js": re.compile(r"vue[^/]*\.js", re.I),
    "react": re.compile(r"react(?:-dom)?[^/]*\.js", re.I),
    "angular": re.compile(r"angular[^/]*\.js", re.I),
    "swiper": re.compile(r"swiper[^/]*\.js", re.I),
    "slick": re.compile(r"slick[^/]*\.js", re.I),
    "masonry": re.compile(r"masonry[^/]*\.js", re.I),
    "font awesome": re.compile(r"font[\-_]?awesome[^/]*\.(?:css|js)", re.I),
    "gsap": re.compile(r"gsap[^/]*\.js", re.I),
    "moment.js": re.compile(r"moment[^/]*\.js", re.I),
    "lodash": re.compile(r"lodash[^/]*\.js", re.I),
    "modernizr": re.compile(r"modernizr[^/]*\.js", re.I),
}

# 版本對 CVE 比對為必要資訊的技術分類（缺版本時標記 needs_analysis）
_VERSION_RELEVANT_CATEGORIES = {
    "Web server",
    "Programming language",
    "CMS",
    "Web framework",
    "JS framework",
    "JS library",
    "UI framework",
    "E-commerce",
    "Project management",
}


def _parse_generator_meta(content):
    """解析 <meta name="generator"> 內容，回傳 (技術名稱, 版本)"""
    text = re.sub(r"\s+", " ", (content or "").strip())
    if not text:
        return None, None
    m = re.match(r"^(.*?)\s+v?(\d[\w.\-]*)$", text)
    if m and m.group(1).strip():
        raw_name, version = m.group(1).strip(), m.group(2)
    else:
        raw_name, version = text, None
    raw_name = raw_name.rstrip(" -–")
    if not raw_name:
        return None, None
    return _GENERATOR_NAME_MAP.get(raw_name.lower(), raw_name), version


def _tech_add(tech, name, category, version=None, source=""):
    """新增/更新技術項目（version 僅在原本缺版本時覆寫）"""
    key = name.lower()
    if key not in tech:
        tech[key] = {
            "name": name,
            "category": category,
            "version": version or "",
            "version_source": source if version else "",
        }
    elif version and not tech[key].get("version"):
        tech[key]["version"] = version
        tech[key]["version_source"] = source


def _apply_header_rules(headers, tech):
    for product, category, header, pattern, vgroup in _HEADER_RULES:
        # 同名 header 可能有多個值（如 X-Powered-By: PHP + ASP.NET），全部比對
        values = headers.get_all(header) or []
        for value in values:
            if not value or not isinstance(value, str):
                continue
            m = pattern.search(value)
            if m:
                _tech_add(tech, product, category, m.group(vgroup) if vgroup else None, "header")


def _apply_cookie_rules(headers, tech):
    for cookie in headers.get_all("Set-Cookie") or []:
        cookie_name = str(cookie).split("=", 1)[0].strip()
        for product, category, pattern in _COOKIE_RULES:
            if pattern.search(cookie_name):
                _tech_add(tech, product, category, None, "cookie")


def _apply_html_rules(body, tech):
    for product, category, pattern, vgroup in _HTML_RULES:
        m = pattern.search(body)
        if m:
            _tech_add(tech, product, category, m.group(vgroup) if vgroup else None, "html")

    m = _GENERATOR_META_RE.search(body)
    if m:
        gname, gver = _parse_generator_meta(m.group(1) or m.group(2))
        if gname:
            _tech_add(tech, gname, "CMS", gver, "meta-generator")


def _extract_technologies(headers, body):
    """從 HTTP headers / cookies / HTML 內容萃取技術指紋。

    回傳 (tech dict, 資源 URL 清單)。tech dict 以技術名稱小寫為鍵，
    每項含 name / category / version / version_source。
    """
    tech = {}

    if headers is not None:
        _apply_header_rules(headers, tech)
        _apply_cookie_rules(headers, tech)

    asset_urls = []
    if body:
        _apply_html_rules(body, tech)
        # 蒐集資源 URL，供二次版本分析（deep probe）
        for pattern in (_SCRIPT_SRC_RE, _LINK_HREF_RE):
            asset_urls.extend(m.group(1).strip() for m in pattern.finditer(body))

    return tech, asset_urls


def _fetch_asset_banner(url):
    """下載靜態資源檔開頭片段，回傳文字內容（版本宣告通常在檔頭 banner comment）"""
    body = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": FINGERPRINT_USER_AGENT})
        resp, _ = _tolerant_urlopen(req, FINGERPRINT_ASSET_TIMEOUT)
        with resp as r:
            raw = r.read(FINGERPRINT_ASSET_BODY_LIMIT)
            content_encoding = r.headers.get("Content-Encoding")
        body = _decode_body(raw, content_encoding)
    except Exception:
        _logger.debug("資源檔下載失敗（版本分析用）: %s", url)
    return body


def _probe_wordpress_feed(base_url):
    """抓取 /feed/ 從 <generator> 標籤取得 WordPress 精確版本"""
    content = None
    try:
        feed_url = urljoin(base_url, "feed/")
        req = urllib.request.Request(feed_url, headers={"User-Agent": FINGERPRINT_USER_AGENT})
        resp, _ = _tolerant_urlopen(req, FINGERPRINT_ASSET_TIMEOUT * 2)
        with resp as r:
            raw = r.read(FINGERPRINT_FEED_BODY_LIMIT)
            content_encoding = r.headers.get("Content-Encoding")
        content = _decode_body(raw, content_encoding)
    except Exception:
        _logger.debug("WordPress feed 探測失敗: %s", base_url)
    if not content:
        return None
    m = re.search(r"wordpress\.org/\?v=(\d+(?:\.\d+){0,3})", content, re.I)
    return m.group(1) if m else None


def _versions_from_asset_urls(tech, asset_urls):
    """二次分析 1)：從資源 URL 的版本標記取版本（零網路成本）"""
    for product, pattern in _ASSET_URL_RULES:
        entry = tech.get(product.lower())
        if not entry or entry.get("version"):
            continue
        for u in asset_urls:
            m = pattern.search(u)
            if not m:
                continue
            version = next((g for g in m.groups() if g), None)
            if version:
                entry["version"] = version
                entry["version_source"] = "asset-url"
            break


def _wordpress_feed_version(tech, base_url):
    """二次分析 2)：從 /feed/ 的 generator 標籤取 WordPress 版本"""
    wp = tech.get("wordpress")
    if not wp or wp.get("version"):
        return
    version = _probe_wordpress_feed(base_url)
    if version:
        wp["version"] = version
        wp["version_source"] = "feed-probe"


def _banner_versions(tech, asset_urls, base_url):
    """二次分析 3)：下載資源檔比對版本宣告（banner），數量有上限"""
    candidates = []
    for product, _pattern in _ASSET_URL_RULES:
        key = product.lower()
        entry = tech.get(key)
        if not entry or entry.get("version"):
            continue
        asset_re = _PRODUCT_ASSET_MATCH.get(key)
        if not asset_re or key not in _BANNER_RULES:
            continue
        for u in asset_urls:
            if not u.startswith("data:") and asset_re.search(u):
                candidates.append((key, u))
                break

    fetched = 0
    for key, u in candidates:
        if fetched >= FINGERPRINT_ASSET_FETCH_LIMIT:
            break
        banner = _fetch_asset_banner(urljoin(base_url, u))
        fetched += 1
        if not banner:
            continue
        rule = _BANNER_RULES.get(key)
        if not rule:
            continue
        m = rule.search(banner)
        if not m:
            continue
        version = next((g for g in m.groups() if g), None)
        if version:
            tech[key]["version"] = version
            tech[key]["version_source"] = "asset-banner"


def _deep_version_probe(tech, asset_urls, base_url):
    """二次版本分析：對「已偵測但缺版本」的技術，依序嘗試

    1) 資源 URL 內的版本標記（?ver=、name-1.2.3.min.js、npm @tag）— 零網路成本
    2) WordPress /feed/ 的 generator 版本
    3) 下載資源檔比對版本宣告（banner），最多 FINGERPRINT_ASSET_FETCH_LIMIT 個

    沒有精確版本就無法進行 CVE 比對，因此仍缺版本的技術會標記
    needs_analysis=true，前端顯示「需進一步分析」。
    """
    _versions_from_asset_urls(tech, asset_urls)
    _wordpress_feed_version(tech, base_url)
    _banner_versions(tech, asset_urls, base_url)

    # 標記仍缺版本的技術（版本為 CVE 比對必要資訊）
    for entry in tech.values():
        entry["needs_analysis"] = bool(entry["category"] in _VERSION_RELEVANT_CATEGORIES and not entry.get("version"))


def analyze_site_technologies(name, info):
    """抓取站台首頁一次，分析技術指紋（回傳指紋 dict，含 analyzed_date 供每日判斷）"""
    url = info["url"]
    try:
        timeout = int(info.get("timeout", "10")) + 10
    except (ValueError, TypeError):
        timeout = 20
    host = urlparse(url).hostname or name

    fp = {
        "url": url,
        "host": host,
        "technologies": [],
        "error": None,
        "analyzed_at": datetime.now().isoformat(timespec="seconds"),
        "analyzed_date": datetime.now().strftime("%Y-%m-%d"),
    }

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": FINGERPRINT_USER_AGENT, "Accept-Encoding": "gzip"},
        )
        resp, _ssl_bypassed = _tolerant_urlopen(req, timeout)
        with resp as r:
            headers = r.headers
            raw = r.read(FINGERPRINT_BODY_LIMIT)
            content_encoding = headers.get("Content-Encoding")
        body = _decode_body(raw, content_encoding)
        tech, asset_urls = _extract_technologies(headers, body)
        # 二次分析：必要時額外下載資源檔取得精確版本
        # （每日僅執行一次背景作業，以較長時間換取可進行 CVE 比對的版本資訊）
        _deep_version_probe(tech, asset_urls, url)
        fp["technologies"] = sorted(tech.values(), key=lambda t: (t["category"], t["name"].lower()))
    except Exception as e:
        # 分析失敗仍記錄 analyzed_date，當天不重試（隔日自動重試）
        fp["error"] = str(e)[:200]
        _logger.debug("analyze_site_technologies(%s) failed: %s", name, e)
    return fp


# ── 對外入口 ────────────────────────────────────────────────────


def analyze_url(url, timeout=None):
    """分析單一網站的技術指紋（name 參數僅供記錄，可省略）"""
    if not timeout:
        timeout = 20
    return analyze_site_technologies("", {"url": url, "timeout": str(max(5, int(timeout) - 10))})

"""
Technology Fingerprinting Module
Uses header analysis, HTML patterns, and BuiltWith API
to identify CMS, frameworks, servers, CDNs, analytics, etc.
"""

import asyncio
import re
from typing import Dict, List
from urllib.parse import urljoin

import aiohttp

from utils.http import make_connector
from utils.logger import setup_logger

logger = setup_logger()

# Wappalyzer-inspired signature patterns
TECH_SIGNATURES = {
    "CMS": {
        "WordPress": [
            r"wp-content/", r"wp-includes/", r"wp-json/", r"/xmlrpc\.php"
        ],
        "Joomla": [
            r"/components/com_", r"Joomla!", r"\/joomla\/"
        ],
        "Drupal": [
            r"Drupal\.settings", r"/sites/default/files/", r"drupal\.org"
        ],
        "Ghost": [
            r"content=\"Ghost", r"/ghost/api/"
        ],
        "Shopify": [
            r"cdn\.shopify\.com", r"Shopify\.theme", r"myshopify\.com"
        ],
        "Wix": [
            r"static\.wixstatic\.com", r"wix-bolt"
        ],
    },
    "Web Servers": {
        "Apache": [r"Apache/[\d\.]+"],
        "Nginx": [r"nginx/[\d\.]+", r"^nginx$"],
        "IIS": [r"Microsoft-IIS/[\d\.]+"],
        "Caddy": [r"Caddy"],
        "LiteSpeed": [r"LiteSpeed"],
        "Cloudflare": [r"cloudflare"],
    },
    "Frameworks": {
        "React": [r"react\.development\.js", r"react-dom", r"__REACT_"],
        "Vue.js": [r"vue\.js", r"vue\.min\.js", r"__vue__"],
        "Angular": [r"angular\.min\.js", r"ng-version=", r"@angular/"],
        "Next.js": [r"__NEXT_DATA__", r"/_next/static/"],
        "Laravel": [r"laravel_session", r"XSRF-TOKEN"],
        "Django": [r"csrfmiddlewaretoken", r"django"],
        "Ruby on Rails": [r"_rails_", r"X-Runtime.*Ruby"],
        "ASP.NET": [r"__VIEWSTATE", r"ASP\.NET_SessionId", r"X-AspNet-Version"],
    },
    "CDN": {
        "Cloudflare": [r"CF-RAY", r"cloudflare", r"__cfduid"],
        "Fastly": [r"X-Served-By.*cache", r"Fastly-"],
        "Akamai": [r"AkamaiGHost", r"akamai"],
        "CloudFront": [r"CloudFront", r"X-Amz-Cf-"],
        "Varnish": [r"X-Varnish", r"Via.*Varnish"],
    },
    "Analytics": {
        "Google Analytics": [r"google-analytics\.com", r"ga\('create'", r"gtag\("],
        "Hotjar": [r"hotjar\.com", r"_hjSettings"],
        "Mixpanel": [r"mixpanel\.com"],
        "Segment": [r"segment\.com/analytics\.js"],
        "Plausible": [r"plausible\.io"],
        "Matomo": [r"matomo\.js", r"piwik\.js"],
    },
    "Security Headers": {
        "CSP Present": [r"content-security-policy"],
        "HSTS": [r"strict-transport-security"],
        "X-Frame-Options": [r"x-frame-options"],
        "X-XSS-Protection": [r"x-xss-protection"],
    },
    "JavaScript Libraries": {
        "jQuery": [r"jquery[.-][\d\.]+\.min\.js", r"jquery\.min\.js"],
        "Bootstrap": [r"bootstrap[.-][\d\.]+\.min", r"bootstrap\.bundle"],
        "Tailwind CSS": [r"tailwindcss", r"tw-"],
        "Lodash": [r"lodash\.min\.js"],
    }
}


class TechFingerprinter:
    def __init__(self, domain: str, timeout: int = 10):
        self.domain = domain
        self.base_url = f"https://{domain}"
        self.timeout = timeout

    async def fingerprint(self) -> Dict[str, List[str]]:
        """Run all fingerprinting methods and merge results."""
        results = {cat: [] for cat in TECH_SIGNATURES}
        results["raw_headers"] = {}
        results["meta_tags"] = []
        results["cookies"] = []

        try:
            async with aiohttp.ClientSession(connector=make_connector()) as session:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": "Mozilla/5.0 (compatible; ReconX/1.0)"},
                    allow_redirects=True,
                    ssl=False
                ) as resp:
                    html = await resp.text(errors="ignore")
                    headers = dict(resp.headers)
                    cookies = {k: v.value for k, v in resp.cookies.items()}

                    results["raw_headers"] = {k.lower(): v for k, v in headers.items()}
                    results["cookies"] = list(cookies.keys())
                    results["status_code"] = resp.status
                    results["final_url"] = str(resp.url)

                    # Match signatures against headers + HTML
                    combined = html + " " + " ".join(f"{k}: {v}" for k, v in headers.items())
                    for category, techs in TECH_SIGNATURES.items():
                        for tech_name, patterns in techs.items():
                            for pattern in patterns:
                                if re.search(pattern, combined, re.IGNORECASE):
                                    if tech_name not in results[category]:
                                        results[category].append(tech_name)
                                    break

                    # Extract meta generator tag
                    meta_gen = re.findall(
                        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                        html, re.IGNORECASE
                    )
                    results["meta_tags"] = meta_gen

                    # Extract JS files for deeper analysis
                    js_files = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', html, re.IGNORECASE)
                    results["js_files"] = js_files[:20]  # Cap at 20

        except aiohttp.ClientConnectorError:
            # Try HTTP fallback
            try:
                self.base_url = f"http://{self.domain}"
                return await self.fingerprint()
            except Exception:
                logger.debug(f"    [TechFingerprint] Connection failed for {self.domain}")
        except Exception as e:
            logger.debug(f"    [TechFingerprint] Error: {e}")

        return results

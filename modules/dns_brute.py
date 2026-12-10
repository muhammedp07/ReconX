"""
DNS Brute-Force Enumeration Module
Uses asyncio + aiodns for high-speed concurrent DNS resolution.
Falls back to built-in wordlist if none provided.
"""

import asyncio
import os
from pathlib import Path
from typing import Dict, List, Optional

from utils.logger import setup_logger

logger = setup_logger()

# Built-in wordlist — top subdomains (expand with Seclists/assetnote)
BUILTIN_WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "pop3", "imap", "webmail",
    "admin", "administrator", "portal", "dashboard", "api", "api2",
    "dev", "development", "staging", "stage", "test", "qa", "uat",
    "beta", "alpha", "demo", "sandbox", "preprod", "prod",
    "app", "app2", "apps", "mobile", "m", "wap",
    "blog", "shop", "store", "cart", "checkout", "pay", "payment",
    "vpn", "remote", "gateway", "proxy", "cdn", "static", "assets",
    "media", "img", "images", "video", "dl", "download",
    "support", "help", "kb", "docs", "wiki", "jira", "confluence",
    "git", "gitlab", "github", "jenkins", "ci", "monitor",
    "status", "health", "uptime", "grafana", "kibana",
    "smtp", "mx", "mx1", "mx2", "ns1", "ns2", "ns3",
    "cpanel", "whm", "webdisk", "webstats", "autoconfig", "autodiscover",
    "internal", "intranet", "corp", "office", "crm", "erp",
    "backup", "db", "database", "sql", "mysql", "postgres",
    "elasticsearch", "redis", "rabbitmq", "kafka",
    "api-v1", "api-v2", "v1", "v2", "v3",
    "old", "new", "legacy", "archive",
    "auth", "login", "sso", "oauth", "id", "identity",
    "s3", "bucket", "storage", "files", "upload",
]


class DNSBruteForcer:
    def __init__(self, domain: str, wordlist: Optional[str] = None,
                 threads: int = 50, timeout: int = 5):
        self.domain = domain
        self.wordlist = wordlist
        self.concurrency = threads
        self.timeout = timeout
        self.found = []
        self.dns_records: Dict[str, Dict] = {}

    async def run(self) -> List[str]:
        """Brute-force subdomains using DNS resolution."""
        words = self._load_wordlist()
        logger.debug(f"    [DNS Brute] Wordlist size: {len(words)}")

        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = [self._check_subdomain(f"{word}.{self.domain}", semaphore) for word in words]

        results = await asyncio.gather(*tasks, return_exceptions=True)
        self.found = [r for r in results if isinstance(r, str)]
        logger.debug(f"    [DNS Brute] Resolved {len(self.found)} subdomains")
        return self.found

    async def _check_subdomain(self, hostname: str, semaphore: asyncio.Semaphore) -> Optional[str]:
        async with semaphore:
            try:
                loop = asyncio.get_event_loop()
                # Use getaddrinfo for broad compatibility (no aiodns dependency required)
                result = await asyncio.wait_for(
                    loop.getaddrinfo(hostname, None),
                    timeout=self.timeout
                )
                if result:
                    ips = list(set(r[4][0] for r in result))
                    self.dns_records[hostname] = {"ips": ips, "type": "A"}
                    return hostname
            except (asyncio.TimeoutError, OSError):
                pass
            except Exception:
                pass
        return None

    def _load_wordlist(self) -> List[str]:
        """Load custom wordlist or fall back to built-in."""
        if self.wordlist and os.path.exists(self.wordlist):
            try:
                with open(self.wordlist) as f:
                    words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
                logger.debug(f"    [DNS Brute] Loaded {len(words)} words from {self.wordlist}")
                return words
            except Exception as e:
                logger.warning(f"    [DNS Brute] Failed to load wordlist: {e}")

        # Try common SecLists paths
        seclists_paths = [
            "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
            "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
            "/opt/SecLists/Discovery/DNS/subdomains-top1million-5000.txt",
        ]
        for path in seclists_paths:
            if os.path.exists(path):
                with open(path) as f:
                    words = [line.strip() for line in f if line.strip()][:5000]
                logger.debug(f"    [DNS Brute] Using SecLists: {path}")
                return words

        logger.debug("    [DNS Brute] Using built-in wordlist")
        return BUILTIN_WORDLIST

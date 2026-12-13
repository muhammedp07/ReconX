"""
Live HTTP/HTTPS host probing module.
"""

import asyncio
import html
import re
from typing import Any

import aiohttp

from utils.http import make_connector

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_MAX_BODY_BYTES = 262144


class HTTPProbe:
    """Probe subdomains over HTTPS and HTTP to identify live web hosts."""

    def __init__(self, subdomains: list[str], timeout: int = 8, concurrency: int = 20):
        self.subdomains = subdomains
        self.timeout = timeout
        self.concurrency = concurrency

    async def probe(self) -> list[dict[str, Any]]:
        """Probe all subdomains concurrently and return metadata for live hosts."""
        if not self.subdomains:
            return []

        sem = asyncio.Semaphore(self.concurrency)
        client_timeout = aiohttp.ClientTimeout(total=self.timeout)
        headers = {"User-Agent": "ReconX/1.0"}

        async with aiohttp.ClientSession(
            connector=make_connector(),
            headers=headers,
        ) as session:
            tasks = [
                self._probe_host(session, sem, client_timeout, host)
                for host in self.subdomains
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        return [r for r in results if isinstance(r, dict)]

    async def _probe_host(
        self,
        session: aiohttp.ClientSession,
        sem: asyncio.Semaphore,
        client_timeout: aiohttp.ClientTimeout,
        host: str,
    ) -> dict[str, Any] | None:
        """Try HTTPS then HTTP for a single host; return None if unreachable."""
        host = str(host).strip()
        if not host:
            return None

        async with sem:
            for scheme in ("https", "http"):
                url = f"{scheme}://{host}"
                try:
                    async with session.get(
                        url,
                        timeout=client_timeout,
                        allow_redirects=False,
                        ssl=False,
                    ) as resp:
                        title = ""
                        try:
                            raw = await resp.content.read(_MAX_BODY_BYTES)
                            text = raw.decode("utf-8", errors="ignore")
                            match = _TITLE_RE.search(text)
                            if match:
                                title = html.unescape(
                                    re.sub(r"\s+", " ", match.group(1)).strip()
                                )
                        except Exception:
                            title = ""

                        return {
                            "host": host,
                            "url": url,
                            "status": resp.status,
                            "title": title,
                            "server": resp.headers.get("Server", ""),
                            "redirect": resp.headers.get("Location", ""),
                        }
                except Exception:
                    continue
        return None

"""
Subdomain Enumeration Module
Sources: Sublist3r, crt.sh (certificate transparency), DNSdumpster, HackerTarget
"""

import asyncio
import json
import re
import subprocess
import sys
from typing import List

import aiohttp

from utils.logger import setup_logger

logger = setup_logger()


class SubdomainEnumerator:
    def __init__(self, domain: str, timeout: int = 10):
        self.domain = domain
        self.timeout = timeout
        self.subdomains = set()

    async def enumerate(self) -> List[str]:
        """Run all subdomain enumeration sources concurrently."""
        tasks = [
            self._crtsh(),
            self._hackertarget(),
            self._threatcrowd(),
            self._sublist3r(),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                self.subdomains.update(r)
        return sorted(list(self.subdomains))

    async def _crtsh(self) -> List[str]:
        """Certificate Transparency logs via crt.sh."""
        found = []
        url = f"https://crt.sh/?q=%.{self.domain}&output=json"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        for entry in data:
                            name = entry.get("name_value", "")
                            # Handle wildcard and multi-line entries
                            for sub in name.split("\n"):
                                sub = sub.strip().lstrip("*.")
                                if self.domain in sub and sub not in ["", self.domain]:
                                    found.append(sub.lower())
            logger.debug(f"    [crt.sh] {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"    [crt.sh] Error: {e}")
        return found

    async def _hackertarget(self) -> List[str]:
        """HackerTarget API for subdomain lookup."""
        found = []
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.splitlines():
                            parts = line.split(",")
                            if parts and self.domain in parts[0]:
                                found.append(parts[0].strip().lower())
            logger.debug(f"    [HackerTarget] {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"    [HackerTarget] Error: {e}")
        return found

    async def _threatcrowd(self) -> List[str]:
        """ThreatCrowd for passive subdomain enumeration."""
        found = []
        url = f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={self.domain}"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        for sub in data.get("subdomains", []):
                            if self.domain in sub:
                                found.append(sub.lower())
            logger.debug(f"    [ThreatCrowd] {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"    [ThreatCrowd] Error: {e}")
        return found

    async def _sublist3r(self) -> List[str]:
        """
        Run Sublist3r as a subprocess.
        Sublist3r must be installed: pip install sublist3r
        Falls back gracefully if not available.
        """
        found = []
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "sublist3r",
                "-d", self.domain,
                "-o", "/tmp/sublist3r_out.txt",
                "-n",  # no colour
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await asyncio.wait_for(proc.communicate(), timeout=120)

            import os
            if os.path.exists("/tmp/sublist3r_out.txt"):
                with open("/tmp/sublist3r_out.txt") as f:
                    for line in f:
                        sub = line.strip().lower()
                        if self.domain in sub:
                            found.append(sub)
                os.remove("/tmp/sublist3r_out.txt")
            logger.debug(f"    [Sublist3r] {len(found)} subdomains")
        except FileNotFoundError:
            logger.debug("    [Sublist3r] Not installed — skipping")
        except asyncio.TimeoutError:
            logger.debug("    [Sublist3r] Timed out")
        except Exception as e:
            logger.debug(f"    [Sublist3r] Error: {e}")
        return found

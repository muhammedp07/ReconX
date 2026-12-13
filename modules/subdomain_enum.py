"""
Subdomain Enumeration Module
Sources: Sublist3r, crt.sh (certificate transparency), DNSdumpster, HackerTarget
"""

import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
from typing import List

import aiohttp

from utils.http import make_connector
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
        max_attempts = 3
        last_error = None
        for attempt in range(1, max_attempts + 1):
            try:
                async with aiohttp.ClientSession(connector=make_connector()) as session:
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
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
                            return found
                        last_error = RuntimeError(f"HTTP {resp.status}")
                        logger.debug(f"    [crt.sh] Attempt {attempt}/{max_attempts} failed: HTTP {resp.status}")
            except Exception as e:
                last_error = e
                logger.debug(f"    [crt.sh] Attempt {attempt}/{max_attempts} error: {type(e).__name__}: {e}")
            if attempt < max_attempts:
                await asyncio.sleep(2 * attempt)
        if last_error is not None:
            logger.debug(f"    [crt.sh] Error: {type(last_error).__name__}: {last_error}")
        return found

    async def _hackertarget(self) -> List[str]:
        """HackerTarget API for subdomain lookup."""
        found = []
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            async with aiohttp.ClientSession(connector=make_connector()) as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.splitlines():
                            parts = line.split(",")
                            if parts and self.domain in parts[0]:
                                found.append(parts[0].strip().lower())
            logger.debug(f"    [HackerTarget] {len(found)} subdomains")
        except Exception as e:
            logger.debug(f"    [HackerTarget] Error: {type(e).__name__}: {e}")
        return found

    async def _sublist3r(self) -> List[str]:
        """
        Run Sublist3r as a subprocess.
        Sublist3r must be installed: pip install sublist3r
        Falls back gracefully if not available.
        """
        found = []
        out_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
                out_path = tmp.name

            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "sublist3r",
                "-d", self.domain,
                "-o", out_path,
                "-n",  # no colour
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await asyncio.wait_for(proc.communicate(), timeout=120)

            if os.path.exists(out_path):
                with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        sub = line.strip().lower()
                        if self.domain in sub:
                            found.append(sub)
            logger.debug(f"    [Sublist3r] {len(found)} subdomains")
        except FileNotFoundError:
            logger.debug("    [Sublist3r] Not installed — skipping")
        except asyncio.TimeoutError as e:
            logger.debug(f"    [Sublist3r] Timed out ({type(e).__name__}: {e})")
        except Exception as e:
            logger.debug(f"    [Sublist3r] Error: {type(e).__name__}: {e}")
        finally:
            if out_path and os.path.exists(out_path):
                os.remove(out_path)
        return found

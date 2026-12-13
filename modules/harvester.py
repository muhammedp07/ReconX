"""
theHarvester Module — Email + OSINT gathering
Wraps theHarvester CLI and parses structured output.
Install: pip install theHarvester
"""

import asyncio
import json
import os
import re
import sys
import tempfile
from typing import Dict, List

from utils.logger import setup_logger

logger = setup_logger()

# Sources to query — balance speed vs coverage
HARVESTER_SOURCES = [
    "hackertarget",
    "rapiddns",
    "certspotter",
    "otx",
    "duckduckgo",
    "yahoo",
]


class HarvesterModule:
    def __init__(self, domain: str, sources: List[str] = None, limit: int = 500):
        self.domain = domain
        self.sources = sources or HARVESTER_SOURCES
        self.limit = limit

    async def run(self) -> Dict:
        """Run theHarvester and parse results."""
        results = {
            "emails": [],
            "hosts": [],
            "ips": [],
            "urls": [],
            "interesting_urls": [],
            "linkedin_people": [],
        }

        # Create temp file for JSON output
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_file = tmp.name

        try:
            sources_str = ",".join(self.sources)
            cmd = [
                sys.executable, "-c",
                "import asyncio, aiohttp, aiohttp.connector as c; c.DefaultResolver = aiohttp.ThreadedResolver; from theHarvester.__main__ import entry_point; asyncio.run(entry_point())",
                "-d", self.domain,
                "-b", sources_str,
                "-l", str(self.limit),
                "-f", output_file.replace(".json", ""),  # theHarvester adds .json itself
            ]

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
            except asyncio.TimeoutError:
                proc.kill()
                logger.warning("    [theHarvester] Timed out after 180s")
                return results

            stderr_text = stderr.decode("utf-8", errors="ignore").strip()
            logger.debug(f"    [theHarvester] Return code: {proc.returncode}")
            logger.debug(f"    [theHarvester] Stderr: {stderr_text or '<empty>'}")

            # Parse JSON output
            json_path = output_file if output_file.endswith(".json") else output_file + ".json"
            data = None
            if os.path.exists(json_path) and os.path.getsize(json_path) > 0:
                try:
                    with open(json_path, "r", encoding="utf-8") as f:
                        content = f.read().strip()
                    if content:
                        data = json.loads(content)
                except (json.JSONDecodeError, OSError):
                    data = None

            if isinstance(data, dict):
                results["emails"] = self._clean_list(data.get("emails", []))
                results["hosts"] = self._clean_list(data.get("hosts", []))
                results["hosts"] = sorted({h.split(":")[0] for h in results["hosts"]})
                results["ips"] = self._clean_list(data.get("ips", []))
                results["urls"] = self._clean_list(data.get("urls", []))
                results["interesting_urls"] = self._clean_list(data.get("interesting_urls", []))
                results["linkedin_people"] = self._clean_list(data.get("linkedin_people", []))
            else:
                # Fallback: parse stdout manually
                results = self._parse_stdout(stdout.decode("utf-8", errors="ignore"))

            if os.path.exists(json_path):
                os.remove(json_path)

        except FileNotFoundError:
            logger.warning("    [theHarvester] Not found in PATH — running fallback OSINT")
            results = await self._fallback_osint()
        except Exception as e:
            logger.debug(f"    [theHarvester] Error: {e}")

        finally:
            if os.path.exists(output_file):
                os.remove(output_file)

        return results

    def _clean_list(self, items: list) -> List[str]:
        """Deduplicate and clean a list of strings."""
        return sorted(list(set(str(i).strip().lower() for i in items if i)))

    def _parse_stdout(self, output: str) -> Dict:
        """Fallback parser for raw theHarvester stdout."""
        results = {"emails": [], "hosts": [], "ips": [], "urls": [], "interesting_urls": [], "linkedin_people": []}

        # Email regex
        emails = re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", output)
        results["emails"] = list(set(e.lower() for e in emails))

        # Host/subdomain regex
        host_pattern = re.compile(rf"[a-zA-Z0-9\-\.]+\.{re.escape(self.domain)}", re.IGNORECASE)
        hosts = host_pattern.findall(output)
        results["hosts"] = list(set(h.lower() for h in hosts))

        # IP regex
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output)
        results["ips"] = list(set(ips))

        return results

    async def _fallback_osint(self) -> Dict:
        """
        Fallback OSINT when theHarvester isn't installed.
        Uses Hunter.io-style public APIs and regex scraping.
        """
        import aiohttp
        from utils.http import make_connector
        results = {"emails": [], "hosts": [], "ips": [], "urls": [], "interesting_urls": [], "linkedin_people": []}

        try:
            # Hunter.io public domain search (no key for limited results)
            url = f"https://api.hunter.io/v2/domain-search?domain={self.domain}&limit=10"
            async with aiohttp.ClientSession(connector=make_connector()) as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data.get("data", {}).get("emails", []):
                            results["emails"].append(entry.get("value", ""))
        except Exception:
            pass

        return results

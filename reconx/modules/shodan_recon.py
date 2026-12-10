"""
Shodan Recon Module
Queries Shodan API for exposed services, CVEs, banners, and geolocation.
Install: pip install shodan
"""

import asyncio
import socket
from typing import Dict, List

from utils.logger import setup_logger

logger = setup_logger()


class ShodanRecon:
    def __init__(self, domain: str, api_key: str):
        self.domain = domain
        self.api_key = api_key
        self._api = None

    def _get_api(self):
        if self._api is None:
            try:
                import shodan
                self._api = shodan.Shodan(self.api_key)
            except ImportError:
                raise RuntimeError("Shodan library not installed: pip install shodan")
        return self._api

    async def query(self) -> Dict:
        """Run Shodan recon: domain → IPs → host lookups."""
        return await asyncio.to_thread(self._query_sync)

    def _query_sync(self) -> Dict:
        results = {
            "ips": [],
            "ports": [],
            "services": [],
            "vulnerabilities": [],
            "banners": [],
            "hostnames": [],
            "geo": [],
            "raw_hosts": []
        }

        try:
            api = self._get_api()

            # Resolve domain to IPs
            ips = self._resolve_ips()
            results["ips"] = ips
            logger.debug(f"    [Shodan] Resolved IPs: {ips}")

            all_ports = set()
            all_vulns = set()

            for ip in ips:
                try:
                    host = api.host(ip)
                    results["raw_hosts"].append({
                        "ip": ip,
                        "org": host.get("org", ""),
                        "os": host.get("os", "Unknown"),
                        "country": host.get("country_name", ""),
                        "city": host.get("city", ""),
                        "isp": host.get("isp", ""),
                        "ports": [d["port"] for d in host.get("data", [])],
                        "hostnames": host.get("hostnames", []),
                        "last_update": host.get("last_update", ""),
                    })

                    # Collect ports
                    for service in host.get("data", []):
                        port = service.get("port")
                        transport = service.get("transport", "tcp")
                        product = service.get("product", "")
                        version = service.get("version", "")
                        banner = service.get("data", "")[:200]

                        if port:
                            all_ports.add(port)
                            results["services"].append({
                                "ip": ip,
                                "port": port,
                                "transport": transport,
                                "product": product,
                                "version": version,
                                "banner": banner.strip(),
                            })

                        # Collect CVEs/vulns
                        for vuln_id in service.get("vulns", {}).keys():
                            all_vulns.add(vuln_id)

                    results["hostnames"].extend(host.get("hostnames", []))

                    geo = {
                        "ip": ip,
                        "country": host.get("country_name", ""),
                        "city": host.get("city", ""),
                        "lat": host.get("latitude"),
                        "lon": host.get("longitude"),
                        "isp": host.get("isp", ""),
                        "org": host.get("org", ""),
                    }
                    results["geo"].append(geo)

                except Exception as e:
                    logger.debug(f"    [Shodan] Host lookup failed for {ip}: {e}")

            results["ports"] = sorted(list(all_ports))
            results["vulnerabilities"] = sorted(list(all_vulns))
            results["hostnames"] = sorted(list(set(results["hostnames"])))

            # Flag critical ports
            critical_ports = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
                              110: "POP3", 143: "IMAP", 445: "SMB", 1433: "MSSQL",
                              3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                              6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
            results["critical_services"] = {
                port: name for port, name in critical_ports.items()
                if port in all_ports
            }

            if results["vulnerabilities"]:
                logger.warning(f"    [Shodan] ⚠ CVEs found: {', '.join(results['vulnerabilities'][:5])}")

        except RuntimeError as e:
            logger.warning(f"    [Shodan] {e}")
        except Exception as e:
            logger.warning(f"    [Shodan] API error: {e}")

        return results

    def _resolve_ips(self) -> List[str]:
        """Resolve domain and common subdomains to IP addresses."""
        ips = set()
        targets = [self.domain, f"www.{self.domain}", f"mail.{self.domain}"]
        for target in targets:
            try:
                ip = socket.gethostbyname(target)
                ips.add(ip)
            except socket.gaierror:
                pass
        return sorted(list(ips))

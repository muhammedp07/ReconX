#!/usr/bin/env python3
"""
ReconX - Automated Reconnaissance Framework
Author: Muhammed Patel
"""

import sys
import asyncio

import argparse
import json
import os
from datetime import datetime
from pathlib import Path

from modules.subdomain_enum import SubdomainEnumerator
from modules.harvester import HarvesterModule
from modules.shodan_recon import ShodanRecon
from modules.tech_fingerprint import TechFingerprinter
from modules.dns_brute import DNSBruteForcer
from modules.http_probe import HTTPProbe
from report.generator import ReportGenerator
from utils.logger import setup_logger, print_banner

logger = setup_logger()


def parse_args():
    parser = argparse.ArgumentParser(
        description="ReconX - Automated Recon Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python recon.py -d example.com
  python recon.py -d example.com --shodan-key YOUR_KEY --passive-only
  python recon.py -d example.com --output-dir ./reports --wordlist custom.txt
        """
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain")
    parser.add_argument("--shodan-key", default=os.getenv("SHODAN_API_KEY"), help="Shodan API key (or set SHODAN_API_KEY env var)")
    parser.add_argument("--passive-only", action="store_true", help="Skip active recon (DNS brute, port scan)")
    parser.add_argument("--wordlist", default=None, help="Custom wordlist for DNS brute-forcing")
    parser.add_argument("--output-dir", default="./output", help="Output directory for reports")
    parser.add_argument("--format", choices=["html", "pdf", "json", "all"], default="all", help="Report format")
    parser.add_argument("--threads", type=int, default=50, help="Threads for DNS brute-forcing")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    return parser.parse_args()


async def run_recon(args):
    """Main recon orchestration pipeline."""
    print_banner()
    
    target = args.domain.lower().strip()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = Path(args.output_dir) / f"{target}_{timestamp}"
    output_dir.mkdir(parents=True, exist_ok=True)
    
    logger.info(f"[*] Target: {target}")
    logger.info(f"[*] Mode: {'Passive Only' if args.passive_only else 'Passive + Active'}")
    logger.info(f"[*] Output: {output_dir}")
    logger.info(f"[*] Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    results = {
        "target": target,
        "timestamp": timestamp,
        "scan_type": "passive" if args.passive_only else "passive+active",
        "subdomains": [],
        "emails": [],
        "hosts": [],
        "shodan": {},
        "technologies": {},
        "dns_records": {},
        "open_ports": [],
        "live_hosts": [],
        "metadata": {}
    }

    # ─── PHASE 1: Passive Recon ──────────────────────────────────────────────
    logger.info("=" * 60)
    logger.info("[PHASE 1] PASSIVE RECONNAISSANCE")
    logger.info("=" * 60)

    # Subdomain enumeration via Sublist3r + cert transparency
    logger.info("\n[+] Subdomain Enumeration (Sublist3r + crt.sh + DNSdumpster)")
    sub_enum = SubdomainEnumerator(target, timeout=args.timeout)
    subdomains = await sub_enum.enumerate()
    results["subdomains"].extend(subdomains)
    logger.info(f"    └─ Found {len(subdomains)} subdomains")

    # theHarvester for emails + OSINT
    logger.info("\n[+] OSINT Gathering (theHarvester)")
    harvester = HarvesterModule(target)
    harvester_data = await harvester.run()
    results["emails"].extend(harvester_data.get("emails", []))
    results["hosts"].extend(harvester_data.get("hosts", []))
    results["subdomains"].extend(h for h in harvester_data.get("hosts", []) if h.endswith(target))
    results["metadata"]["harvester"] = harvester_data
    logger.info(f"    └─ Emails: {len(results['emails'])} | Hosts: {len(results['hosts'])}")

    # Shodan lookup
    if args.shodan_key:
        logger.info("\n[+] Shodan Intelligence Gathering")
        shodan = ShodanRecon(target, args.shodan_key)
        shodan_data = await shodan.query()
        results["shodan"] = shodan_data
        results["open_ports"] = shodan_data.get("ports", [])
        logger.info(f"    └─ IPs found: {len(shodan_data.get('ips', []))} | Open ports: {shodan_data.get('ports', [])}")
    else:
        logger.warning("    [!] Shodan key not provided — skipping Shodan recon")

    # Technology fingerprinting
    logger.info("\n[+] Technology Fingerprinting (BuiltWith API + Wappalyzer-style)")
    fingerprinter = TechFingerprinter(target, timeout=args.timeout)
    tech_data = await fingerprinter.fingerprint()
    results["technologies"] = tech_data
    non_tech_keys = {"raw_headers", "meta_tags", "cookies", "js_files", "status_code", "final_url"}
    tech_count = sum(len(v) for k, v in tech_data.items() if k not in non_tech_keys)
    logger.info(f"    └─ Technologies detected: {tech_count}")

    # ─── PHASE 2: Active Recon ───────────────────────────────────────────────
    if not args.passive_only:
        logger.info("\n" + "=" * 60)
        logger.info("[PHASE 2] ACTIVE RECONNAISSANCE")
        logger.info("=" * 60)

        # DNS brute-forcing
        logger.info("\n[+] DNS Brute-Force Enumeration")
        brute = DNSBruteForcer(
            target,
            wordlist=args.wordlist,
            threads=args.threads,
            timeout=args.timeout
        )
        brute_results = await brute.run()
        new_subs = [s for s in brute_results if s not in results["subdomains"]]
        results["subdomains"].extend(new_subs)
        results["dns_records"] = brute.dns_records
        logger.info(f"    └─ New subdomains via brute-force: {len(new_subs)}")

    # Deduplicate
    results["subdomains"] = sorted(list(set(results["subdomains"])))
    results["emails"] = sorted(list(set(results["emails"])))

    # Live host probing
    if not args.passive_only:
        logger.info("\n[+] Live Host Probing")
        probe = HTTPProbe(results["subdomains"])
        results["live_hosts"] = await probe.probe()
        logger.info(f"    └─ Live hosts: {len(results['live_hosts'])} / {len(results['subdomains'])}")

    # ─── PHASE 3: Report Generation ─────────────────────────────────────────
    logger.info("\n" + "=" * 60)
    logger.info("[PHASE 3] GENERATING REPORTS")
    logger.info("=" * 60)

    # Save raw JSON
    json_path = output_dir / "recon_data.json"
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    logger.info(f"\n[+] Raw JSON saved: {json_path}")

    # Generate reports
    generator = ReportGenerator(results, output_dir)

    if args.format in ("html", "all"):
        html_path = await generator.generate_html()
        logger.info(f"[+] HTML Report: {html_path}")

    if args.format in ("pdf", "all"):
        pdf_path = await generator.generate_pdf()
        if pdf_path:
            logger.info(f"[+] PDF Report:  {pdf_path}")
        else:
            logger.warning("[!] PDF generation failed — wkhtmltopdf not installed?")

    # Summary
    logger.info("\n" + "=" * 60)
    logger.info("RECON COMPLETE — SUMMARY")
    logger.info("=" * 60)
    logger.info(f"  Target           : {target}")
    logger.info(f"  Subdomains       : {len(results['subdomains'])}")
    logger.info(f"  Emails           : {len(results['emails'])}")
    logger.info(f"  Technologies     : {tech_count}")
    logger.info(f"  Open Ports       : {results['open_ports']}")
    logger.info(f"  Shodan IPs       : {len(results['shodan'].get('ips', []))}")
    logger.info(f"  Output Directory : {output_dir}")
    logger.info("=" * 60)

    return results


def main():
    args = parse_args()
    try:
        asyncio.run(run_recon(args))
    except KeyboardInterrupt:
        logger.error("\n[!] Scan interrupted by user.")
        sys.exit(1)
    except Exception as e:
        logger.error(f"\n[!] Fatal error: {e}")
        raise


if __name__ == "__main__":
    main()

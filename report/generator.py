"""
Report Generator — HTML + PDF output
Uses Jinja2 for HTML templating, wkhtmltopdf for PDF conversion.
"""

import asyncio
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from utils.logger import setup_logger

logger = setup_logger()

TEMPLATE_DIR = Path(__file__).parent / "templates"


def count_techs(tech_dict: dict) -> int:
    """Jinja2 filter: count total detected technologies."""
    display_cats = ["CMS", "Web Servers", "Frameworks", "CDN", "Analytics", "JavaScript Libraries", "Security Headers"]
    return sum(len(tech_dict.get(cat, [])) for cat in display_cats)


class ReportGenerator:
    def __init__(self, data: Dict, output_dir: Path):
        self.data = data
        self.output_dir = Path(output_dir)
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        self.env.filters["count_techs"] = count_techs

    def _build_context(self) -> Dict:
        ts = self.data.get("timestamp", "")
        try:
            dt = datetime.strptime(ts, "%Y%m%d_%H%M%S")
            formatted_ts = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            formatted_ts = ts

        return {
            "target": self.data.get("target", ""),
            "timestamp": formatted_ts,
            "scan_type": self.data.get("scan_type", "passive+active"),
            "subdomains": self.data.get("subdomains", []),
            "live_hosts": self.data.get("live_hosts", []),
            "emails": self.data.get("emails", []),
            "shodan": self.data.get("shodan", {}),
            "technologies": self.data.get("technologies", {}),
            "dns_records": self.data.get("dns_records", {}),
            "open_ports": self.data.get("open_ports", []),
            "metadata": self.data.get("metadata", {}),
        }

    async def generate_html(self) -> Path:
        """Render the HTML report."""
        template = self.env.get_template("report.html")
        context = self._build_context()
        html_content = template.render(**context)

        out_path = self.output_dir / "recon_report.html"
        out_path.write_text(html_content, encoding="utf-8")
        return out_path

    async def generate_pdf(self) -> Optional[Path]:
        """
        Convert HTML report to PDF using wkhtmltopdf.
        Install: apt install wkhtmltopdf  OR  brew install wkhtmltopdf
        """
        html_path = self.output_dir / "recon_report.html"
        pdf_path = self.output_dir / "recon_report.pdf"

        if not html_path.exists():
            await self.generate_html()

        try:
            cmd = [
                "wkhtmltopdf",
                "--page-size", "A4",
                "--orientation", "Landscape",
                "--margin-top", "10mm",
                "--margin-bottom", "10mm",
                "--margin-left", "10mm",
                "--margin-right", "10mm",
                "--no-background",
                "--enable-local-file-access",
                "--quiet",
                str(html_path),
                str(pdf_path),
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)

            if proc.returncode == 0 and pdf_path.exists():
                return pdf_path
            else:
                logger.debug(f"    [PDF] wkhtmltopdf error: {stderr.decode()}")
                return None
        except FileNotFoundError:
            logger.debug("    [PDF] wkhtmltopdf not installed")
            return None
        except asyncio.TimeoutError:
            logger.debug("    [PDF] wkhtmltopdf timed out")
            return None

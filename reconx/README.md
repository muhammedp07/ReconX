# ReconX 🔍

**Automated Reconnaissance Framework** — passive + active recon on a target domain, generating structured HTML/PDF reports.

Built by [Muhammed Patel](https://linkedin.com/in/muhammedpatel007) · github.com/muhammedp07

---

## Features

| Module | Tool | Method |
|---|---|---|
| Subdomain Enumeration | Sublist3r + crt.sh + HackerTarget + ThreatCrowd | Passive OSINT |
| DNS Brute-Force | Custom async resolver | Active |
| Email/OSINT | theHarvester (Google, Bing, LinkedIn, etc.) | Passive |
| Exposed Services | Shodan API | Passive |
| Tech Fingerprinting | Wappalyzer-style signatures | Passive |
| Reporting | Jinja2 HTML + wkhtmltopdf PDF | — |

---

## Install

```bash
git clone https://github.com/muhammedp07/reconx
cd reconx
pip install -r requirements.txt

# For PDF output
sudo apt install wkhtmltopdf        # Kali/Ubuntu
# brew install wkhtmltopdf          # macOS

# Set Shodan API key
export SHODAN_API_KEY="your_key_here"
```

---

## Usage

```bash
# Full passive + active recon
python recon.py -d example.com

# Passive only (no DNS brute-force)
python recon.py -d example.com --passive-only

# With Shodan + custom wordlist
python recon.py -d example.com --shodan-key YOUR_KEY --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# HTML only, custom output dir
python recon.py -d example.com --format html --output-dir ./reports
```

---

## Output Structure

```
output/
└── example.com_20241201_143022/
    ├── recon_data.json      # Raw structured data
    ├── recon_report.html    # Visual HTML report
    └── recon_report.pdf     # PDF version
```

---

## Project Structure

```
reconx/
├── recon.py                  # Main orchestrator
├── modules/
│   ├── subdomain_enum.py     # crt.sh, HackerTarget, Sublist3r
│   ├── dns_brute.py          # Async DNS brute-forcing
│   ├── harvester.py          # theHarvester wrapper
│   ├── shodan_recon.py       # Shodan API client
│   └── tech_fingerprint.py  # Wappalyzer-style fingerprinting
├── report/
│   ├── generator.py          # HTML/PDF report builder
│   └── templates/
│       └── report.html       # Jinja2 template
├── utils/
│   └── logger.py             # Colored logging + banner
└── requirements.txt
```

---

## ⚠ Legal Disclaimer

> This tool is intended for **authorized penetration testing and security research only**.  
> Unauthorized use against systems you do not own or have explicit written permission to test is **illegal**.  
> The author assumes no liability for misuse.

---

## Roadmap

- [ ] Wayback Machine URL enumeration
- [ ] Screenshots via Playwright/Aquatone
- [ ] Network graph visualization of subdomains
- [ ] Nuclei template integration for quick vuln scan
- [ ] Slack/Discord webhook notifications
- [ ] Docker container packaging

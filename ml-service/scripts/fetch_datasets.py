"""Download and record provenance for real public cybersecurity datasets."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import urllib.request

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"
PROC_DIR = BASE_DIR / "datasets"

SOURCES = [
    {
        "id": "opendns_top_domains",
        "filename": "opendns_top_domains.txt",
        "url": "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt",
        "provider": "Cisco OpenDNS Public Domain Lists",
        "license": "Public GitHub repository (opendns/public-domain-lists)",
        "purpose": "Benign high-reputation domains for indicator classification and baseline anomaly modeling",
    },
    {
        "id": "opendns_random_domains",
        "filename": "opendns_random_domains.txt",
        "url": "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-random-domains.txt",
        "provider": "Cisco OpenDNS Public Domain Lists",
        "license": "Public GitHub repository (opendns/public-domain-lists)",
        "purpose": "Benign long-tail domains to prevent popularity bias in indicator classification",
    },
    {
        "id": "openphish_feed",
        "filename": "openphish_feed.txt",
        "url": "https://openphish.com/feed.txt",
        "provider": "OpenPhish",
        "license": "OpenPhish Community Feed (non-commercial / research & defense)",
        "purpose": "Live verified phishing URLs",
    },
    {
        "id": "phishstats_recent",
        "filename": "phishstats_recent.json",
        "url": "https://phishstats.info:2096/api/phishing?_sort=-id&_size=200",
        "provider": "PhishStats",
        "license": "PhishStats Public API",
        "purpose": "Verified phishing URLs with timestamps, scores, and country codes",
    },
    {
        "id": "digitalside_urls",
        "filename": "digitalside_urls.txt",
        "url": "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latesturls.txt",
        "provider": "OSINT.DigitalSide.IT (GitHub mirror)",
        "license": "OSINT DigitalSide Threat-Intel (CC0 / Open Threat Intel)",
        "purpose": "Malware distribution URLs",
    },
    {
        "id": "digitalside_domains",
        "filename": "digitalside_domains.txt",
        "url": "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt",
        "provider": "OSINT.DigitalSide.IT (GitHub mirror)",
        "license": "OSINT DigitalSide Threat-Intel (CC0 / Open Threat Intel)",
        "purpose": "Malware distribution domains",
    },
    {
        "id": "ipsum_ips",
        "filename": "ipsum_level3_ips.txt",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        "provider": "stamparm/ipsum",
        "license": "Unlicense / Open Source Threat Intel",
        "purpose": "Malicious IP indicators confirmed across >=3 blacklists",
    },
    {
        "id": "feodo_tracker",
        "filename": "feodo_tracker.json",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "provider": "abuse.ch Feodo Tracker",
        "license": "CC0 / Public Domain (abuse.ch)",
        "purpose": "Botnet C2 IP addresses, ports, hostnames, malware families, and timestamps",
    },
    {
        "id": "emergingthreats_ips",
        "filename": "emergingthreats_ips.txt",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "provider": "Proofpoint Emerging Threats",
        "license": "Emerging Threats Open Blockrules",
        "purpose": "Compromised / botnet-associated IP indicators",
    },
    {
        "id": "cisa_kev",
        "filename": "cisa_kev.json",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "provider": "CISA (Cybersecurity and Infrastructure Security Agency)",
        "license": "US Government Public Domain",
        "purpose": "Historical KEV disclosures (2021-present) for time-series forecasting & exploitation ground truth",
    },
    {
        "id": "nvd_cves_recent",
        "filename": "nvd_cves_recent.json",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=500",
        "provider": "NIST National Vulnerability Database (NVD)",
        "license": "US Government Public Domain",
        "purpose": "CVE CVSS v3.x/v2.0 vectors and descriptions for vulnerability risk prioritization",
    },
]


def fetch_all() -> dict:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    provenance = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "sources": [],
    }

    for src in SOURCES:
        out_path = RAW_DIR / src["filename"]
        req = urllib.request.Request(src["url"], headers={"User-Agent": "CyberShield-ML/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = resp.read()
            out_path.write_bytes(payload)
            entry = {
                **src,
                "status": "downloaded",
                "bytes": len(payload),
                "local_path": str(out_path.relative_to(BASE_DIR)),
            }
            print(f"[OK] {src['id']}: {len(payload)} bytes")
        except Exception as exc:
            entry = {
                **src,
                "status": "error",
                "error": str(exc),
            }
            print(f"[ERR] {src['id']}: {exc}")
        provenance["sources"].append(entry)

    prov_json = PROC_DIR / "PROVENANCE.json"
    prov_json.write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    return provenance


if __name__ == "__main__":
    fetch_all()

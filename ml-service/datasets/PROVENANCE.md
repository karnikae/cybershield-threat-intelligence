# CyberShield ML Datasets Provenance & Licensing

All datasets used to train the CyberShield ML service (`ml-service`) are fetched from genuine public cybersecurity feeds and open domain/vulnerability repositories by `scripts/fetch_datasets.py`. **No synthetic, random, or fabricated training samples are used.**

Manifest timestamp (last verified download): See `datasets/PROVENANCE.json` (`fetched_at`).

## Dataset Inventory

| ID | Provider | Source URL | License / Terms | Purpose in CyberShield |
|---|---|---|---|---|
| `opendns_top_domains` | Cisco OpenDNS Public Domain Lists | `https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt` | Public GitHub repository (`opendns/public-domain-lists`) | Benign high-reputation baseline domains (Model 1 & Model 3) |
| `opendns_random_domains` | Cisco OpenDNS Public Domain Lists | `https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-random-domains.txt` | Public GitHub repository (`opendns/public-domain-lists`) | Benign long-tail domains to reduce popularity bias (Model 1 & Model 3) |
| `openphish_feed` | OpenPhish | `https://openphish.com/feed.txt` | OpenPhish Community Feed (non-commercial / research & defense) | Verified phishing URLs (Model 1, Model 2, Model 3 validation) |
| `phishstats_recent` | PhishStats | `https://phishstats.info:2096/api/phishing?_sort=-id&_size=200` | PhishStats Public API | Recent phishing URLs & metadata (Model 1, Model 2) |
| `digitalside_urls` | OSINT.DigitalSide.IT (GitHub mirror) | `https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latesturls.txt` | OSINT DigitalSide Threat-Intel (CC0 / Open Threat Intel) | Malware distribution URLs (Model 1, Model 2, Model 3 validation) |
| `digitalside_domains` | OSINT.DigitalSide.IT (GitHub mirror) | `https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt` | OSINT DigitalSide Threat-Intel (CC0 / Open Threat Intel) | Malware distribution domains (Model 1, Model 2, Model 3 validation) |
| `ipsum_ips` | stamparm/ipsum | `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt` | Unlicense / Open Source Threat Intel | Malicious IPs confirmed across >=3 blacklists (stored in raw corpus) |
| `feodo_tracker` | abuse.ch Feodo Tracker | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` | CC0 / Public Domain (`abuse.ch`) | Active botnet C2 IP addresses (Model 2) |
| `emergingthreats_ips` | Proofpoint Emerging Threats | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | Emerging Threats Open Blockrules | Compromised / botnet-associated IP indicators (Model 2) |
| `cisa_kev` | CISA | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | US Government Public Domain | Historical KEV disclosures for weekly cadence forecasting (Model 4) & KEV enrichment |
| `nvd_cves_recent` | NIST National Vulnerability Database | `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=500` | US Government Public Domain | CVE descriptions & CVSS pre-impact vector fields (Model 5) |

## Leakage Controls & Honest Scope Caveats

1. **Model 1 (`indicator_binary_xgb`)**: Because OpenDNS supplies domains without URL paths, URL-path features (`has_path`, `path_length`, `url_length`, etc.) and raw IP literals are excluded from Model 1 so it does not learn trivial dataset-schema shortcuts. Unique hosts are deduplicated across train/test splits.
2. **Model 2 (`threat_family_xgb`)**: Even with `is_ip_literal` and `has_path` removed, the three public feeds differ systematically in indicator structure (`phishing` feeds contain domain URLs, `malware` URL feeds are largely IP-hosted paths, and `botnet` blocklists contain bare IPs). Held-out metrics reflect discrimination across those real-world feed formats rather than identically formatted URLs.
3. **Model 3 (`anomaly_iforest`)**: Fit exclusively on benign OpenDNS domains (`y=0`) and evaluated against held-out benign domains plus out-of-sample malicious domains.
4. **Model 4 (`kev_weekly_volume_forecaster`)**: Evaluated strictly chronologically (`80%` past weeks train, `20%` most recent weeks test, no shuffling) against a naive `lag_1` persistence baseline. It forecasts weekly CISA KEV catalog disclosure volume, not zero-day attack dates.
5. **Model 5 (`vulnerability_priority_xgb`)**: Excludes numeric `baseScore`, `exploitabilityScore`, `impactScore`, and `C/I/A` outcome labels from input features so the classifier predicts `High/Critical` priority strictly from pre-impact vector attributes (`AV`, `AC`, `PR`, `UI`, `S`) and CVE description TF-IDF terms.

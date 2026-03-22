# Threat Intelligence Aggregator

> A unified threat intelligence platform that aggregates reputation data for IPs, domains, and file hashes from multiple sources — AbuseIPDB, VirusTotal, Shodan, and AlienVault OTX — into a single verdict with actionable SOC recommendations.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-2.3+-green?style=flat-square&logo=flask)
![Sources](https://img.shields.io/badge/Intel_Sources-4-orange?style=flat-square)
![SQLite](https://img.shields.io/badge/Cache-SQLite_WAL-yellow?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Intelligence Sources](#intelligence-sources)
- [Scoring System](#scoring-system)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Setup & Installation](#setup--installation)
- [Usage](#usage)
- [API Reference](#api-reference)
- [Live Test Results](#live-test-results)
- [Future Roadmap](#future-roadmap)

---

## Overview

SOC analysts spend significant time pivoting across multiple threat intelligence platforms — checking an IP on AbuseIPDB, then VirusTotal, then Shodan, then OTX. This tool consolidates that workflow into a single query that returns a unified verdict, threat score, and SOC-ready recommendations.

**What makes this different from just using VirusTotal:**
- Aggregates 4 independent sources into a single weighted score
- Supports IP, domain, and file hash investigation in one interface
- SQLite cache with 24-hour TTL prevents burning API rate limits
- Graceful degradation — tool still works if some API keys aren't configured
- Structured recommendations aligned with SOC incident response workflow

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    frontend/index.html                      │
│     User enters IP / domain / hash → POST /api/investigate  │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                     backend/app.py                          │
│   Flask REST API — auto-detects query type (IP/domain/hash) │
│   Security headers: CSP, X-Frame-Options, X-XSS-Protection  │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                  backend/aggregator.py                      │
│   ThreatIntelAggregator                                     │
│   ├── Check cache first (SQLite, 24h TTL)                   │
│   ├── Query each available source in parallel               │
│   ├── Calculate unified threat score (0-100)                │
│   └── Build summary + verdict                               │
└──────┬──────────────┬──────────────┬────────────────────────┘
       │              │              │
       ▼              ▼              ▼
┌──────────┐  ┌───────────┐  ┌────────────────┐  ┌──────────┐
│AbuseIPDB │  │VirusTotal │  │AlienVault OTX  │  │  Shodan  │
│ sources/ │  │ sources/  │  │   sources/     │  │ sources/ │
│Max +40   │  │ Max +30   │  │   Max +20      │  │ Max +10  │
└──────────┘  └───────────┘  └────────────────┘  └──────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│                   backend/reporter.py                       │
│   ThreatReporter                                            │
│   ├── Unified report with report_id (UUID)                  │
│   ├── risk_level (CRITICAL/HIGH/MEDIUM/LOW/CLEAN)           │
│   ├── IOCs extracted                                        │
│   └── SOC recommendations based on verdict                 │
└─────────────────────────────────────────────────────────────┘
```

---

## Screenshots
![Dashboard Overview](screenshots/1.png)
![Investigation Result](screenshots/2.png)
![Source Details](screenshots/3.png)
![Mobile View](screenshots/4.png)

## Features

- **Multi-source aggregation** — queries up to 4 threat intelligence sources per investigation
- **Auto-detection** — automatically identifies whether input is an IP, domain, or file hash
- **Weighted scoring** — each source contributes differently to the final 0-100 threat score
- **24-hour SQLite cache** — avoids burning API rate limits on repeated queries (WAL mode)
- **Graceful degradation** — tool functions with any combination of configured API keys
- **Structured recommendations** — 5 actionable SOC steps for MALICIOUS verdicts, 4 for SUSPICIOUS
- **Raw JSON toggle** — analysts can inspect full API response data
- **Report UUID** — every investigation gets a unique report ID for tracking

---

## Intelligence Sources

| Source | Supports | Weight | Free Tier |
|--------|---------|--------|-----------|
| **AbuseIPDB** | IP | +40 points | 1,000 req/day |
| **VirusTotal** | IP, Domain, Hash | +30 points | 4 req/minute |
| **AlienVault OTX** | IP, Domain, Hash | +20 points | Unlimited |
| **Shodan** | IP | +10 points | Limited (membership required for full data) |

**Getting free API keys:**
- AbuseIPDB: [abuseipdb.com/api](https://www.abuseipdb.com/api)
- VirusTotal: [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
- AlienVault OTX: [otx.alienvault.com](https://otx.alienvault.com)
- Shodan: [account.shodan.io](https://account.shodan.io)

---

## Scoring System

```
Threat Score (0-100):
  + 40 points → AbuseIPDB confidence score > 50%
  + 30 points → VirusTotal malicious votes > 3 (IP/domain) or > 5 (hash)
  + 20 points → AlienVault OTX pulse count > 0
  + 10 points → Shodan reports known CVEs / tagged as malicious

Verdict mapping:
  Score ≥ 70  →  MALICIOUS  (red)
  Score ≥ 40  →  SUSPICIOUS (amber)
  Score ≥ 10  →  LOW RISK   (yellow)
  Score = 0   →  CLEAN      (green)

Risk Level (from reporter):
  Score ≥ 90  →  CRITICAL
  Score ≥ 70  →  HIGH
  Score ≥ 40  →  MEDIUM
  Score ≥ 10  →  LOW
  Score = 0   →  CLEAN
```

---

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| Backend | Python 3.8+, Flask 2.3+ | REST API, request routing |
| Cache | SQLite with WAL mode | 24-hour result caching |
| HTTP | requests library | API client calls with timeout |
| Config | python-dotenv | Environment variable loading |
| Frontend | HTML5, CSS3, Vanilla JS | Single-page dashboard |
| Security | Flask-CORS, CSP headers | Cross-origin and XSS protection |

---

## Project Structure

```
threat-intel-aggregator/
├── backend/
│   ├── app.py                  # Flask application, API routes, security headers
│   ├── aggregator.py           # Core aggregation engine, scoring, verdict logic
│   ├── cache.py                # SQLite cache manager (WAL mode, TTL management)
│   ├── reporter.py             # Report generation, recommendations, IOC extraction
│   ├── sources/
│   │   ├── abuseipdb.py        # AbuseIPDB API v2 client
│   │   ├── virustotal.py       # VirusTotal API v3 client (IP, domain, hash)
│   │   ├── shodan.py           # Shodan API client
│   │   └── alienvault.py       # AlienVault OTX API client (IP, domain, hash)
│   └── requirements.txt
├── frontend/
│   └── index.html              # Single-page dashboard (CSS + JS embedded)
├── .gitignore
└── README.md
```

---

## Setup & Installation

### Prerequisites
- Python 3.8+
- API keys for at least one source (tool works with partial configuration)

### 1. Clone the repository

```bash
git clone https://github.com/Lohith115/threat-intel-aggregator.git
cd threat-intel-aggregator
```

### 2. Create virtual environment

```bash
python3 -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows
```

### 3. Install dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 4. Configure API keys

Create a `.env` file in the `backend/` directory:

```env
ABUSEIPDB_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
ALIENVAULT_API_KEY=your_key_here
FLASK_DEBUG=False
PORT=5000
```

The tool works with any combination of keys. Sources without keys are skipped gracefully and shown as "not configured" in the UI.

### 5. Start the server

```bash
cd backend
python app.py
```

Dashboard available at: `http://localhost:5000`

---

## Usage

### Investigating an IP Address

Enter any IPv4 address. All 4 sources are queried:
```
8.8.8.8          → CLEAN (Google DNS, 0 abuse reports)
91.240.118.172   → SUSPICIOUS (11 VT detections, 50 OTX pulses)
```

### Investigating a Domain

Enter a domain name. VirusTotal and AlienVault OTX are queried:
```
wellsfargo-secure-login.com  → SUSPICIOUS (7 VT detections — phishing domain)
google.com                   → CLEAN
```

### Investigating a File Hash

Enter an MD5, SHA1, or SHA256 hash. VirusTotal and AlienVault OTX are queried:
```
EICAR test hash  → MALICIOUS (61/76 VT detections, threat: virus.eicar/test)
```

### Query Type Auto-Detection

The tool automatically detects input type:
```
Pattern: 4 octets (x.x.x.x)           → IP address
Pattern: 32/40/64 hex characters       → MD5/SHA1/SHA256 hash
Everything else                         → Domain
```

---

## API Reference

### POST `/api/investigate`

```json
// Request
{
  "query": "8.8.8.8",
  "type": "ip"       // optional — auto-detected if omitted
}

// Response
{
  "report_id": "550e8400-e29b-41d4-a716-446655440000",
  "generated_at": "2026-03-22T14:23:01",
  "query": "8.8.8.8",
  "type": "ip",
  "verdict": "CLEAN",
  "threat_score": 0,
  "risk_level": "CLEAN",
  "summary": "IP 8.8.8.8: CLEAN — AbuseIPDB 0% confidence, VirusTotal 1/94 engines, 0 OTX pulses",
  "source_details": { ... },
  "recommendations": ["No immediate action required", ...],
  "iocs": { "ips": ["8.8.8.8"], "domains": [], "hashes": [] }
}
```

### GET `/api/investigate/{type}/{value}`

```
GET /api/investigate/ip/8.8.8.8
GET /api/investigate/domain/malware.com
GET /api/investigate/hash/abc123...
```

### GET `/api/health`

```json
{
  "status": "ok",
  "sources_configured": ["abuseipdb", "virustotal", "alienvault"]
}
```

### GET `/api/sources`

Returns configuration status and base URL for each source.

### GET `/api/cache/stats`

```json
{"total_entries": 42, "expired": 3}
```

### DELETE `/api/cache/clear`

Removes expired cache entries. Returns count cleared.

---

## Live Test Results

Results from live testing with real API keys:

| Query | Type | Verdict | Score | Key Finding |
|-------|------|---------|-------|-------------|
| `8.8.8.8` | IP | CLEAN | 0 | Google LLC, 0 abuse reports, VT reputation 527 |
| `91.240.118.172` | IP | SUSPICIOUS | 50 | VT 11/94 detections, 50 OTX pulses |
| `wellsfargo-secure-login.com` | Domain | SUSPICIOUS | 50 | VT 7/94 detections — phishing domain |
| `EICAR test hash` | Hash | MALICIOUS | 100 | VT 61/76 detections, threat: virus.eicar/test |

---

## Future Roadmap

- [ ] Bulk investigation — submit list of IPs/domains via CSV
- [ ] Historical tracking — store all past investigations in database
- [ ] Shodan CVE enrichment — show specific CVEs for vulnerable IPs
- [ ] Export to PDF/CSV — downloadable investigation reports
- [ ] Webhook integration — send MALICIOUS verdicts to Slack/SIEM
- [ ] GreyNoise integration — identify internet background noise vs targeted attacks
- [ ] MISP export — export IOCs in MISP-compatible format

---

## Author

**T Lohith** — M.Tech Networks & Cybersecurity, Amity University Gurugram

Specializing in OT/ICS security and Blue Team operations. This project is part of a cybersecurity portfolio targeting SOC Analyst and Security Engineer roles.

- GitHub: [github.com/Lohith115](https://github.com/Lohith115)
- LinkedIn: [linkedin.com/in/its-lohith-944909318](https://linkedin.com/in/its-lohith-944909318)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

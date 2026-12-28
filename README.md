# SylAIR Recon

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB)

**Automated Intelligence Reconnaissance (AIR) Tool** — a multi-threaded vulnerability reconnaissance utility for authorized security research and penetration testing. Combines `nmap` service/version detection, NIST NVD CVE enumeration, ExploitDB/GitHub/Medium PoC lookups, and optional Gemini AI summaries into Markdown and JSON reports.

> **Responsible Use Notice:** Only scan targets you own or have explicit written authorization to test.

## Features

- **Service & Version Detection**: Runs `nmap -sV` to enumerate open ports and detected services.
- **Live CVE Enumeration**: Queries the NIST NVD 2.0 API (supports `NVD_API_KEY` for higher rate limits).
- **PoC & Reference Discovery**: Searches ExploitDB and generates targeted GitHub PoC and Medium research links.
- **AI Vulnerability Summaries**: Optional Gemini API integration for structured CVE and mitigation summaries.
- **Multi-Threaded Execution**: Processes up to 8 detected services concurrently.
- **Structured Reports**: Saves timestamped `report.md` and `report.json` outputs per scan.

## Prerequisites

- **Python 3.8+**
- **Nmap** installed and available on your `PATH`:
  ```bash
  sudo apt install nmap   # Debian/Ubuntu
  ```

## Installation

```bash
git clone https://github.com/MahediIslamNadim/sylair-recon.git
cd sylair-recon

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Configuration

Copy `.env.example` to `.env` and add your API keys (never commit `.env` or hardcode keys in source files):

```bash
cp .env.example .env
```

```env
GEMINI_API_KEY=your_gemini_api_key_here
NVD_API_KEY=your_nvd_api_key_here
```

Both keys are optional:
- Without `NVD_API_KEY`, NVD queries still run under public rate limits.
- Without `GEMINI_API_KEY`, AI summaries are cleanly skipped while all other recon modules run normally.

## Usage

```bash
python3 Sylair_Recon.py
```

Enter an authorized target IP or domain when prompted. Results are written to a timestamped folder (`sylair_recon_<target>_<timestamp>/`) containing:
- `report.md` — human-readable Markdown report
- `report.json` — structured JSON output

## Author & License

Created by **Mahedi Islam Nadim**. Licensed under the MIT License — see [LICENSE](LICENSE) for details.

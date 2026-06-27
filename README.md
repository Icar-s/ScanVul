# VulnScanner

VulnScanner is a simple web application for running network scans with Nmap, structuring the results, and displaying a dashboard with open ports, detected services, and possible CVEs.

## Requirements

- Python 3.10+
- Nmap installed and available on PATH

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the app

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open your browser at http://127.0.0.1:8000 to use the dashboard.

## How to use

1. Enter a target as an IP, CIDR network, or hostname.
2. Optionally provide specific ports.
3. The results will be shown in the dashboard and can be exported as a PDF.

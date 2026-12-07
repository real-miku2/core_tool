# 🟢 HUD TOOLKIT
<p align="center">
<strong>Network Diagnostics, OSINT & Text Utilities HUD</strong>
</p>
<p align="center">
<img src="[https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)" />
<img src="[https://img.shields.io/badge/Interface-Pygame-brightgreen](https://img.shields.io/badge/Interface-Pygame-brightgreen)" />
<img src="[https://img.shields.io/badge/Platform-Cross--Platform-lightgrey](https://img.shields.io/badge/Platform-Cross--Platform-lightgrey)" />
<img src="[https://img.shields.io/badge/Credits-Elliot%20Alderson-success](https://img.shields.io/badge/Credits-Elliot%20Alderson-success)" />
</p>
## Overview
**HUD TOOLKIT** is a Python + Pygame dashboard featuring a green falling-number boot screen, an optional login screen, and interactive panels for network checks, OSINT lookups, and text utilities.
It is designed around keyboard navigation, multithreaded tool execution, theme/language customization, and optional API key integration.
## Features
### 🌐 NETWORK TOOLS
 * **Network Scan** – Probe common TCP ports across subnet hosts.
 * **Device Discovery** – Inspect ARP entries and run mDNS / SSDP discovery.
 * **Traffic Analysis** – Capture and summarize packets using Scapy.
 * **Stress Testing** – Run a bounded HTTP request rate check.
 * **TCP Banner / Client** – Connect to a host:port target and inspect response data.
 * **Local Network Info** – Display hostname, OS details, and interface addresses.
 * **TCP Latency Probe** – Measure single-connection TCP handshake latency.
 * **Traceroute** – Trace route hops to a target host.
 * **Gateway Discovery** – Inspect the system's default gateway.
 * **Public IP Lookup** – Retrieve public egress IP and network metadata.
 * **DNS Record Lookup** – Resolve A, AAAA, MX, NS, and TXT records.
 * **HTTP Reachability** – Check HTTP status, final URL, and response time.
 * **TCP Port Check** – Check reachability of a single TCP port.
### 🔎 OSINT TOOLS
 * **Domain / DNS / Web Infrastructure** – Inspect DNS records and HTTP security headers.
 * **People / Username / Social** – Check public profile URL reachability across platforms.
 * **Discord Lookup by ID** – Decode creation timestamp and metadata from a Discord snowflake ID.
 * **Credentials & Breaches** – Check Have I Been Pwned breach data and compute Gravatar MD5.
 * **VirusTotal** – Query URL, domain, or IP reputation.
 * **Abstract Email** – Validate email deliverability and format attributes.
 * **AbuseIPDB** – Check IP reputation and report counts.
 * **URLScan** – Submit a URL for public scan analysis.
 * **NumVerify** – Validate phone numbers and inspect carrier/location metadata.
 * **HTTP Security Headers** – Audit common browser security headers.
 * **RDAP Domain Lookup** – View domain registration events, nameservers, and status.
 * **SPF / DMARC Audit** – Inspect v=spf1 and v=dmarc1 TXT records.
 * **DNSSEC Check** – Inspect DNSKEY and DS records.
 * **TLS Certificate Inspector** – View TLS version, cipher, validity dates, and SANs.
 * **Certificate Transparency** – Search crt.sh for historical certificate SAN names.
### 🛠️ UTILITIES
 * Base64 Encode / Decode
 * Base32 Encode / Decode
 * Hex Encode / Decode
 * URL Encode / Decode
 * MD5 Hash
 * SHA256 Hash
 * ROT13
 * Reverse String
 * Password Strength Checker
 * Character / Word / Line Counter
## Interface
 * Green numbers-only falling rain intro with skip support.
 * Optional login screen (Gmail first, then Username, saved to session.json, with a **Skip** option).
 * Interactive HUD with **Network**, **OSINT**, and **Utilities** sections.
 * Settings menu with multiple themes (including animated rainbow), 6 UI languages, and credits.
 * Background threading for network and OSINT operations.
## Requirements
 * Python 3.x
 * pygame
 * dnspython (for DNS, SPF/DMARC, and DNSSEC lookups)
 * Optional: scapy (for packet capture in Traffic Analysis)
### Setup & Virtual Environment
```bash
python3 -m venv env
source env/bin/activate
pip install pygame dnspython

```
Optional packet capture dependency:
```bash
pip install scapy

```
## Installation & Running
Clone your repository and enter the folder:
```bash
git clone <your-repository-url>
cd <your-repository-folder>

```
Install dependencies:
```bash
pip install pygame dnspython

```
Run the script:
```bash
python3 core_tool.py

```
## API Configuration
API keys can be provided via api_keys.json (in the same directory as core_tool.py) or via environment variables (environment variables take priority if both are set):
| Service | api_keys.json key | Environment variable(s) |
|---|---|---|
| VirusTotal | virustotal | VT_API_KEY or VIRUSTOTAL_API_KEY |
| Abstract Email | abstract_email | ABSTRACT_EMAIL_API_KEY or ABSTRACT_API_KEY |
| AbuseIPDB | abuseipdb | ABUSEIPDB_API_KEY |
| URLScan | urlscan | URLSCAN_API_KEY |
| NumVerify | numverify | NUMVERIFY_API_KEY |
| Have I Been Pwned | hibp | HIBP_API_KEY |
Example api_keys.json:
```json
{
  "virustotal": "",
  "abstract_email": "",
  "abuseipdb": "",
  "urlscan": "",
  "numverify": "",
  "hibp": ""
}

```
**Important:** Add api_keys.json and session.json to .gitignore so you never commit personal data or API keys to GitHub.
## Controls
| Key / Input | Action |
|---|---|
| ↑ / ↓ | Move selection or scroll results |
| ← / → | Cycle values in Settings |
| TAB | Switch HUD panels or move across input fields |
| ENTER | Select, submit, run, or skip intro |
| BACKSPACE | Delete input characters |
| F / Click [F] SETTINGS | Open Settings from HUD |
| ESC / Q | Go back or quit |
## Security & Legal Disclaimer
This project is intended strictly for educational use, learning, and authorized network/security diagnostics. Only test systems and networks that you own or have explicit permission to inspect. Follow all applicable laws and third-party API terms of service, and do not use these tools for unauthorized access or disruption.
## Credits
**Credits: Elliot Alderson**
<p align="center">
<strong>HUD TOOLKIT — Credits: Elliot Alderson</strong>
</p>

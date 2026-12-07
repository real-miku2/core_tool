# HUD Toolkit

A terminal-inspired graphical toolkit built with Python and Pygame. It features a Matrix-style green digit-rain intro, an optional login screen, a keyboard-driven HUD, network utilities, OSINT lookups, and text tools.

> **Development status:** The uploaded `core_tool.py` ends partway through the `draw_tool()` function. Complete the remaining code before expecting the application to run.

## Features

### HUD interface
- Animated green digit-rain intro
- Optional username and email login, with a skip option
- Two-panel navigation for Network and OSINT tools
- Settings for color theme and interface language
- Keyboard navigation and scrolling

### Network tools
The interface lists utilities for:
- Local network information and gateway discovery
- Network device discovery
- TCP port checks and latency probes
- TCP banner/client checks
- DNS record lookups
- HTTP reachability checks
- Traceroute
- Public IP and ISP/ASN lookup
- Traffic analysis (optional Scapy dependency)
- Bounded HTTP rate testing

Use network features only on systems and networks you own or have permission to assess.

### OSINT tools
- Domain, DNS, web infrastructure and TLS information
- Public profile URL reachability
- Discord snowflake metadata decoding
- Breach lookup and Gravatar hash
- VirusTotal, AbuseIPDB and URLScan lookups
- Email and phone validation services
- HTTP security header checks
- RDAP domain lookup
- SPF, DMARC and DNSSEC checks
- Certificate transparency lookup

Some lookups require API keys from the relevant service.

### Utilities
- Base64 and Base32 encode/decode
- Hex and URL encode/decode
- MD5 and SHA-256 hashing
- ROT13 and string reversal
- Basic password-strength estimation
- Character, word and line counting

## Clone the repository

```bash
git clone https://github.com/real-miku2/core_tool.git
cd core_tool
```

## Requirements

- Python 3
- Pygame
- dnspython
- Optional: Scapy for packet-related functionality

Install the dependencies:

```bash
python3 -m pip install pygame dnspython
```

For optional Scapy features:

```bash
python3 -m pip install scapy
```

## Run

From the project directory:

```bash
python3 core_tool.py
```

The application is designed to run in a graphical environment supported by Pygame.

## Controls

| Key | Action |
| --- | --- |
| Up / Down | Move through the selected panel |
| Tab | Switch panel or input field |
| Enter | Open or run the selected item |
| F | Open settings |
| Esc | Go back or quit |

The intro can be skipped with Enter or Space.

## API keys

API keys are loaded from environment variables first, then from an optional `api_keys.json` file in the same directory as `core_tool.py`.

Supported environment variables:

| Service | Environment variable |
| --- | --- |
| VirusTotal | `VT_API_KEY` or `VIRUSTOTAL_API_KEY` |
| Abstract Email | `ABSTRACT_EMAIL_API_KEY` or `ABSTRACT_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY` |
| URLScan | `URLSCAN_API_KEY` |
| NumVerify | `NUMVERIFY_API_KEY` |
| Have I Been Pwned | `HIBP_API_KEY` |

Keep API keys private. Do not commit `api_keys.json`, session data, or credentials to a public repository.

## Project files

- `core_tool.py` — application source
- `api_keys.json` — optional local API-key configuration
- `session.json` — optional saved login/session details

## Disclaimer

This project is intended for learning, diagnostics, and authorized security research. Only use network and OSINT features in ways that respect applicable laws, service terms, and the privacy of others.\n\n## Credits

**Elliot Alderson ™ 2026**  
All Rights Reserved


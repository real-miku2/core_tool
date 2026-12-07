# Core Tools

A Matrix-inspired Pygame desktop HUD with local network information, DNS and HTTP checks, TLS certificate inspection, passive domain lookups, and text utilities.

## Features

- Animated Matrix-style boot screen
- Optional username entry screen (no account or password required)
- Theme and language settings
- Network diagnostics and passive OSINT lookups
- Encoding, hashing, and text utilities

## Requirements

- Python 3.10 or newer
- `pygame-ce` (includes Pygame's display, animation, and mixer/audio support)

## Install

```bash
git clone https://github.com/real-miku2/core_tool.git
cd core_tool
python -m pip install -r requirements.txt
python core_tool.py
```

If the repository's GitHub name differs, use its **Code → HTTPS** clone URL in the first command.

## Optional intro audio

Place a file named `core_intro.wav` in the same folder as `core_tool.py`. Audio is optional; the app continues silently if the file is missing or audio cannot initialize.

## Controls

- `UP` / `DOWN` — move through tools
- `TAB` — switch panels
- `ENTER` — select or run
- `F` — settings
- `ESC` — back or quit

## Credits

Elliot Alderson ™ 2026 — Core Tools — All Rights Reserved

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HUD Toolkit — Matrix-inspired Pygame HUD with basic network diagnostics,
passive OSINT lookups, and text utilities.

Run:
    python core_tool.py

Dependency:
    python -m pip install pygame

Optional:
    python -m pip install dnspython
"""

import base64
import codecs
import colorsys
import hashlib
import json
import os
import platform
import random
import re
import socket
import ssl
import string
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import pygame

WIDTH, HEIGHT = 1000, 650
FPS = 30
FONT_SIZE = 20
BG = (0, 0, 0)
BRIGHT = (140, 255, 165)
MAIN = (0, 210, 85)
DIM = (0, 75, 30)
WHITE = (255, 255, 255)

THEMES = {
    "green": ((140, 255, 165), (0, 210, 85), (0, 75, 30)),
    "red": ((255, 95, 110), (225, 20, 50), (85, 0, 20)),
    "blue": ((110, 205, 255), (0, 130, 255), (0, 45, 95)),
    "yellow": ((255, 240, 120), (235, 185, 0), (95, 70, 0)),
    "rainbow": ((140, 255, 165), (0, 210, 85), (0, 75, 30)),
}
LANGUAGES = ["English", "Italiano", "Русский", "Polski", "Español", "Français"]
UI_TEXT = {
    "English": {"settings": "SETTINGS", "theme": "Theme", "language": "Language",
               "credits": "Credits", "back": "ESC: back", "hint": "UP/DOWN: select   LEFT/RIGHT: change   ENTER: open",
               "network": "NETWORK", "osint": "OSINT", "utilities": "UTILITIES"},
    "Italiano": {"settings": "IMPOSTAZIONI", "theme": "Tema", "language": "Lingua",
                 "credits": "Crediti", "back": "ESC: indietro", "hint": "SU/GIU: seleziona   SINISTRA/DESTRA: cambia   INVIO: apri",
                 "network": "RETE", "osint": "OSINT", "utilities": "STRUMENTI"},
    "Русский": {"settings": "НАСТРОЙКИ", "theme": "Тема", "language": "Язык",
                "credits": "Авторы", "back": "ESC: назад", "hint": "ВВЕРХ/ВНИЗ: выбор   ВЛЕВО/ВПРАВО: изменить   ENTER: открыть",
                "network": "СЕТЬ", "osint": "OSINT", "utilities": "УТИЛИТЫ"},
    "Polski": {"settings": "USTAWIENIA", "theme": "Motyw", "language": "Język",
               "credits": "Autorzy", "back": "ESC: wstecz", "hint": "GÓRA/DÓŁ: wybierz   LEWO/PRAWO: zmień   ENTER: otwórz",
               "network": "SIEĆ", "osint": "OSINT", "utilities": "NARZĘDZIA"},
    "Español": {"settings": "AJUSTES", "theme": "Tema", "language": "Idioma",
                "credits": "Créditos", "back": "ESC: volver", "hint": "ARRIBA/ABAJO: elegir   IZQ./DER.: cambiar   ENTER: abrir",
                "network": "RED", "osint": "OSINT", "utilities": "UTILIDADES"},
    "Français": {"settings": "PARAMÈTRES", "theme": "Thème", "language": "Langue",
                 "credits": "Crédits", "back": "ESC : retour", "hint": "HAUT/BAS : choisir   GAUCHE/DROITE : modifier   ENTRÉE : ouvrir",
                 "network": "RÉSEAU", "osint": "OSINT", "utilities": "OUTILS"},
}

NETWORK_TOOLS = [
    ("Local Network Info", "Show hostname and local IP"),
    ("DNS Lookup", "Resolve a domain name"),
    ("HTTP Reachability", "Check HTTP response and latency"),
    ("TCP Port Check", "Check one host and one port"),
    ("TLS Certificate", "Inspect a site's certificate"),
    ("Public IP Lookup", "Check public egress IP"),
]
OSINT_TOOLS = [
    ("Domain / DNS Info", "Resolve domain and inspect web response"),
    ("RDAP Domain Lookup", "Public domain registration data"),
    ("HTTP Security Headers", "Inspect common response headers"),
    ("Discord ID Decoder", "Decode timestamp from a snowflake ID"),
    ("URL Parser", "Parse a URL into components"),
]
UTILITIES = [
    ("Base64 Encode", "Text to Base64"),
    ("Base64 Decode", "Base64 to text"),
    ("Base32 Encode", "Text to Base32"),
    ("Base32 Decode", "Base32 to text"),
    ("Hex Encode", "Text to hexadecimal"),
    ("Hex Decode", "Hexadecimal to text"),
    ("URL Encode", "Text to URL encoding"),
    ("URL Decode", "URL encoding to text"),
    ("MD5 Hash", "Text to MD5 digest"),
    ("SHA256 Hash", "Text to SHA-256 digest"),
    ("ROT13", "Rotate letters by 13"),
    ("Reverse String", "Reverse text"),
    ("Password Strength", "Basic password estimate"),
    ("Char / Word Count", "Count characters, words, lines"),
]

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_FILE = os.path.join(BASE_DIR, "session.json")
state = {
    "mode": "intro", "username": "", "panel": 0, "sel": 0,
    "tool": None, "input": "", "results": [], "theme": "green",
    "language": "English", "settings_sel": 0, "settings": False,
    "credits": False, "rainbow_hue": 0.0,
}
BRIGHT, MAIN, DIM = THEMES["green"]


def apply_theme():
    global BRIGHT, MAIN, DIM
    BRIGHT, MAIN, DIM = THEMES.get(state["theme"], THEMES["green"])


def update_theme():
    if state["theme"] != "rainbow":
        return
    hue = (time.time() * 0.2) % 1.0
    r, g, b = colorsys.hsv_to_rgb(hue, 0.75, 1.0)
    BRIGHT = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.04) % 1.0, 1.0, 0.82)
    MAIN = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.04) % 1.0, 0.9, 0.35)
    DIM = (int(r * 255), int(g * 255), int(b * 255))


def label(key):
    return UI_TEXT.get(state["language"], UI_TEXT["English"]).get(key, key)


def safe_url(value):
    value = value.strip()
    if not value:
        raise ValueError("Enter a host or URL.")
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use a valid http:// or https:// URL.")
    return value, parsed


def http_request(url, method="GET", timeout=8):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "HUD-Toolkit/1.0"})
    started = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as response:
        elapsed = (time.perf_counter() - started) * 1000
        return response.status, response.headers, elapsed, response.geturl()


def local_network_info():
    host = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(host)
    except OSError:
        local_ip = "Unavailable"
    return [f"Hostname: {host}", f"Platform: {platform.platform()}", f"Local IP: {local_ip}"]


def dns_lookup(value):
    host = value.strip().split("/")[0]
    if not host:
        raise ValueError("Enter a domain name.")
    results = sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
    return [f"Host: {host}", *[f"Address: {addr}" for addr in results]]


def http_reachability(value):
    url, parsed = safe_url(value)
    status, headers, elapsed, final_url = http_request(url, "HEAD")
    return [f"URL: {url}", f"Final URL: {final_url}", f"HTTP status: {status}", f"Latency: {elapsed:.1f} ms"]


def tcp_port_check(value):
    parts = value.strip().rsplit(":", 1)
    if len(parts) != 2:
        raise ValueError("Enter host:port (example: localhost:80).")
    host, port_text = parts
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    started = time.perf_counter()
    with socket.create_connection((host.strip(), port), timeout=4):
        elapsed = (time.perf_counter() - started) * 1000
    return [f"Host: {host}", f"Port: {port}", f"Connection: reachable", f"Latency: {elapsed:.1f} ms"]


def tls_certificate(value):
    _, parsed = safe_url(value)
    host = parsed.hostname
    port = parsed.port or 443
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=host) as secure:
            cert = secure.getpeercert()
            cipher = secure.cipher()
    subject = cert.get("subject", ())
    issuer = cert.get("issuer", ())
    return [f"Host: {host}:{port}", f"TLS: {secure.version()}",
            f"Cipher: {cipher[0] if cipher else 'unknown'}",
            f"Subject: {subject}", f"Issuer: {issuer}",
            f"Expires: {cert.get('notAfter', 'unknown')}"]


def public_ip_lookup():
    request = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": "HUD-Toolkit/1.0"})
    with urllib.request.urlopen(request, timeout=8) as response:
        ip = response.read(128).decode("utf-8", "replace").strip()
    return [f"Public IP: {ip}", "Only your public egress IP was requested."]


def domain_info(value):
    host = value.strip().split("/")[0]
    if not host:
        raise ValueError("Enter a domain.")
    lines = [f"Domain: {host}"]
    try:
        lines.extend(dns_lookup(host))
    except Exception as exc:
        lines.append(f"DNS: {exc}")
    try:
        status, headers, elapsed, final_url = http_request("https://" + host, "HEAD")
        lines.extend([f"HTTPS status: {status}", f"Response time: {elapsed:.1f} ms", f"Final URL: {final_url}"])
    except Exception as exc:
        lines.append(f"HTTPS: {exc}")
    return lines


def rdap_lookup(value):
    domain = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise ValueError("Enter a domain name, such as example.com.")
    url = "https://rdap.org/domain/" + urllib.parse.quote(domain)
    req = urllib.request.Request(url, headers={"User-Agent": "HUD-Toolkit/1.0"})
    with urllib.request.urlopen(req, timeout=10) as response:
        data = json.loads(response.read().decode("utf-8", "replace"))
    lines = [f"Domain: {data.get('ldhName', domain)}", f"Status: {', '.join(data.get('status', [])) or 'unknown'}"]
    for event in data.get("events", []):
        lines.append(f"{event.get('eventAction', 'Event')}: {event.get('eventDate', '')}")
    nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", [])]
    lines.extend([f"Nameserver: {ns}" for ns in nameservers[:8]])
    return lines


def security_headers(value):
    url, _ = safe_url(value)
    status, headers, elapsed, final_url = http_request(url, "HEAD")
    wanted = ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
              "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"]
    lines = [f"URL: {final_url}", f"HTTP status: {status}", f"Response time: {elapsed:.1f} ms"]
    for name in wanted:
        lines.append(f"{name}: {headers.get(name, 'Not present')}")
    return lines


def discord_id_decode(value):
    snowflake = int(value.strip())
    if snowflake < 0:
        raise ValueError("ID must be a positive integer.")
    timestamp_ms = (snowflake >> 22) + 1420070400000
    dt = datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc)
    return [f"Created (UTC): {dt.isoformat()}", f"Timestamp: {timestamp_ms} ms"]


def url_parse(value):
    url, parsed = safe_url(value)
    return [f"Scheme: {parsed.scheme}", f"Host: {parsed.hostname}", f"Port: {parsed.port or 'default'}",
            f"Path: {parsed.path or '/'}", f"Query: {parsed.query or '(none)'}",
            f"Fragment: {parsed.fragment or '(none)'}"]


def utility(name, value):
    raw = value.encode("utf-8")
    if name == "Base64 Encode":
        result = base64.b64encode(raw).decode()
    elif name == "Base64 Decode":
        result = base64.b64decode(value, validate=True).decode("utf-8", "replace")
    elif name == "Base32 Encode":
        result = base64.b32encode(raw).decode()
    elif name == "Base32 Decode":
        result = base64.b32decode(value, casefold=True).decode("utf-8", "replace")
    elif name == "Hex Encode":
        result = raw.hex()
    elif name == "Hex Decode":
        result = bytes.fromhex(value).decode("utf-8", "replace")
    elif name == "URL Encode":
        result = urllib.parse.quote(value, safe="")
    elif name == "URL Decode":
        result = urllib.parse.unquote(value)
    elif name == "MD5 Hash":
        result = hashlib.md5(raw).hexdigest()
    elif name == "SHA256 Hash":
        result = hashlib.sha256(raw).hexdigest()
    elif name == "ROT13":
        result = codecs.encode(value, "rot_13")
    elif name == "Reverse String":
        result = value[::-1]
    elif name == "Password Strength":
        score = 0
        score += len(value) >= 12
        score += any(c.islower() for c in value)
        score += any(c.isupper() for c in value)
        score += any(c.isdigit() for c in value)
        score += any(c in string.punctuation for c in value)
        rating = ["Very weak", "Weak", "Fair", "Fair", "Good", "Strong"][score]
        result = f"Basic estimate: {rating} ({score}/5 checks). Avoid reusing passwords."
    elif name == "Char / Word Count":
        result = f"Characters: {len(value)}\\nWords: {len(value.split())}\\nLines: {len(value.splitlines()) or 1}"
    else:
        result = "Unknown utility."
    return [result]


TOOL_FUNCS = {
    "Local Network Info": lambda v: local_network_info(),
    "DNS Lookup": dns_lookup,
    "HTTP Reachability": http_reachability,
    "TCP Port Check": tcp_port_check,
    "TLS Certificate": tls_certificate,
    "Public IP Lookup": lambda v: public_ip_lookup(),
    "Domain / DNS Info": domain_info,
    "RDAP Domain Lookup": rdap_lookup,
    "HTTP Security Headers": security_headers,
    "Discord ID Decoder": discord_id_decode,
    "URL Parser": url_parse,
}


def tool_list():
    if state["panel"] == 0:
        return NETWORK_TOOLS
    if state["panel"] == 1:
        return OSINT_TOOLS
    return UTILITIES


def current_tool_name():
    tools = tool_list()
    return tools[state["sel"]][0] if tools else ""


def run_selected():
    name = state["tool"]
    try:
        if name in TOOL_FUNCS:
            output = TOOL_FUNCS[name](state["input"])
        else:
            output = utility(name, state["input"])
        state["results"] = [str(line) for line in output]
    except Exception as exc:
        state["results"] = [f"Error: {exc}"]
    state["mode"] = "result"


def draw_text(screen, font, text, pos, color=MAIN):
    screen.blit(font.render(str(text), True, color), pos)


def green_rain_intro(screen, clock):
    font = pygame.font.SysFont("couriernew", FONT_SIZE, bold=True)
    small = pygame.font.SysFont("couriernew", 16, bold=True)
    cols = WIDTH // FONT_SIZE
    drops = [random.randint(-25, 0) for _ in range(cols)]
    speeds = [random.uniform(0.55, 1.25) for _ in range(cols)]
    fade = pygame.Surface((WIDTH, HEIGHT))
    fade.set_alpha(36)
    fade.fill(BG)
    start = pygame.time.get_ticks()
    while pygame.time.get_ticks() - start < 2200:
        elapsed = pygame.time.get_ticks() - start
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                return False
            if event.type == pygame.KEYDOWN and event.key in (pygame.K_RETURN, pygame.K_SPACE):
                return True
            if event.type == pygame.KEYDOWN and event.key in (pygame.K_ESCAPE, pygame.K_q):
                return False
        screen.blit(fade, (0, 0))
        for i in range(cols):
            x, y = i * FONT_SIZE, int(drops[i] * FONT_SIZE)
            screen.blit(font.render(random.choice(string.digits), True, BRIGHT), (x, y))
            screen.blit(font.render(random.choice(string.digits), True, MAIN), (x, y - FONT_SIZE))
            screen.blit(font.render(random.choice(string.digits), True, DIM), (x, y - 2 * FONT_SIZE))
            if y > HEIGHT and random.random() > 0.92:
                drops[i] = random.randint(-12, 0)
            else:
                drops[i] += speeds[i]
        prompt = small.render("[ENTER / SPACE to skip]", True, DIM)
        screen.blit(prompt, prompt.get_rect(bottomright=(WIDTH - 16, HEIGHT - 12)))
        pygame.display.flip()
        clock.tick(60)
    return True


def draw_login(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    title = big.render("HUD TOOLKIT", True, BRIGHT)
    screen.blit(title, title.get_rect(center=(WIDTH // 2, 170)))
    draw_text(screen, f, "Optional username (type, then Enter) or press Enter to skip", (180, 240), DIM)
    box = pygame.Rect(180, 285, 640, 44)
    pygame.draw.rect(screen, MAIN, box, 2)
    draw_text(screen, f, state["username"] + "_", (box.x + 12, box.y + 10), BRIGHT)
    draw_text(screen, small, "No account or password is required.", (180, 350), DIM)


def draw_hud(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    screen.blit(big.render("HUD TOOLKIT", True, BRIGHT), big.get_rect(center=(WIDTH // 2, 26)))
    if state["username"]:
        draw_text(screen, small, "User: " + state["username"], (WIDTH - 210, 12), MAIN)
    names = [label("network"), label("osint"), label("utilities")]
    for i, name in enumerate(names):
        rect = pygame.Rect(20 + i * 325, 60, 310, 42)
        pygame.draw.rect(screen, BRIGHT if i == state["panel"] else MAIN, rect, 2)
        txt = f.render(name, True, BRIGHT if i == state["panel"] else MAIN)
        screen.blit(txt, txt.get_rect(center=rect.center))
    tools = tool_list()
    top = 125
    for i, (name, desc) in enumerate(tools):
        y = top + i * 34
        if y > HEIGHT - 70:
            break
        active = i == state["sel"]
        draw_text(screen, f, ("> " if active else "  ") + name, (40, y), BRIGHT if active else MAIN)
        draw_text(screen, small, desc, (390, y + 3), DIM if not active else MAIN)
    draw_text(screen, small, "UP/DOWN select  TAB panel  ENTER open  F settings  ESC quit", (20, HEIGHT - 30), DIM)


def draw_tool_screen(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    screen.blit(big.render(state["tool"] or "TOOL", True, BRIGHT), (20, 20))
    draw_text(screen, f, "Input (type below; press Enter to run):", (20, 75), MAIN)
    box = pygame.Rect(20, 110, WIDTH - 40, 42)
    pygame.draw.rect(screen, MAIN, box, 2)
    draw_text(screen, f, state["input"] + ("_" if pygame.time.get_ticks() // 500 % 2 == 0 else ""), (box.x + 10, box.y + 9), BRIGHT)
    draw_text(screen, small, "ESC: back   ENTER: run   BACKSPACE: delete", (20, 175), DIM)
    draw_text(screen, small, "Use only on systems and services you own or are authorized to assess.", (20, HEIGHT - 28), DIM)


def draw_result(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    screen.blit(big.render("RESULT", True, BRIGHT), (20, 20))
    y = 75
    for line in state["results"]:
        # Wrap long output to fit the window.
        chunks = [line[i:i:1] for i in []]  # kept empty; wrapping below is character-based
        while len(line) > 110:
            draw_text(screen, f, line[:110], (20, y), MAIN)
            line = line[110:]
            y += 27
            if y > HEIGHT - 60:
                break
        if y <= HEIGHT - 60:
            draw_text(screen, f, line, (20, y), MAIN)
            y += 27
    draw_text(screen, small, "ENTER / ESC: return", (20, HEIGHT - 28), DIM)


def draw_settings(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    screen.blit(big.render(label("settings"), True, BRIGHT), (20, 50))
    options = [label("theme"), label("language"), label("credits")]
    values = [state["theme"].upper(), state["language"], ""]
    for i, option in enumerate(options):
        active = i == state["settings_sel"]
        suffix = " : " + values[i] if values[i] else ""
        draw_text(screen, f, ("> " if active else "  ") + option + suffix, (40, 130 + i * 50), BRIGHT if active else MAIN)
    draw_text(screen, small, "UP/DOWN select   LEFT/RIGHT change   ENTER change   ESC back", (20, HEIGHT - 45), DIM)


def draw_credits(screen, fonts):
    f, big, small = fonts
    screen.fill(BG)
    screen.blit(big.render("CREDITS", True, BRIGHT), big.get_rect(center=(WIDTH // 2, 220)))
    draw_text(screen, f, "Elliot Alderson ™ 2026", (WIDTH // 2 - 140, 290), BRIGHT)
    draw_text(screen, small, "All Rights Reserved", (WIDTH // 2 - 95, 330), DIM)
    draw_text(screen, small, "ESC: back", (20, HEIGHT - 28), DIM)


def change_setting(direction):
    selected = state["settings_sel"]
    if selected == 0:
        themes = list(THEMES)
        idx = themes.index(state["theme"])
        state["the
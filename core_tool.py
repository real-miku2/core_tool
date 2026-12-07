#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Core Tools — Matrix-inspired Pygame HUD with basic network diagnostics,
passive OSINT lookups, and text utilities.

Run:
    python core_tool.py

Dependency:
    python -m pip install -r requirements.txt

Audio is optional: place core_intro.wav beside this script.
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
import sys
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
    "English": {"settings": "SETTINGS", "theme": "Theme", "language": "Language", "back": "ESC: back", "hint": "UP/DOWN: select   LEFT/RIGHT: change   ENTER: open",
               "network": "NETWORK", "osint": "OSINT", "utilities": "UTILITIES"},
    "Italiano": {"settings": "IMPOSTAZIONI", "theme": "Tema", "language": "Lingua", "back": "ESC: indietro", "hint": "SU/GIU: seleziona   SINISTRA/DESTRA: cambia   INVIO: apri",
                 "network": "RETE", "osint": "OSINT", "utilities": "STRUMENTI"},
    "Русский": {"settings": "НАСТРОЙКИ", "theme": "Тема", "language": "Язык", "back": "ESC: назад", "hint": "ВВЕРХ/ВНИЗ: выбор   ВЛЕВО/ВПРАВО: изменить   ENTER: открыть",
                "network": "СЕТЬ", "osint": "OSINT", "utilities": "УТИЛИТЫ"},
    "Polski": {"settings": "USTAWIENIA", "theme": "Motyw", "language": "Język", "back": "ESC: wstecz", "hint": "GÓRA/DÓŁ: wybierz   LEWO/PRAWO: zmień   ENTER: otwórz",
               "network": "SIEĆ", "osint": "OSINT", "utilities": "NARZĘDZIA"},
    "Español": {"settings": "AJUSTES", "theme": "Tema", "language": "Idioma", "back": "ESC: volver", "hint": "ARRIBA/ABAJO: elegir   IZQ./DER.: cambiar   ENTER: abrir",
                "network": "RED", "osint": "OSINT", "utilities": "UTILIDADES"},
    "Français": {"settings": "PARAMÈTRES", "theme": "Thème", "language": "Langue", "back": "ESC : retour", "hint": "HAUT/BAS : choisir   GAUCHE/DROITE : modifier   ENTRÉE : ouvrir",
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
    "rainbow_hue": 0.0,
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



def boot_intro(screen, clock):
    import math, colorsys
    RAIN_DURATION_MS = 3400
    CREDIT_HOLD_MS = 2600
    EXIT_DURATION_MS = 900
    BG_COLOR = (4, 2, 10)
    RED_MAIN = (255, 25, 45)
    RED_BRIGHT = (255, 110, 120)
    CREDIT_TEXT = "CORE TOOLS"
    SUBTITLE = "Elliot Alderson ™ 2026 | All Rights Reserved"

    def hsv(h, s, v):
        r, g, b = colorsys.hsv_to_rgb(h % 1.0, s, v)
        return int(r * 255), int(g * 255), int(b * 255)
    rain_font = pygame.font.SysFont("couriernew", FONT_SIZE, bold=True)
    credit_font = pygame.font.SysFont("georgia", 78, italic=True, bold=True)
    sub_font = pygame.font.SysFont("couriernew", 20, bold=True)
    prompt_font = pygame.font.SysFont("couriernew", 22, bold=True)

    CHARSET = (
        "日ﾊﾐﾋｰｳｼﾅﾓﾆｻﾜﾂｵﾘｱﾎﾃﾏｹﾒｴｶｷﾑﾕﾗｾﾈｽﾀﾇﾍ"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*<>/\\"
    )
    cols = WIDTH // FONT_SIZE
    drops = [random.randint(-30, 0) for _ in range(cols)]
    # each column gets its own hue so the rain is multicolored, not monochrome
    col_hue = [random.random() for _ in range(cols)]
    col_speed = [random.uniform(0.6, 1.3) for _ in range(cols)]

    fade_surface = pygame.Surface((WIDTH, HEIGHT))
    fade_surface.set_alpha(34)
    fade_surface.fill(BG_COLOR)

    start_ticks = pygame.time.get_ticks()
    show_credit = False
    credit_alpha = 0
    pulse_t = 0.0
    hue_shift = 0.0
    credit_start = None
    prompt_ready = False
    proceed = False
    exiting = False
    exit_start = None

    while True:
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                pygame.quit(); sys.exit()
            elif event.type == pygame.KEYDOWN:
                if event.key in (pygame.K_ESCAPE, pygame.K_q):
                    pygame.quit(); sys.exit()
                elif event.key == pygame.K_SPACE:
                    show_credit = True
                elif event.key in (pygame.K_RETURN, pygame.K_KP_ENTER) and prompt_ready and not exiting:
                    exiting = True
                    exit_start = pygame.time.get_ticks()

        elapsed = pygame.time.get_ticks() - start_ticks
        if elapsed > RAIN_DURATION_MS:
            show_credit = True
        if show_credit and credit_start is None:
            credit_start = pygame.time.get_ticks()

        hue_shift += 0.0016

        # trail fade (slightly tinted so trails pick up a faint color wash)
        screen.blit(fade_surface, (0, 0))

        step_chance = 0.035 if show_credit else 0.09
        speed_mult = 1.0
        if exiting:
            speed_mult = 1.0 + 3.0 * min(1.0, (pygame.time.get_ticks() - exit_start) / EXIT_DURATION_MS)
        for i in range(cols):
            x = i * FONT_SIZE
            y = drops[i] * FONT_SIZE

            # leading character: bright, near-white with a hue tint
            lead_hue = (col_hue[i] + hue_shift) % 1.0
            lead_color = hsv(lead_hue, 0.35, 1.0)
            ch = random.choice(CHARSET)
            screen.blit(rain_font.render(ch, True, lead_color), (x, y))

            # trailing character behind it: fully saturated color
            trail_hue = (col_hue[i] + hue_shift + 0.02) % 1.0
            trail_color = hsv(trail_hue, 0.95, 0.9)
            screen.blit(rain_font.render(random.choice(CHARSET), True, trail_color), (x, y - FONT_SIZE))

            # second trailing glyph, dimmer, same hue family
            dim_color = hsv(trail_hue, 0.9, 0.35)
            screen.blit(rain_font.render(random.choice(CHARSET), True, dim_color), (x, y - 2 * FONT_SIZE))

            if y > HEIGHT and random.random() > (1 - step_chance):
                drops[i] = 0
                col_hue[i] = random.random()
            else:
                drops[i] += col_speed[i] * speed_mult

        if show_credit:
            pulse_t += 0.09
            credit_alpha = min(255, credit_alpha + 9)

            pulse = 0.5 + 0.5 * math.sin(pulse_t)
            scale_pulse = 1.0 + 0.015 * pulse

            text_surf = credit_font.render(CREDIT_TEXT, True, WHITE)
            if scale_pulse != 1.0:
                w, h = text_surf.get_size()
                text_surf = pygame.transform.smoothscale(
                    text_surf, (max(1, int(w * scale_pulse)), max(1, int(h * scale_pulse)))
                )
            text_rect = text_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 - 10))

            # red glow halo, several soft passes offset outward with a breathing pulse
            glow_layer = pygame.Surface((WIDTH, HEIGHT), pygame.SRCALPHA)
            glow_boost = int(40 * pulse)
            for k in range(6):
                offset = 4 + k * 3
                glow_color = (min(255, RED_MAIN[0] + glow_boost),
                              min(255, RED_MAIN[1] + glow_boost // 2),
                              min(255, RED_MAIN[2] + glow_boost // 2))
                glow_text = credit_font.render(CREDIT_TEXT, True, glow_color)
                glow_text.set_alpha(max(0, 90 - k * 10))
                for dx, dy in [(-offset, 0), (offset, 0), (0, -offset), (0, offset),
                               (-offset, -offset), (offset, offset)]:
                    glow_layer.blit(glow_text, text_rect.move(dx, dy), special_flags=pygame.BLEND_RGBA_ADD)
            glow_layer.set_alpha(credit_alpha)
            screen.blit(glow_layer, (0, 0))

            # main title: solid red with a subtle brightness pulse, no gradient
            title_brightness = RED_MAIN[0] + int((RED_BRIGHT[0] - RED_MAIN[0]) * pulse)
            title_g = RED_MAIN[1] + int((RED_BRIGHT[1] - RED_MAIN[1]) * pulse)
            title_b = RED_MAIN[2] + int((RED_BRIGHT[2] - RED_MAIN[2]) * pulse)
            title_surf = credit_font.render(CREDIT_TEXT, True, (title_brightness, title_g, title_b))
            if scale_pulse != 1.0:
                tw, th = title_surf.get_size()
                title_surf = pygame.transform.smoothscale(
                    title_surf, (max(1, int(tw * scale_pulse)), max(1, int(th * scale_pulse)))
                )
            title_surf.set_alpha(credit_alpha)
            screen.blit(title_surf, text_rect)

                        # subtitle
            sub_hue = (hue_shift * 3) % 1.0
            sub_color = hsv(sub_hue, 0.5, 1.0)
            sub_surf = sub_font.render(SUBTITLE, True, sub_color)
            sub_surf.set_alpha(credit_alpha)
            screen.blit(sub_surf, sub_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 + 56)))

            if credit_start and (pygame.time.get_ticks() - credit_start) >= CREDIT_HOLD_MS:
                prompt_ready = True
            if prompt_ready:
                blink = (pygame.time.get_ticks() // 450) % 2 == 0
                if blink:
                    p_hue = (hue_shift * 4) % 1.0
                    p_color = hsv(p_hue, 0.6, 1.0)
                    prompt_surf = prompt_font.render("Press  ENTER  to continue", True, p_color)
                    screen.blit(prompt_surf, prompt_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 + 110)))

        # subtle scanlines for depth
        scan_alpha = 18
        for y in range(0, HEIGHT, 4):
            pygame.draw.line(screen, (0, 0, 0, scan_alpha), (0, y), (WIDTH, y))

        if exiting:
            exit_elapsed = pygame.time.get_ticks() - exit_start
            exit_t = min(1.0, exit_elapsed / EXIT_DURATION_MS)

            # quick bright flash right as the exit kicks off, then fades out
            flash_strength = max(0.0, 1.0 - exit_t * 3.5)
            if flash_strength > 0:
                flash = pygame.Surface((WIDTH, HEIGHT), pygame.SRCALPHA)
                flash.fill((255, 235, 235, int(255 * flash_strength)))
                screen.blit(flash, (0, 0), special_flags=pygame.BLEND_RGBA_ADD)

            # radial red shockwave ring expanding outward from center
            ring_radius = int(exit_t * max(WIDTH, HEIGHT) * 0.9)
            ring_alpha = int(200 * (1.0 - exit_t))
            if ring_alpha > 0:
                ring_surf = pygame.Surface((WIDTH, HEIGHT), pygame.SRCALPHA)
                pygame.draw.circle(ring_surf, (*RED_MAIN, ring_alpha),
                                    (WIDTH // 2, HEIGHT // 2), ring_radius, width=10)
                screen.blit(ring_surf, (0, 0), special_flags=pygame.BLEND_RGBA_ADD)

            # fade everything to black as the exit progresses
            black_alpha = int(255 * (exit_t ** 1.5))
            if black_alpha > 0:
                black = pygame.Surface((WIDTH, HEIGHT))
                black.set_alpha(black_alpha)
                black.fill((0, 0, 0))
                screen.blit(black, (0, 0))

            if exit_t >= 1.0:
                proceed = True

        pygame.display.flip()
        # Keep the intro at the original rain animation's 60 FPS,
        # independently of the main application's 30 FPS cap.
        clock.tick(60)
        if proceed:
            break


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
    options = [label("theme"), label("language")]
    values = [state["theme"].upper(), state["language"]]
    for i, option in enumerate(options):
        active = i == state["settings_sel"]
        suffix = " : " + values[i] if values[i] else ""
        draw_text(screen, f, ("> " if active else "  ") + option + suffix, (40, 130 + i * 50), BRIGHT if active else MAIN)
    draw_text(screen, small, "UP/DOWN select   LEFT/RIGHT change   ENTER change   ESC back", (20, HEIGHT - 45), DIM)


def change_setting(direction):
    selected = state["settings_sel"]
    if selected == 0:
        themes = list(THEMES)
        idx = themes.index(state["theme"])
        state["theme"] = themes[(idx + direction) % len(themes)]
        apply_theme()
    elif selected == 1:
        idx = LANGUAGES.index(state["language"])
        state["language"] = LANGUAGES[(idx + direction) % len(LANGUAGES)]


def main():
    pygame.init()
    pygame.display.set_caption("Core Tools | Elliot Alderson")
    screen = pygame.display.set_mode((WIDTH, HEIGHT))
    try:
        intro_audio = os.path.join(os.path.dirname(os.path.abspath(__file__)), "core_intro.wav")
        if os.path.isfile(intro_audio):
            if not pygame.mixer.get_init():
                pygame.mixer.init()
            pygame.mixer.music.load(intro_audio)
            pygame.mixer.music.play()
    except (pygame.error, OSError):
        # Audio is optional; the visual intro and application still run silently.
        pass
    clock = pygame.time.Clock()
    fonts = (
        pygame.font.SysFont("consolas", 20),
        pygame.font.SysFont("consolas", 34, bold=True),
        pygame.font.SysFont("consolas", 15),
    )
    boot_intro(screen, clock)
    state["mode"] = "login"
    running = True
    while running:
        update_theme()
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                running = False
            elif event.type == pygame.KEYDOWN:
                key = event.key
                if state["mode"] == "login":
                    if key == pygame.K_ESCAPE:
                        running = False
                    elif key == pygame.K_RETURN:
                        state["mode"] = "hud"
                    elif key == pygame.K_BACKSPACE:
                        state["username"] = state["username"][:-1]
                    elif event.unicode and event.unicode.isprintable():
                        if len(state["username"]) < 24:
                            state["username"] += event.unicode
                elif state["mode"] == "hud":
                    if state["settings"]:
                        if key == pygame.K_ESCAPE:
                            state["settings"] = False
                        elif key == pygame.K_UP:
                            state["settings_sel"] = (state["settings_sel"] - 1) % 2
                        elif key == pygame.K_DOWN:
                            state["settings_sel"] = (state["settings_sel"] + 1) % 2
                        elif key == pygame.K_LEFT:
                            change_setting(-1)
                        elif key == pygame.K_RIGHT or key == pygame.K_RETURN:
                            change_setting(1)
                    elif key == pygame.K_ESCAPE:
                        running = False
                    elif key == pygame.K_f:
                        state["settings"] = True
                    elif key == pygame.K_TAB:
                        state["panel"] = (state["panel"] + 1) % 3
                        state["sel"] = min(state["sel"], len(tool_list()) - 1)
                    elif key == pygame.K_UP:
                        state["sel"] = (state["sel"] - 1) % len(tool_list())
                    elif key == pygame.K_DOWN:
                        state["sel"] = (state["sel"] + 1) % len(tool_list())
                    elif key == pygame.K_RETURN:
                        state["tool"] = current_tool_name()
                        state["input"] = ""
                        state["results"] = []
                        if state["tool"] == "Local Network Info" or state["tool"] == "Public IP Lookup":
                            run_selected()
                        else:
                            state["mode"] = "tool"
                elif state["mode"] == "tool":
                    if key == pygame.K_ESCAPE:
                        state["mode"] = "hud"
                    elif key == pygame.K_RETURN:
                        run_selected()
                    elif key == pygame.K_BACKSPACE:
                        state["input"] = state["input"][:-1]
                    elif event.unicode and event.unicode.isprintable():
                        if len(state["input"]) < 240:
                            state["input"] += event.unicode
                elif state["mode"] == "result":
                    if key in (pygame.K_ESCAPE, pygame.K_RETURN):
                        state["mode"] = "hud"
        if state["mode"] == "login":
            draw_login(screen, fonts)
        elif state["mode"] == "hud":
            if state["settings"]:
                draw_settings(screen, fonts)
            else:
                draw_hud(screen, fonts)
        elif state["mode"] == "tool":
            draw_tool_screen(screen, fonts)
        elif state["mode"] == "result":
            draw_result(screen, fonts)
        pygame.display.flip()
        clock.tick(FPS)
    pygame.quit()


if __name__ == "__main__":
    main()

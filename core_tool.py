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
import io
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
import zlib
from datetime import datetime, timezone

import pygame

WIDTH, HEIGHT = 1000, 650
FPS = 30
FONT_SIZE = 20
BG = (0, 0, 0)
BRIGHT = (140, 255, 165)
MAIN = (0, 210, 85)
DIM = (0, 75, 30)

THEMES = {
    # Core Tools uses a fixed red-neon interface.
    "red": ((255, 105, 115), (255, 25, 45), (85, 0, 18)),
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
    "tool": None, "input": "", "results": [], "theme": "red",
    "language": "English", "settings_sel": 0, "settings": False,
    "rainbow_hue": 0.0,
}
BRIGHT, MAIN, DIM = THEMES["red"]


def apply_theme():
    global BRIGHT, MAIN, DIM
    BRIGHT, MAIN, DIM = THEMES.get(state["theme"], THEMES["red"])


def update_theme():
    # Deliberately fixed red palette; no rainbow or alternate colors.
    apply_theme()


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
    BG_COLOR = (0, 0, 0)
    RED_MAIN = (255, 25, 45)
    RED_BRIGHT = (255, 110, 120)
    CREDIT_TEXT = "CORE TOOLS"
    SUBTITLE = "Elliot Alderson | 2026"

    def hsv(h, s, v):
        r, g, b = colorsys.hsv_to_rgb(h % 1.0, s, v)
        return int(r * 255), int(g * 255), int(b * 255)
    rain_font = pygame.font.SysFont("couriernew", FONT_SIZE, bold=True)
    credit_font = pygame.font.SysFont("georgia", 78, italic=True, bold=True)
    sub_font = pygame.font.SysFont("couriernew", 20, bold=True)

    CHARSET = (
        "日ﾊﾐﾋｰｳｼﾅﾓﾆｻﾜﾂｵﾘｱﾎﾃﾏｹﾒｴｶｷﾑﾕﾗｾﾈｽﾀﾇﾍ"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*<>/\\"
    )
    cols = WIDTH // FONT_SIZE
    drops = [random.randint(-30, 0) for _ in range(cols)]
    # Each column is assigned only red or green for the Matrix rain.
    col_hue = [random.choice((0.0, 1.0 / 3.0)) for _ in range(cols)]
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

            # leading character: bright red or green
            lead_hue = col_hue[i]
            lead_color = (255, 55, 70) if lead_hue == 0.0 else (40, 255, 100)
            ch = random.choice(CHARSET)
            screen.blit(rain_font.render(ch, True, lead_color), (int(x), int(y)))

            # trailing character behind it: fully saturated color
            trail_hue = col_hue[i]
            trail_color = (255, 25, 45) if trail_hue == 0.0 else (0, 210, 70)
            screen.blit(rain_font.render(random.choice(CHARSET), True, trail_color), (int(x), int(y - FONT_SIZE)))

            # second trailing glyph, dimmer, same hue family
            dim_color = (105, 0, 15) if trail_hue == 0.0 else (0, 75, 25)
            screen.blit(rain_font.render(random.choice(CHARSET), True, dim_color), (int(x), int(y - 2 * FONT_SIZE)))

            if y > HEIGHT and random.random() > (1 - step_chance):
                drops[i] = 0
                col_hue[i] = random.choice((0.0, 1.0 / 3.0))
            else:
                drops[i] += col_speed[i] * speed_mult

        if show_credit:
            pulse_t += 0.09
            credit_alpha = min(255, credit_alpha + 9)

            pulse = 0.5 + 0.5 * math.sin(pulse_t)
            scale_pulse = 1.0 + 0.015 * pulse

            text_surf = credit_font.render(CREDIT_TEXT, True, RED_MAIN)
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
            sub_color = (0, 220, 75)
            sub_surf = sub_font.render(SUBTITLE, True, sub_color)
            sub_surf.set_alpha(credit_alpha)
            screen.blit(sub_surf, sub_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 + 56)))

            # Continue automatically after the title has been displayed.
            if credit_start is not None and not exiting:
                if pygame.time.get_ticks() - credit_start >= CREDIT_HOLD_MS:
                    exiting = True
                    exit_start = pygame.time.get_ticks()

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
                flash.fill((255, 18, 35, int(190 * flash_strength)))
                screen.blit(flash, (0, 0), special_flags=pygame.BLEND_RGBA_ADD)

            # radial red shockwave ring expanding outward from center
            ring_radius = int(exit_t * max(WIDTH, HEIGHT) * 0.9)
            ring_alpha = int(200 * (1.0 - exit_t))
            if ring_alpha > 0:
                ring_surf = pygame.Surface((WIDTH, HEIGHT), pygame.SRCALPHA)
                pygame.draw.circle(ring_surf, (*RED_MAIN, ring_alpha),
                                    (WIDTH // 2, HEIGHT // 2), ring_radius, 10)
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
    hud_title = big.render("HUD TOOLKIT", True, BRIGHT)
    screen.blit(hud_title, hud_title.get_rect(center=(WIDTH // 2, 26)))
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
    options = [label("language")]
    values = [state["language"]]
    for i, option in enumerate(options):
        active = i == state["settings_sel"]
        suffix = " : " + values[i] if values[i] else ""
        draw_text(screen, f, ("> " if active else "  ") + option + suffix, (40, 130 + i * 50), BRIGHT if active else MAIN)
    draw_text(screen, small, "UP/DOWN select   LEFT/RIGHT change   ENTER change   ESC back", (20, HEIGHT - 45), DIM)


def change_setting(direction):
    # The interface is locked to red neon; language is the only setting.
    idx = LANGUAGES.index(state["language"])
    state["language"] = LANGUAGES[(idx + direction) % len(LANGUAGES)]


# Embedded startup voice: "Hello, friend." (offline synthesized and lightly processed).
_HELLO_FRIEND_Z = (
    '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'
    'KdgNjKh2OdFZF0q+HyhJMepYV/E2/sAsNMY/YRsRXRdITRxXCx7DEHaDOsQKlod6/p9EP/3gF381pnv1h7lwEzIRO7dkydRJQ4n5'
    'duAfiJSTuZwpclAv2CtuyYzQl/3JffwRb8uvsdqU6w7R0TmIXrdhfpjPJimdtBn6S/2VntZx1XHM2cj1r7O7fpzflQGLZGC3ky9h'
    'Dq3QNUrNN3kz8safrAm+tAYFH/oGeqt5z3mL+8b6wv2zArXNhtLLuzkC7oKhFUJ97gyOzfyUNOy8sh0rr4ELPSmhn8OzRA1ONzGT'
    'meV1lg0ZW6SpG+EIzeMp4UrSzkExM9mb19s2OAB36bU9zJNfX4injMW+VCljkhwJ936wLwc+Rn948innN1fcnsT3yXe8lQNjzTpy'
    'BtvHXayhuBj811s+OU9yXW98YLd9lqXSna5L7nGeyZ5unuGezp5x7h7OfFpPlld2otybZF8TeWUO2UWuxDuspLpIe6Ua7IH4y8jl'
    '3+3N7lvqfxcYGWwYDAvuCbY3D9vp8Sil6LowhNL7U/mNOpYuy4vd9kF7lSiI90DhJ3lGpYZSQLnEOc/AupIWj1D/a4AR+I8sIlNE'
    'dRktexNHf8M4PIi9sBmOwb+JmzNSb7ovQ0nvw0kXtYmC6xDVXUPEAN4lJ8xLlTOVMlwC5cL/MJpS4SQ6ezkdcQd3YXei8GHkpf3p'
    'mCHwB+liLNXJD7ryDvxC+lLhAuWfTZiIBaAquVg4XMGJ2IbOO0TrP4cSRH8I4hqcRyNLJE59SZpKIQ89CEfgMPnzI8oX8bAH6pNS'
    'n9I5G3E6jbQpqXcDXaMbZYx8VHkZIIbU/IWusZ0S5XPKZgarzXvz0bwTj2P9KK0G6Wo1YB3Gy9OyMhanfFWDb+P1+SYWyQ7TGJAq'
    'fYt8JO7Z8dYCa6NV2d4ljmMsu6rcUZ+qudUcSo5faZdoci65fGWsiVMhXCmpe53n3LU9N9zt3M/d4SF5QmXIaHc3LRtGG0sDL4ND'
    '7WJwgh9WtlB3yqGGakW0KcozlGZ9/8vksKSBidUTSyZWTdyT6EjO4GthlmFDnIfDIqN6p46MzB9a3tGGNRBRgrhaK+k5Fr4x8n7q'
    'vulbZE2Xp3FBKFytwJmcdTLdSvNX5Njwgp7L6ltrf/K3uJ6J4cZm9VDY7Mj6Ya/Um+a15NdxK2Jzft/3Kd2bD09b/ffwydmXo96f'
    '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'
    '9pjlecJzskcb8w+ZSBVZR3abOdl2No/eE3bjqF4e+eiKUU90ImuJjor7GGO0mmpL1yjnKUclR5I92d4WeG/s7Ons5OzvPOaMdi1W'
    'T2kL9M/6HT1Kv6EN0KK06dpLrYP+Vm9hbDfeG3n4aKjsetEESWsrLQzU3mW/WRy7xVZm/w5mJr0Bpe1CI5CpBClA+9O/aSYNgU4q'
    '7Ae9ROfT6vQZePCeqI98s4bP4Vv4dXTSB34MaT6St0CSHyiKAIlXSB9yERx7C+k9ErpfCzh8Qwh1X2N+LEkUM6CVJhJBp7ENUl75'
    'm5TIplAzsYqXfIRYTa7S4awKC6XzRXX+wTjBm5HbtAYrTzN5J72xWt9V2rXd1V6drC02LpApci/zbfNnebg47hpsH+qYq8+WxnpU'
    '9Jpm/W25ZJpm8reYPbd5JlnGKivobH5SP6qdRipKcH52/dBrUqa8UfIxu6tjarGfIz91/Tj4W7+kR87l8iavJr4VvA9ZDslXpXum'
    'yl6R/s7ATkFJgX8Gb8rzd6GPJeeXH1TRXGFj2W+l40uejvDNW8Aa5bImFYhflP6enPCdEFLCP4OWStU/JcQGPlvw1PbkzOORjzOf'
    'aq/Gf54W1z5pZ3K95E3JbdKa2fqrKfoDzctZKysqs6ujMfH1uhDapsDywscLnM1l8TkoDdc1l69+m8Qor+BENlqCzR+VGPkQayv8'
    'tLqO+rYZNk9HBedOR1+bNfNJhr+9pz5UamaJt9RRKorlrkX2l/b1rlxGkpiNXi/Ogthl+p4MF5+NBD3C2MufkevsvLRYWoXqO0hP'
    'OoW9kjR5hdJVmSkPkxazQmwGOyZ1VDRTT0tHjzseXzziPb56LPf4bQnATLxNdZTD8k8phoXQ0SKUzzEyDE9k5yA6nCrUQn7xZ8Y5'
    '/YC2H34+0plmf2dzZA3I6pH1Jmu/7bD9nuOcs4lri+uLK0Kdr+bWLmul9PZ6Yz2PnqX56JN1P+O4URe40nk78UzMJ4NoNBsqNZG/'
    'yeWUokqs3FV+KUVJsawlO01z03XZvz3fGbx4DQk9gP5Jv9Cu6KUZ7Iv7d7fFJ94XbrU3n80387+B1wBRXniJ3bwU9+F7uUucobWl'
    'NGmSlElTRQSvbPQzlvBy5DDtx6zsNiksfhnnjFt8JSnEFrFO9Bv311+7zjq3O8Ncma7W2n4jguZXmMXfslDuxvM4X2aNte/U38g3'
    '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'
)

_greeting_sound = None

def play_startup_greeting():
    """Play the embedded greeting; silently skip audio if the mixer is unavailable."""
    global _greeting_sound
    try:
        if not pygame.mixer.get_init():
            pygame.mixer.init()
        wav_data = zlib.decompress(base64.b64decode("".join(_HELLO_FRIEND_Z)))
        _greeting_sound = pygame.mixer.Sound(file=io.BytesIO(wav_data))
        _greeting_sound.set_volume(0.82)
        _greeting_sound.play()
    except (pygame.error, OSError, ValueError, zlib.error):
        pass


def main():
    pygame.init()
    pygame.display.set_caption("Core Tools | Elliot Alderson")
    screen = pygame.display.set_mode((WIDTH, HEIGHT))
    play_startup_greeting()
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

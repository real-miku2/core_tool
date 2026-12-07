#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Elliot Alderson // Core Tools — Login + Matrix Boot + HUD + Network/OSINT/Utilities
Run: python3 core_tool.py
Deps: pip install pygame dnspython (optional: pyttsx3, scapy)
"""
import os
import re
import sys
import ssl
import json
import time
import base64
import random
import socket
import shutil
import codecs
import hashlib
import colorsys
import ipaddress
import threading
import subprocess
import urllib.parse
import urllib.error
import urllib.request
from queue import Queue
from datetime import datetime, timezone
import pygame

WIDTH, HEIGHT = 1000, 650
FONT_SIZE = 20
FPS = 30
RAIN_DURATION_MS = 2600
EXIT_DURATION_MS = 800

BG_COLOR = (0, 0, 0)
RED_BRIGHT = (255, 70, 90)
RED_MAIN = (255, 0, 51)
RED_DIM = (90, 0, 20)
WHITE = (255, 255, 255)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
API_FILE = os.path.join(BASE_DIR, "api_keys.json")
WIFI_WORDLIST = os.path.join(BASE_DIR, "BIG-WPA-LIST-2")

DEFAULT_API = {
    "virustotal": "",
    "abstract_email": "",
    "abuseipdb": "",
    "urlscan": "",
    "numverify": "",
}


def load_keys():
    data = dict(DEFAULT_API)
    if os.path.exists(API_FILE):
        try:
            with open(API_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    data.update(loaded)
        except Exception:
            pass
    return data


API = load_keys()


def save_keys():
    try:
        with open(API_FILE, "w", encoding="utf-8") as f:
            json.dump(API, f, indent=2)
    except Exception:
        pass


def play_login_voice_async(phrase="Elliot Alderson Core Tools"):
    """Optional TTS sound hook; safely no-ops if pyttsx3 is unavailable."""
    def _worker():
        try:
            import pyttsx3
            engine = pyttsx3.init()
            engine.setProperty("rate", 145)
            engine.setProperty("volume", 0.9)
            engine.say(phrase)
            engine.runAndWait()
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


THEMES = {
    "default": ((255, 70, 90), (255, 0, 51), (90, 0, 20)),
    "red": ((255, 70, 90), (255, 0, 51), (90, 0, 20)),
    "blue": ((90, 190, 255), (0, 115, 255), (0, 35, 90)),
    "green": ((100, 255, 150), (0, 190, 85), (0, 65, 30)),
    "yellow": ((255, 235, 100), (245, 190, 0), (100, 75, 0)),
    "rainbow": ((255, 70, 90), (255, 0, 51), (90, 0, 20)),
}

LANGUAGES = ["English", "Italiano", "Русский", "Polski", "Español", "Français"]

UI_TEXT = {
    "English": {
        "settings": "SETTINGS", "theme": "Theme", "language": "Language",
        "back": "ESC: back", "hint": "UP/DOWN: select   LEFT/RIGHT: change   ENTER: toggle",
        "network": "NETWORK", "osint": "OSINT", "utilities": "UTILITIES",
    },
    "Italiano": {
        "settings": "IMPOSTAZIONI", "theme": "Tema", "language": "Lingua",
        "back": "ESC: indietro", "hint": "SU/GIU: seleziona   SINISTRA/DESTRA: cambia   INVIO: cambia",
        "network": "RETE", "osint": "OSINT", "utilities": "STRUMENTI",
    },
    "Русский": {
        "settings": "НАСТРОЙКИ", "theme": "Тема", "language": "Язык",
        "back": "ESC: назад", "hint": "ВВЕРХ/ВНИЗ: выбор   ВЛЕВО/ВПРАВО: изменить",
        "network": "СЕТЬ", "osint": "OSINT", "utilities": "УТИЛИТЫ",
    },
    "Polski": {
        "settings": "USTAWIENIA", "theme": "Motyw", "language": "Język",
        "back": "ESC: wstecz", "hint": "GÓRA/DÓŁ: wybierz   LEWO/PRAWO: zmień",
        "network": "SIEĆ", "osint": "OSINT", "utilities": "NARZĘDZIA",
    },
    "Español": {
        "settings": "AJUSTES", "theme": "Tema", "language": "Idioma",
        "back": "ESC: volver", "hint": "ARRIBA/ABAJO: elegir   IZQ./DER.: cambiar",
        "network": "RED", "osint": "OSINT", "utilities": "UTILIDADES",
    },
    "Français": {
        "settings": "PARAMÈTRES", "theme": "Thème", "language": "Langue",
        "back": "ESC : retour", "hint": "HAUT/BAS : choisir   GAUCHE/DROITE : modifier",
        "network": "RÉSEAU", "osint": "OSINT", "utilities": "OUTILS",
    },
}

NETWORK_TOOLS = [
    ("Network Scan",            "scan subnet hosts"),
    ("Device Discovery",        "ARP / mDNS / SSDP sweep"),
    ("Traffic Analysis",        "sniff & parse packets"),
    ("Stress Testing",          "controlled load / rate probe"),
    ("Netcat / Socat",          "raw TCP/UDP relay & listener"),
    ("Brute WiFi",              "WPA handshake / wordlist runner"),
    ("Vuln Scanners",           "port & service banner probing"),
    ("Local Network Info",      "local IP and hostname details"),
    ("TCP Latency Probe",       "single-connection response timing"),
    ("Traceroute",              "trace the route to a host"),
    ("Gateway Discovery",       "show the system default gateway"),
    ("DDoS Load Test",          "multi-thread TCP load test"),
    ("Public IP Lookup",        "public egress IP and ASN metadata"),
    ("DNS Record Lookup",       "resolve A, AAAA, MX, NS and TXT records"),
    ("HTTP Reachability",       "check HTTP status, redirects and response time"),
    ("TCP Port Check",          "check one TCP port on an authorized host"),
]

OSINT_TOOLS = [
    ("Domain / DNS / Web Infra", "DNS resolution, IP, reverse & web check"),
    ("People / Username / Social", "handle & profile correlation"),
    ("Discord Lookup by ID",       "Discord snowflake / account creation info"),
    ("Creds & Breaches",          "leaked credential lookup"),
    ("VirusTotal",               "file / URL / hash reputation"),
    ("Abstract Email",           "email validation & risk"),
    ("AbuseIPDB",                "IP reputation & reports"),
    ("URLScan",                  "webpage scan & screenshot"),
    ("NumVerify",                "phone number validation"),
    ("HTTP Security Headers",    "audit common browser security headers"),
    ("RDAP Domain Lookup",       "domain registration metadata"),
    ("SPF / DMARC Audit",        "email-domain anti-spoofing records"),
    ("DNSSEC Check",             "inspect DNSSEC DNSKEY and DS records"),
    ("TLS Certificate Inspector", "inspect a host TLS certificate"),
    ("Certificate Transparency", "search public TLS certificate records"),
]

UTILITIES = [
    ("Base64 Encode", "text -> base64"), ("Base64 Decode", "base64 -> text"),
    ("Base32 Encode", "text -> base32"), ("Base32 Decode", "base32 -> text"),
    ("Hex Encode", "text -> hex"), ("Hex Decode", "hex -> text"),
    ("URL Encode", "text -> url-encoded"), ("URL Decode", "url-encoded -> text"),
    ("MD5 Hash", "text -> md5"), ("SHA256 Hash", "text -> sha256"),
    ("ROT13", "rotate 13"), ("Reverse String", "reverse text"),
    ("Password Strength", "score a password"), ("Char / Word Count", "count chars/words/lines"),
]

state = {
    "mode": "login",
    "login_user": "elliot",
    "login_key": "",
    "login_field": 0,
    "login_msg": "ENTER OPERATOR HANDLE & ACCESS KEY (ENTER TO LOGIN)",
    "login_voiced": False,
    "tool": None,
    "util_sel": 0,
    "tool_start": 0,
    "tool_done": False,
    "tool_results": [],
    "tool_status": "",
    "util_input": "",
    "util_output": "",
    "util_ran": False,
    "panel": 0,
    "sel": 0,
    "scroll": 0,
    "running_thread": None,
    "input_prompt": None,
    "input_value": "",
    "input_active": False,
    "input_fields": [],
    "input_field_idx": 0,
    "multi_input": False,
    "_pending": None,
    "theme": "default",
    "language": "English",
    "settings_sel": 0,
    "panel_scroll": [0, 0],
}


def apply_theme():
    global RED_BRIGHT, RED_MAIN, RED_DIM
    RED_BRIGHT, RED_MAIN, RED_DIM = THEMES.get(state["theme"], THEMES["default"])


def update_theme_colors():
    global RED_BRIGHT, RED_MAIN, RED_DIM
    if state["theme"] != "rainbow":
        return
    hue = (time.time() * 0.22) % 1.0
    r, g, b = colorsys.hsv_to_rgb(hue, 0.78, 1.0)
    RED_BRIGHT = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.035) % 1.0, 1.0, 0.82)
    RED_MAIN = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.035) % 1.0, 0.9, 0.34)
    RED_DIM = (int(r * 255), int(g * 255), int(b * 255))


def ui_label(key):
    return UI_TEXT.get(state["language"], UI_TEXT["English"]).get(key, key)


def draw_login_screen(screen, fonts):
    f, big, small = fonts
    if not state["login_voiced"]:
        state["login_voiced"] = True
        play_login_voice_async("Elliot Alderson Core Tools")

    screen.fill((5, 5, 8))
    # Subtle animated glitch scan bar
    bar_y = int((time.time() * 140) % HEIGHT)
    pygame.draw.rect(screen, RED_DIM, pygame.Rect(0, bar_y, WIDTH, 4))

    box = pygame.Rect(WIDTH // 2 - 280, HEIGHT // 2 - 165, 560, 330)
    pygame.draw.rect(screen, RED_MAIN, box, 2)

    title = big.render("ELLIOT ALDERSON // CORE TOOLS", True, RED_BRIGHT)
    screen.blit(title, title.get_rect(center=(WIDTH // 2, box.y + 38)))

    sub = small.render("AUTHENTICATION REQUIRED", True, RED_MAIN)
    screen.blit(sub, sub.get_rect(center=(WIDTH // 2, box.y + 68)))

    cursor = "|" if (pygame.time.get_ticks() // 450) % 2 == 0 else ""
    fields = [
        ("OPERATOR", state["login_user"] or "elliot", False),
        ("ACCESS KEY", "*" * len(state["login_key"]), True),
    ]

    fy = box.y + 98
    for idx, (lbl, shown, _) in enumerate(fields):
        active = state["login_field"] == idx
        screen.blit(small.render(lbl, True, RED_BRIGHT if active else RED_MAIN), (box.x + 40, fy))
        inp_rect = pygame.Rect(box.x + 40, fy + 20, box.width - 80, 32)
        pygame.draw.rect(screen, RED_BRIGHT if active else RED_MAIN, inp_rect, 2)
        txt = shown + (cursor if active else "")
        screen.blit(f.render(txt, True, WHITE if active else RED_MAIN), (inp_rect.x + 10, inp_rect.y + 6))
        fy += 68

    status_surf = small.render(state["login_msg"], True, RED_BRIGHT)
    screen.blit(status_surf, status_surf.get_rect(center=(WIDTH // 2, box.bottom - 52)))

    help_surf = small.render("[TAB] switch field   [ENTER] login   [ESC] quit", True, RED_DIM)
    screen.blit(help_surf, help_surf.get_rect(center=(WIDTH // 2, box.bottom - 24)))


def boot_intro(screen, clock):
    import math
    RAIN_DURATION_MS_LOCAL = RAIN_DURATION_MS
    EXIT_DURATION_MS_LOCAL = EXIT_DURATION_MS
    INTRO_BG = (4, 2, 10)

    def hsv(h, s, v):
        r, g, b = colorsys.hsv_to_rgb(h % 1.0, s, v)
        return int(r * 255), int(g * 255), int(b * 255)

    rain_font = pygame.font.SysFont("couriernew", FONT_SIZE, bold=True)
    title_font = pygame.font.SysFont("couriernew", 64, bold=True)
    sub_font = pygame.font.SysFont("couriernew", 20, bold=True)
    prompt_font = pygame.font.SysFont("couriernew", 22, bold=True)

    charset = "01" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ#$%&*<>/\\"
    cols = max(1, WIDTH // FONT_SIZE)
    drops = [random.randint(-30, 0) for _ in range(cols)]
    col_hue = [random.random() for _ in range(cols)]
    col_speed = [random.uniform(0.6, 1.3) for _ in range(cols)]

    fade_surface = pygame.Surface((WIDTH, HEIGHT))
    fade_surface.set_alpha(34)
    fade_surface.fill(INTRO_BG)

    start_ticks = pygame.time.get_ticks()
    show_banner = False
    banner_alpha = 0
    pulse_t = 0.0
    hue_shift = 0.0
    exiting = False
    exit_start = None

    while True:
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                pygame.quit()
                sys.exit()
            elif event.type == pygame.KEYDOWN:
                if event.key in (pygame.K_ESCAPE, pygame.K_q):
                    pygame.quit()
                    sys.exit()
                elif event.key == pygame.K_SPACE:
                    show_banner = True
                elif event.key in (pygame.K_RETURN, pygame.K_KP_ENTER) and not exiting:
                    exiting = True
                    exit_start = pygame.time.get_ticks()

        if pygame.time.get_ticks() - start_ticks > RAIN_DURATION_MS_LOCAL:
            show_banner = True

        hue_shift += 0.0016
        screen.blit(fade_surface, (0, 0))

        speed_mult = 1.0
        if exiting and exit_start is not None:
            speed_mult = 1.0 + 3.0 * min(1.0, (pygame.time.get_ticks() - exit_start) / EXIT_DURATION_MS_LOCAL)

        for i in range(cols):
            x = i * FONT_SIZE
            y = drops[i] * FONT_SIZE
            lead_color = hsv((col_hue[i] + hue_shift) % 1.0, 0.35, 1.0)
            screen.blit(rain_font.render(random.choice(charset), True, lead_color), (x, y))

            trail_hue = (col_hue[i] + hue_shift + 0.02) % 1.0
            screen.blit(rain_font.render(random.choice(charset), True, hsv(trail_hue, 0.95, 0.9)), (x, y - FONT_SIZE))
            screen.blit(rain_font.render(random.choice(charset), True, hsv(trail_hue, 0.9, 0.35)), (x, y - 2 * FONT_SIZE))

            if y > HEIGHT and random.random() > 0.94:
                drops[i] = 0
                col_hue[i] = random.random()
            else:
                drops[i] += col_speed[i] * speed_mult

        if show_banner:
            pulse_t += 0.09
            banner_alpha = min(255, banner_alpha + 10)
            pulse = 0.5 + 0.5 * math.sin(pulse_t)

            title_surf = title_font.render("CORE TOOLS", True, RED_BRIGHT)
            title_rect = title_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 - 16))
            title_surf.set_alpha(banner_alpha)
            screen.blit(title_surf, title_rect)

            op_name = (state["login_user"] or "elliot").upper()
            sub_surf = sub_font.render(f"OPERATOR: {op_name} // ELLIOT ALDERSON MODE", True, hsv((hue_shift * 3) % 1.0, 0.5, 1.0))
            sub_surf.set_alpha(banner_alpha)
            screen.blit(sub_surf, sub_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 + 42)))

            if (pygame.time.get_ticks() // 450) % 2 == 0:
                prompt_surf = prompt_font.render("Press ENTER to launch", True, WHITE)
                screen.blit(prompt_surf, prompt_surf.get_rect(center=(WIDTH // 2, HEIGHT // 2 + 96)))

        if exiting and exit_start is not None:
            exit_t = min(1.0, (pygame.time.get_ticks() - exit_start) / EXIT_DURATION_MS_LOCAL)
            black = pygame.Surface((WIDTH, HEIGHT))
            black.set_alpha(int(255 * (exit_t ** 1.4)))
            black.fill((0, 0, 0))
            screen.blit(black, (0, 0))
            if exit_t >= 1.0:
                break

        pygame.display.flip()
        clock.tick(60)


def draw_settings_button(screen, font):
    rect = pygame.Rect(12, 10, 142, 28)
    pygame.draw.rect(screen, RED_MAIN, rect, 2)
    screen.blit(font.render("[F] SETTINGS", True, RED_BRIGHT), (rect.x + 8, rect.y + 5))
    return rect


def draw_settings(screen, fonts):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    screen.blit(big.render(ui_label("settings"), True, RED_BRIGHT), (20, 58))
    options = [ui_label("theme"), ui_label("language")]
    values = [state["theme"].upper(), state["language"]]
    y = 130
    for i, label in enumerate(options):
        active = i == state["settings_sel"]
        color = RED_BRIGHT if active else RED_MAIN
        screen.blit(f.render(("> " if active else "  ") + f"{label} : {values[i]}", True, color), (40, y))
        y += 48
    screen.blit(small.render(ui_label("hint"), True, RED_DIM), (20, HEIGHT - 48))
    screen.blit(small.render(ui_label("back"), True, RED_DIM), (20, HEIGHT - 24))


def draw_hud(screen, fonts):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    draw_settings_button(screen, f)
    op = (state["login_user"] or "elliot").lower()
    title_surf = big.render(f"CORE TOOLS  [{op}]", True, RED_BRIGHT)
    screen.blit(title_surf, title_surf.get_rect(center=(WIDTH // 2, 24)))
    y = 52

    panel_w = (WIDTH - 60) // 2
    panels = [(ui_label("network"), NETWORK_TOOLS), (ui_label("osint"), OSINT_TOOLS)]
    for pi, (pname, tools) in enumerate(panels):
        px = 20 + pi * (panel_w + 20)
        rect = pygame.Rect(px, y, panel_w, HEIGHT - y - 70)
        pygame.draw.rect(screen, RED_MAIN, rect, 2)
        screen.blit(f.render(f"[ {pname} ]", True, RED_BRIGHT), (px + 8, y + 6))
        list_top = y + 30
        list_bottom = rect.bottom - 8
        row_height = 38
        visible_rows = max(1, (list_bottom - list_top) // row_height)
        max_scroll = max(0, len(tools) - visible_rows)

        if pi == state["panel"]:
            if state["sel"] < state["panel_scroll"][pi]:
                state["panel_scroll"][pi] = state["sel"]
            elif state["sel"] >= state["panel_scroll"][pi] + visible_rows:
                state["panel_scroll"][pi] = state["sel"] - visible_rows + 1
        state["panel_scroll"][pi] = max(0, min(max_scroll, state["panel_scroll"][pi]))

        old_clip = screen.get_clip()
        screen.set_clip(pygame.Rect(px + 3, list_top, panel_w - 8, list_bottom - list_top))
        first = state["panel_scroll"][pi]
        last = min(len(tools), first + visible_rows)
        for i in range(first, last):
            name, desc = tools[i]
            ry = list_top + (i - first) * row_height
            active = (pi == state["panel"] and i == state["sel"])
            color = RED_BRIGHT if active else RED_MAIN
            screen.blit(f.render(f"{'>' if active else ' '} {name}", True, color), (px + 6, ry))
            screen.blit(small.render(f"    {desc}", True, RED_DIM if not active else RED_MAIN), (px + 6, ry + 16))
        screen.set_clip(old_clip)

        if len(tools) > visible_rows:
            track = pygame.Rect(rect.right - 8, list_top, 3, list_bottom - list_top)
            pygame.draw.rect(screen, RED_DIM, track)
            thumb_h = max(18, int(track.height * visible_rows / len(tools)))
            thumb_y = track.y + int((track.height - thumb_h) * state["panel_scroll"][pi] / max(1, max_scroll))
            pygame.draw.rect(screen, RED_BRIGHT if pi == state["panel"] else RED_MAIN,
                             pygame.Rect(track.x, thumb_y, track.width, thumb_h))

    uy = HEIGHT - 62
    uc = RED_BRIGHT if state["panel"] == 2 else RED_MAIN
    screen.blit(f.render(f"{'>' if state['panel'] == 2 else ' '} [ U ] UTILITIES  (encode/decode, hashes, password strength, ...)", True, uc), (20, uy))
    hint_surf = small.render("[UP/DOWN] move   [TAB] switch panel   [ENTER] select   [F] settings   [ESC] quit", True, RED_DIM)
    screen.blit(hint_surf, hint_surf.get_rect(center=(WIDTH // 2, HEIGHT - 16)))


def draw_tool(screen, fonts, tool_name):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    screen.blit(big.render(tool_name, True, RED_BRIGHT), (20, 20))

    if state["multi_input"]:
        y = 56
        screen.blit(f.render("Multi-field input — fill all, then ENTER on last", True, RED_MAIN), (20, y))
        y += 24
        for i, (label, val) in enumerate(state["input_fields"]):
            active = i == state["input_field_idx"]
            col = RED_BRIGHT if active else RED_MAIN
            screen.blit(small.render(label, True, col), (20, y))
            y += 16
            boxr = pygame.Rect(20, y, WIDTH - 40, 24)
            pygame.draw.rect(screen, RED_MAIN, boxr, 2)
            disp = val + ("|" if active and (pygame.time.get_ticks() // 500) % 2 == 0 else "")
            screen.blit(small.render(disp, True, RED_BRIGHT if active else RED_DIM), (26, y + 4))
            y += 32
        screen.blit(small.render("[TAB] next field   [ENTER] run   [ESC] back", True, RED_DIM), (20, HEIGHT - 24))
        return

    if state["input_active"]:
        screen.blit(f.render(state["input_prompt"] or "Input:", True, RED_MAIN), (20, 60))
        boxr = pygame.Rect(20, 82, WIDTH - 40, 28)
        pygame.draw.rect(screen, RED_MAIN, boxr, 2)
        inp_surf = f.render(state["input_value"] + ("|" if (pygame.time.get_ticks() // 500) % 2 == 0 else " "), True, RED_BRIGHT)
        screen.blit(inp_surf, (26, 86))
        screen.blit(small.render("Type input, ENTER to run, ESC back", True, RED_DIM), (20, 118))
        return

    if not state["tool_do
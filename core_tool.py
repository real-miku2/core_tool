#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HUD Toolkit — Green digit rain boot + optional login + Network/OSINT/Utilities HUD.
Run: python3 core_tool.py
Deps: pip install pygame dnspython (optional: scapy)
Keys: Arrows move, Tab switch panel/field, Enter select/run, F settings, ESC back/quit
"""

import base64
import codecs
import colorsys
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from queue import Empty, Queue

import pygame

WIDTH, HEIGHT = 1000, 650
FONT_SIZE = 20
FPS = 30
BG_COLOR = (0, 0, 0)

GREEN_BRIGHT = (140, 255, 165)
GREEN_MAIN = (0, 210, 85)
GREEN_DIM = (0, 75, 30)
WHITE = (255, 255, 255)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
API_FILE = os.path.join(BASE_DIR, "api_keys.json")
SESSION_FILE = os.path.join(BASE_DIR, "session.json")

DEFAULT_API = {
    "virustotal": "",
    "abstract_email": "",
    "abuseipdb": "",
    "urlscan": "",
    "numverify": "",
    "hibp": "",
}

THEMES = {
    "green": ((140, 255, 165), (0, 210, 85), (0, 75, 30)),
    "red": ((255, 95, 110), (225, 20, 50), (85, 0, 20)),
    "blue": ((110, 205, 255), (0, 130, 255), (0, 45, 95)),
    "yellow": ((255, 240, 120), (235, 185, 0), (95, 70, 0)),
    "rainbow": ((140, 255, 165), (0, 210, 85), (0, 75, 30)),
}

LANGUAGES = ["English", "Italiano", "Русский", "Polski", "Español", "Français"]

UI_TEXT = {
    "English": {
        "settings": "SETTINGS",
        "theme": "Theme",
        "language": "Language",
        "credits": "Credits",
        "back": "ESC: back",
        "hint": "UP/DOWN: select   LEFT/RIGHT: change   ENTER: open",
        "network": "NETWORK",
        "osint": "OSINT",
        "utilities": "UTILITIES",
    },
    "Italiano": {
        "settings": "IMPOSTAZIONI",
        "theme": "Tema",
        "language": "Lingua",
        "credits": "Crediti",
        "back": "ESC: indietro",
        "hint": "SU/GIU: seleziona   SINISTRA/DESTRA: cambia   INVIO: apri",
        "network": "RETE",
        "osint": "OSINT",
        "utilities": "STRUMENTI",
    },
    "Русский": {
        "settings": "НАСТРОЙКИ",
        "theme": "Тема",
        "language": "Язык",
        "credits": "Авторы",
        "back": "ESC: назад",
        "hint": "ВВЕРХ/ВНИЗ: выбор   ВЛЕВО/ВПРАВО: изменить   ENTER: открыть",
        "network": "СЕТЬ",
        "osint": "OSINT",
        "utilities": "УТИЛИТЫ",
    },
    "Polski": {
        "settings": "USTAWIENIA",
        "theme": "Motyw",
        "language": "Język",
        "credits": "Autorzy",
        "back": "ESC: wstecz",
        "hint": "GÓRA/DÓŁ: wybierz   LEWO/PRAWO: zmień   ENTER: otwórz",
        "network": "SIEĆ",
        "osint": "OSINT",
        "utilities": "NARZĘDZIA",
    },
    "Español": {
        "settings": "AJUSTES",
        "theme": "Tema",
        "language": "Idioma",
        "credits": "Créditos",
        "back": "ESC: volver",
        "hint": "ARRIBA/ABAJO: elegir   IZQ./DER.: cambiar   ENTER: abrir",
        "network": "RED",
        "osint": "OSINT",
        "utilities": "UTILIDADES",
    },
    "Français": {
        "settings": "PARAMÈTRES",
        "theme": "Thème",
        "language": "Langue",
        "credits": "Crédits",
        "back": "ESC : retour",
        "hint": "HAUT/BAS : choisir   GAUCHE/DROITE : modifier   ENTRÉE : ouvrir",
        "network": "RÉSEAU",
        "osint": "OSINT",
        "utilities": "OUTILS",
    },
}

NETWORK_TOOLS = [
    ("Network Scan", "scan TCP ports across subnet hosts"),
    ("Device Discovery", "ARP table + mDNS / SSDP sweep"),
    ("Traffic Analysis", "sniff & summarize packets (scapy)"),
    ("Stress Testing", "bounded HTTP request rate check"),
    ("TCP Banner / Client", "connect to host:port & read response"),
    ("Local Network Info", "hostname, OS & interface addresses"),
    ("TCP Latency Probe", "single-connection handshake timing"),
    ("Traceroute", "trace route hops to a target host"),
    ("Gateway Discovery", "inspect default network gateway"),
    ("Public IP Lookup", "public egress IP & ISP/ASN info"),
    ("DNS Record Lookup", "resolve A, AAAA, MX, NS & TXT records"),
    ("HTTP Reachability", "check HTTP status, redirects & latency"),
    ("TCP Port Check", "check a single TCP port on a host"),
]

OSINT_TOOLS = [
    ("Domain / DNS / Web Infra", "DNS records, HTTP headers & TLS info"),
    ("People / Username / Social", "public profile URL reachability"),
    ("Discord Lookup by ID", "decode Discord snowflake metadata"),
    ("Creds & Breaches", "HIBP breach check & Gravatar hash"),
    ("VirusTotal", "URL / domain / IP reputation"),
    ("Abstract Email", "email deliverability & risk check"),
    ("AbuseIPDB", "IP reputation & report summary"),
    ("URLScan", "submit URL for public scan"),
    ("NumVerify", "phone number validation & carrier info"),
    ("HTTP Security Headers", "audit common browser security headers"),
    ("RDAP Domain Lookup", "domain registration & nameservers"),
    ("SPF / DMARC Audit", "email anti-spoofing TXT records"),
    ("DNSSEC Check", "inspect DNSKEY & DS records"),
    ("TLS Certificate Inspector", "inspect TLS cert, cipher & SANs"),
    ("Certificate Transparency", "search crt.sh historical SAN names"),
]

UTILITIES = [
    ("Base64 Encode", "text -> base64"),
    ("Base64 Decode", "base64 -> text"),
    ("Base32 Encode", "text -> base32"),
    ("Base32 Decode", "base32 -> text"),
    ("Hex Encode", "text -> hex"),
    ("Hex Decode", "hex -> text"),
    ("URL Encode", "text -> url-encoded"),
    ("URL Decode", "url-encoded -> text"),
    ("MD5 Hash", "text -> md5"),
    ("SHA256 Hash", "text -> sha256"),
    ("ROT13", "rotate 13"),
    ("Reverse String", "reverse text"),
    ("Password Strength", "score password entropy basics"),
    ("Char / Word Count", "count chars, words & lines"),
]

API = dict(DEFAULT_API)

state = {
    "mode": "login",
    "user_gmail": "",
    "username": "",
    "login_field": 0,
    "login_error": "",
    "tool": None,
    "util_sel": 0,
    "tool_done": False,
    "tool_results": [],
    "scroll": 0,
    "panel": 0,
    "sel": 0,
    "panel_scroll": [0, 0],
    "running_thread": None,
    "input_prompt": None,
    "input_value": "",
    "input_active": False,
    "input_fields": [],
    "input_field_idx": 0,
    "multi_input": False,
    "_pending": None,
    "theme": "green",
    "language": "English",
    "settings_sel": 0,
}

results_lock = threading.Lock()


def append_result(results, line):
    with results_lock:
        results.append(str(line))


def snapshot_results(results):
    with results_lock:
        return list(results)


def load_api_keys():
    """Load API keys from environment variables first, then api_keys.json."""
    keys = dict(DEFAULT_API)
    if os.path.exists(API_FILE):
        try:
            with open(API_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in keys:
                    if isinstance(data.get(k), str) and data[k].strip():
                        keys[k] = data[k].strip()
        except Exception:
            pass

    env_map = {
        "virustotal": ["VT_API_KEY", "VIRUSTOTAL_API_KEY"],
        "abstract_email": ["ABSTRACT_EMAIL_API_KEY", "ABSTRACT_API_KEY"],
        "abuseipdb": ["ABUSEIPDB_API_KEY"],
        "urlscan": ["URLSCAN_API_KEY"],
        "numverify": ["NUMVERIFY_API_KEY"],
        "hibp": ["HIBP_API_KEY"],
    }
    for key_name, env_vars in env_map.items():
        for ev in env_vars:
            val = os.getenv(ev, "").strip()
            if val:
                keys[key_name] = val
                break
    return keys


def save_api_keys(keys):
    with open(API_FILE, "w", encoding="utf-8") as f:
        json.dump(keys, f, indent=2)


def get_api_key(service_name):
    return API.get(service_name, "").strip()


def save_session(gmail, username):
    try:
        with open(SESSION_FILE, "w", encoding="utf-8") as f:
            json.dump({"gmail": gmail, "username": username}, f, indent=2)
    except Exception:
        pass


def load_session():
    if not os.path.exists(SESSION_FILE):
        return "", ""
    try:
        with open(SESSION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return str(data.get("gmail", "")).strip(), str(data.get("username", "")).strip()
    except Exception:
        pass
    return "", ""


def apply_theme():
    global GREEN_BRIGHT, GREEN_MAIN, GREEN_DIM
    GREEN_BRIGHT, GREEN_MAIN, GREEN_DIM = THEMES.get(state["theme"], THEMES["green"])


def update_theme_colors():
    global GREEN_BRIGHT, GREEN_MAIN, GREEN_DIM
    if state["theme"] != "rainbow":
        return
    hue = (time.time() * 0.2) % 1.0
    r, g, b = colorsys.hsv_to_rgb(hue, 0.75, 1.0)
    GREEN_BRIGHT = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.04) % 1.0, 1.0, 0.82)
    GREEN_MAIN = (int(r * 255), int(g * 255), int(b * 255))
    r, g, b = colorsys.hsv_to_rgb((hue + 0.04) % 1.0, 0.9, 0.35)
    GREEN_DIM = (int(r * 255), int(g * 255), int(b * 255))


def ui_label(key):
    return UI_TEXT.get(state["language"], UI_TEXT["English"]).get(key, key)


def green_rain_intro(screen, clock):
    """Green numbers-only falling rain animation with a clean skip/continue prompt."""
    rain_font = pygame.font.SysFont("couriernew", FONT_SIZE, bold=True)
    info_font = pygame.font.SysFont("couriernew", 16, bold=True)
    digits = string.digits
    cols = WIDTH // FONT_SIZE
    drops = [random.randint(-25, 0) for _ in range(cols)]
    speeds = [random.uniform(0.55, 1.25) for _ in range(cols)]

    fade = pygame.Surface((WIDTH, HEIGHT))
    fade.set_alpha(36)
    fade.fill(BG_COLOR)

    start_ms = pygame.time.get_ticks()
    min_show_ms = 2400

    while True:
        elapsed = pygame.time.get_ticks() - start_ms
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                pygame.quit()
                sys.exit()
            elif event.type == pygame.KEYDOWN:
                if event.key in (pygame.K_ESCAPE, pygame.K_q):
                    pygame.quit()
                    sys.exit()
                elif event.key in (pygame.K_RETURN, pygame.K_KP_ENTER, pygame.K_SPACE):
                    if elapsed >= 400:
                        return

        if elapsed >= min_show_ms:
            return

        screen.blit(fade, (0, 0))
        for i in range(cols):
            x = i * FONT_SIZE
            y = drops[i] * FONT_SIZE

            ch_lead = random.choice(digits)
            screen.blit(rain_font.render(ch_lead, True, GREEN_BRIGHT), (x, y))

            ch_trail1 = random.choice(digits)
            screen.blit(rain_font.render(ch_trail1, True, GREEN_MAIN), (x, y - FONT_SIZE))

            ch_trail2 = random.choice(digits)
            screen.blit(rain_font.render(ch_trail2, True, GREEN_DIM), (x, y - 2 * FONT_SIZE))

            if y > HEIGHT and random.random() > 0.92:
                drops[i] = 0
            else:
                drops[i] += speeds[i]

        prompt = info_font.render("[ENTER / SPACE to skip]", True, GREEN_DIM)
        screen.blit(prompt, prompt.get_rect(bottomright=(WIDTH - 16, HEIGHT - 12)))

        pygame.display.flip()
        clock.tick(60)


def draw_login(screen, fonts):
    """Optional login screen: Gmail, Username, Login button, and Skip button."""
    f, big, small = fonts
    screen.fill(BG_COLOR)

    title = big.render("LOGIN", True, GREEN_BRIGHT)
    screen.blit(title, title.get_rect(center=(WIDTH // 2, 95)))

    sub = small.render("Optional — enter Gmail & username to log in, or click Skip", True, GREEN_DIM)
    screen.blit(sub, sub.get_rect(center=(WIDTH // 2, 128)))

    labels = ["Gmail", "Username"]
    values = [state["user_gmail"], state["username"]]
    boxes = []

    for idx in range(2):
        y = 185 + idx * 95
        active_field = state["login_field"] == idx
        lbl_color = GREEN_BRIGHT if active_field else GREEN_MAIN
        screen.blit(f.render(labels[idx], True, lbl_color), (220, y - 26))

        box = pygame.Rect(220, y, 560, 38)
        pygame.draw.rect(screen, GREEN_BRIGHT if active_field else GREEN_MAIN, box, 2)
        cursor = "|" if active_field and (pygame.time.get_ticks() // 500) % 2 == 0 else ""
        txt = f.render(values[idx] + cursor, True, GREEN_BRIGHT if active_field else GREEN_MAIN)
        screen.blit(txt, (box.x + 10, box.y + 9))
        boxes.append(box)

    login_btn = pygame.Rect(290, 395, 180, 42)
    skip_btn = pygame.Rect(530, 395, 180, 42)

    login_active = state["login_field"] == 2
    skip_active = state["login_field"] == 3

    pygame.draw.rect(screen, GREEN_BRIGHT if login_active else GREEN_MAIN, login_btn, 2)
    pygame.draw.rect(screen, GREEN_BRIGHT if skip_active else GREEN_MAIN, skip_btn, 2)

    l_surf = f.render("LOGIN", True, GREEN_BRIGHT if login_active else GREEN_MAIN)
    s_surf = f.render("SKIP", True, GREEN_BRIGHT if skip_active else GREEN_MAIN)
    screen.blit(l_surf, l_surf.get_rect(center=login_btn.center))
    screen.blit(s_surf, s_surf.get_rect(center=skip_btn.center))

    if state["login_error"]:
        err = small.render(state["login_error"], True, GREEN_BRIGHT)
        screen.blit(err, err.get_rect(center=(WIDTH // 2, 465)))

    hint = small.render("[TAB] next field   [ENTER] submit/skip   [ESC] quit", True, GREEN_DIM)
    screen.blit(hint, hint.get_rect(center=(WIDTH // 2, HEIGHT - 28)))
    return boxes[0], boxes[1], login_btn, skip_btn


def submit_login():
    gmail = state["user_gmail"].strip()
    username = state["username"].strip()
    if not gmail or "@" not in gmail or "." not in gmail.split("@")[-1]:
        state["login_error"] = "Please enter a valid Gmail address (or press Skip)."
        state["login_field"] = 0
        return
    if not username:
        state["login_error"] = "Please enter a username (or press Skip)."
        state["login_field"] = 1
        return
    state["user_gmail"] = gmail
    state["username"] = username
    state["login_error"] = ""
    save_session(gmail, username)
    state["mode"] = "hud"


def skip_login():
    state["login_error"] = ""
    state["mode"] = "hud"


def draw_settings_button(screen, font):
    rect = pygame.Rect(12, 10, 146, 28)
    pygame.draw.rect(screen, GREEN_MAIN, rect, 2)
    label = font.render("[F] SETTINGS", True, GREEN_BRIGHT)
    screen.blit(label, (rect.x + 8, rect.y + 5))
    return rect


def draw_settings(screen, fonts):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    screen.blit(big.render(ui_label("settings"), True, GREEN_BRIGHT), (20, 58))
    options = [ui_label("theme"), ui_label("language"), ui_label("credits")]
    values = [state["theme"].upper(), state["language"], ""]
    y = 130
    for i, label in enumerate(options):
        active = i == state["settings_sel"]
        color = GREEN_BRIGHT if active else GREEN_MAIN
        suffix = f" : {values[i]}" if values[i] else ""
        screen.blit(f.render(("> " if active else "  ") + label + suffix, True, color), (40, y))
        y += 48

    configured = [k for k, v in API.items() if v.strip()]
    api_info = f"API keys loaded ({len(configured)}/{len(API)}): env vars or api_keys.json"
    screen.blit(small.render(api_info, True, GREEN_DIM), (40, y + 18))

    screen.blit(small.render(ui_label("hint"), True, GREEN_DIM), (20, HEIGHT - 48))
    screen.blit(small.render(ui_label("back"), True, GREEN_DIM), (20, HEIGHT - 24))


def draw_credits(screen, fonts):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    title = big.render(ui_label("credits"), True, GREEN_BRIGHT)
    screen.blit(title, title.get_rect(center=(WIDTH // 2, 200)))
    author = f.render("Credits: Elliot Alderson", True, GREEN_BRIGHT)
    screen.blit(author, author.get_rect(center=(WIDTH // 2, 285)))
    screen.blit(small.render(ui_label("back"), True, GREEN_DIM), (20, HEIGHT - 24))


def draw_hud(screen, fonts):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    draw_settings_button(screen, f)

    header = big.render("HUD TOOLKIT", True, GREEN_BRIGHT)
    screen.blit(header, header.get_rect(center=(WIDTH // 2, 22)))

    if state["username"]:
        user_tag = small.render(f"User: {state['username']}", True, GREEN_MAIN)
        screen.blit(user_tag, user_tag.get_rect(right=WIDTH - 16, centery=24))

    y = 48
    panel_w = (WIDTH - 60) // 2
    panels = [(ui_label("network"), NETWORK_TOOLS), (ui_label("osint"), OSINT_TOOLS)]

    for pi, (pname, tools) in enumerate(panels):
        px = 20 + pi * (panel_w + 20)
        rect = pygame.Rect(px, y, panel_w, HEIGHT - y - 70)
        pygame.draw.rect(screen, GREEN_MAIN, rect, 2)
        screen.blit(f.render(f"[ {pname} ]", True, GREEN_BRIGHT), (px + 8, y + 6))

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
            active = pi == state["panel"] and i == state["sel"]
            color = GREEN_BRIGHT if active else GREEN_MAIN
            screen.blit(f.render(f"{'>' if active else ' '} {name}", True, color), (px + 6, ry))
            screen.blit(
                small.render(f"    {desc}", True, GREEN_DIM if not active else GREEN_MAIN),
                (px + 6, ry + 16),
            )
        screen.set_clip(old_clip)

        if len(tools) > visible_rows:
            track = pygame.Rect(rect.right - 8, list_top, 3, list_bottom - list_top)
            pygame.draw.rect(screen, GREEN_DIM, track)
            thumb_h = max(18, int(track.height * visible_rows / len(tools)))
            thumb_y = track.y + int(
                (track.height - thumb_h) * state["panel_scroll"][pi] / max(1, max_scroll)
            )
            pygame.draw.rect(
                screen,
                GREEN_BRIGHT if pi == state["panel"] else GREEN_MAIN,
                pygame.Rect(track.x, thumb_y, track.width, thumb_h),
            )

    uy = HEIGHT - 62
    uc = GREEN_BRIGHT if state["panel"] == 2 else GREEN_MAIN
    screen.blit(
        f.render(
            f"{'>' if state['panel'] == 2 else ' '} [ U ] UTILITIES  (encode/decode, hashes, password strength, word count)",
            True,
            uc,
        ),
        (20, uy),
    )
    foot = small.render(
        "[UP/DOWN] move   [TAB] switch panel   [ENTER] open   [F] settings   [ESC] quit",
        True,
        GREEN_DIM,
    )
    screen.blit(foot, foot.get_rect(center=(WIDTH // 2, HEIGHT - 16)))


def draw_tool(screen, fonts, tool_name):
    f, big, small = fonts
    screen.fill(BG_COLOR)
    screen.blit(big.render(tool_name, True, GREEN_BRIGHT), (20, 20))

    if state["multi_input"]:
        y = 58
        screen.blit(f.render("Multi-field input — fill fields, press ENTER on last", True, GREEN_MAIN), (20, y))
        y += 26
        for i, (label, val) in enumerate(state["input_fields"]):
            active = i == state["input_field_idx"]
            col = GREEN_BRIGHT if active else GREEN_MAIN
            screen.blit(small.render(
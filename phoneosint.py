#!/usr/bin/env python3
"""
===============================================================
                    ZYRO PHONE OSINT
                 RAW RECON ENGINE v6.0 (FINAL)
===============================================================
PURE RESULTS ONLY — no risk scores, no confidence labels.

MODULES (11):
  1.  NUMBER DECODER          all formats, validity, type, carrier, geo
  2.  TELECOM METADATA        NSN, MCC/MNC, dialling rules, area, UTC/local
  3.  API LOOKUPS (opt-in)    NumVerify, Google CSE, Twilio
  4.  MESSENGER PROBES        WhatsApp (wa.me og:image), Telegram redirect,
                              Viber / Signal / Skype deep-link artifacts
  5.  SPAM-DB DIRECT SCRAPE   tellows, spamcalls.net, shouldianswer
  6.  SOCIAL PLATFORM PROBES  Facebook / VK / X / Instagram endpoints
  7.  WAYBACK ARCHIVE         snapshot availability + CDX capture history
  8.  NEIGHBOUR SCAN          last-digit permutations vs spam DBs
  9.  CARRIER IP INTEL        carrier HQ DNS -> IP -> geo/ASN (ip-api)
 10.  MULTI-ENGINE SEARCH     DDG HTML/Lite, Bing, Mojeek, SearXNG + dorks
 11.  DIALING & REGULATORY    national/trunk prefixes, E.164 breakdown,
                              emergency numbers for region, ITU region

USAGE:
  python zyro.py                     interactive
  python zyro.py +639171234567       direct
  python zyro.py +639171234567 --json      machine-readable stdout JSON
  python zyro.py +639171234567 --quick     skip neighbour + wayback (fast)

ENV KEYS (optional): NUMVERIFY_API_KEY, GOOGLE_CSE_KEY, GOOGLE_CSE_ID,
  TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN

pip install requests phonenumbers
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import html
import json
import os
import re
import shutil
import socket
import sys
import textwrap
import time
import urllib.parse as up

from dataclasses import dataclass, field, asdict

import requests
import phonenumbers
from phonenumbers import carrier as ph_carrier
from phonenumbers import geocoder, timezone as ph_timezone

# ============================================================
# CONFIG
# ============================================================

VERSION = "6.0"
MAX_WORKERS = 12
TIMEOUT = (5, 12)
MAX_R = 8
MAX_SHOW = 40
IND = 2  # base indent

UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
HDRS = {"User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Connection": "close"}

SEARX = ["https://searx.be", "https://searx.tiekoetter.com", "https://priv.au"]

SOCIAL_SITES = ["facebook.com", "instagram.com", "x.com", "twitter.com",
                "linkedin.com", "t.me", "reddit.com", "tiktok.com", "vk.com"]
SPAM_SITES = ["tellows.com", "tellows.de", "shouldianswer.co.uk",
              "who-called.co.uk", "sync.me", "truecaller.com", "spamcalls.net"]
MARKET_SITES = ["olx.com", "craigslist.org", "gumtree.com", "carousell.com"]

CARRIER_DOMS = {
    "verizon": "verizon.com", "at&t": "att.com", "t-mobile": "t-mobile.com",
    "vodafone": "vodafone.com", "o2": "o2.co.uk", "ee": "ee.co.uk",
    "three": "three.co.uk", "orange": "orange.com", "sfr": "sfr.fr",
    "telekom": "telekom.de", "telefonica": "telefonica.com",
    "movistar": "movistar.es", "jio": "jio.com", "airtel": "airtel.in",
    "globe": "globe.com.ph", "smart": "smart.com.ph",
    "docomo": "nttdocomo.co.jp", "kddi": "au.com", "softbank": "softbank.jp",
    "china mobile": "chinamobileltd.com", "china unicom": "chinaunicom.com",
    "bell": "bell.ca", "rogers": "rogers.com", "telus": "telus.com",
    "telstra": "telstra.com.au", "optus": "optus.com.au",
    "singtel": "singtel.com", "telkomsel": "telkomsel.com",
    "mtn": "mtn.com", "safaricom": "safaricom.co.ke",
    "claro": "claro.com.br", "vivo": "vivo.com.br",
    "turkcell": "turkcell.com.tr", "mts": "mts.ru", "megafon": "megafon.ru",
    "kyivstar": "kyivstar.net", "beeline": "beeline.ru",
}

# ITU region + emergency numbers for common regions (public reference data)
REGION_INFO = {
    "PH": {"itu": "APAC (ITU Zone 3)", "emergency": "911 / 117",
           "national_prefix": "0", "trunk": "0"},
    "US": {"itu": "Americas (ITU Zone 2)", "emergency": "911",
           "national_prefix": "1", "trunk": "1"},
    "GB": {"itu": "Europe (ITU Zone 1)", "emergency": "999 / 112",
           "national_prefix": "0", "trunk": "0"},
    "IN": {"itu": "APAC (ITU Zone 3)", "emergency": "112",
           "national_prefix": "0", "trunk": "0"},
    "DE": {"itu": "Europe (ITU Zone 1)", "emergency": "112 / 110",
           "national_prefix": "0", "trunk": "0"},
    "AU": {"itu": "APAC (ITU Zone 3)", "emergency": "000 / 112",
           "national_prefix": "0", "trunk": "0"},
    "BR": {"itu": "Americas (ITU Zone 2)", "emergency": "190 / 192 / 193",
           "national_prefix": "0", "trunk": "0"},
    "RU": {"itu": "Europe/CIS", "emergency": "112 / 102",
           "national_prefix": "8", "trunk": "8"},
    "JP": {"itu": "APAC (ITU Zone 3)", "emergency": "110 / 119",
           "national_prefix": "0", "trunk": "0"},
    "CN": {"itu": "APAC (ITU Zone 3)", "emergency": "110 / 120 / 119",
           "national_prefix": "0", "trunk": "0"},
    "ZA": {"itu": "Africa (ITU Zone 4)", "emergency": "10111 / 112",
           "national_prefix": "0", "trunk": "0"},
    "MX": {"itu": "Americas (ITU Zone 2)", "emergency": "911",
           "national_prefix": "01", "trunk": "01"},
}

CC_MCC = {"1": "310-316 (NA)", "44": "234-235 (UK)", "63": "515 (PH)",
          "91": "404-406 (IN)", "49": "262 (DE)", "33": "208 (FR)",
          "34": "214 (ES)", "39": "222 (IT)", "61": "505 (AU)",
          "81": "440 (JP)", "82": "450 (KR)", "86": "460 (CN)",
          "55": "724 (BR)", "52": "334 (MX)", "7": "250 (RU)",
          "27": "655 (ZA)", "62": "510 (ID)", "90": "286 (TR)",
          "971": "420 (AE)", "966": "420 (SA)", "234": "621 (NG)",
          "254": "639 (KE)", "20": "602 (EG)", "380": "255 (UA)",
          "48": "260 (PL)", "31": "204 (NL)", "46": "240 (SE)"}

ENV = {k: os.getenv(k, "") for k in
       ["NUMVERIFY_API_KEY", "GOOGLE_CSE_KEY", "GOOGLE_CSE_ID",
        "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN"]}

# ============================================================
# ANSI + RENDER HELPERS
# ============================================================

R0, B, D = "\033[0m", "\033[1m", "\033[2m"
RED, GREEN, YELLOW, BLUE = "\033[91m", "\033[92m", "\033[93m", "\033[94m"
MAG, CYA, WHT = "\033[95m", "\033[96m", "\033[97m"
STRIP = False  # --no-color mode


def P(t, c=WHT, b=False):
    if STRIP:
        return t
    return (B if b else "") + c + t + R0


def clean(t):
    t = html.unescape(t or "")
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def short(t, m=80):
    t = t or ""
    return t if len(t) <= m else t[: m - 3] + "..."


def wrap(text, width, indent):
    """Word-wrap a long string to the terminal with a hanging indent."""
    return textwrap.fill(str(text), width=width,
                         initial_indent=" " * indent,
                         subsequent_indent=" " * indent)


def W():
    try:
        return max(72, min(130, shutil.get_terminal_size().columns))
    except Exception:
        return 80


def rule(c="="):
    return P(c * W(), BLUE, True)


def sec(title, num=None):
    w = W()
    label = f"{num}. {title}" if num else title
    print()
    print(P("+" + "-" * (w - 2) + "+", BLUE, True))
    print(P("| " + label.center(w - 4) + " |", BLUE, True))
    print(P("+" + "-" * (w - 2) + "+", BLUE, True))


def fld(name, value, width_label=26):
    """Aligned, wrapped key/value line."""
    val = str(value)
    if len(val) <= W() - width_label - 4:
        print("  " + P(name.ljust(width_label), D) + val)
    else:
        print("  " + P(name.ljust(width_label), D))
        print(wrap(val, W(), width_label + 2))


def spin(msg, dur=0.18):
    fr, end, i = "|/-\\", time.perf_counter() + dur, 0
    while time.perf_counter() < end:
        sys.stdout.write("\r  " + P(fr[i % 4], CYA, True) + " " + msg + "  ")
        sys.stdout.flush()
        time.sleep(0.05)
        i += 1
    sys.stdout.write("\r  " + P("OK", GREEN, True) + " " + msg + " " * 10 + "\n")
    sys.stdout.flush()


# ============================================================
# DATA
# ============================================================

@dataclass
class Hit:
    engine: str
    query: str
    title: str
    url: str
    snippet: str
    domain: str


@dataclass
class Probe:
    module: str
    target: str
    status: str
    data: dict = field(default_factory=dict)
    error: str = ""


@dataclass
class Src:
    name: str
    status: str
    count: int = 0
    error: str = ""


@dataclass
class Phone:
    raw: str = ""
    e164: str = ""
    national: str = ""
    intl: str = ""
    rfc: str = ""
    cc: str = ""
    region: str = ""
    country: str = ""
    numtype: str = ""
    carrier_name: str = ""
    geo: str = ""
    tzs: list = field(default_factory=list)
    utc: str = ""
    localtime: str = ""
    nsn: str = ""
    digits: str = ""
    ext: str = ""
    mcc: str = ""
    valid: bool = False
    possible: bool = False
    variants: list = field(default_factory=list)
    queries: list = field(default_factory=list)


@dataclass
class Report:
    phone: Phone = None
    hits: list = field(default_factory=list)
    probes: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    deep: list = field(default_factory=list)
    ip_intel: list = field(default_factory=list)
    reginfo: dict = field(default_factory=dict)
    elapsed: float = 0.0


TYPES = {getattr(phonenumbers.PhoneNumberType, n): n
         for n in ["FIXED_LINE", "MOBILE", "FIXED_LINE_OR_MOBILE",
                   "TOLL_FREE", "PREMIUM_RATE", "SHARED_COST", "VOIP",
                   "PERSONAL_NUMBER", "PAGER", "UAN", "VOICEMAIL"]}

# ============================================================
# DECODER
# ============================================================

def decode(raw: str) -> Phone:
    raw = raw.strip()
    if not raw.startswith("+"):
        raise ValueError("Use international format, e.g. +639171234567")
    if not re.fullmatch(r"\+[0-9().\-\s]+", raw):
        raise ValueError("Unsupported characters.")
    num = phonenumbers.parse(raw, None)
    p = Phone(raw=raw)
    f = phonenumbers.PhoneNumberFormat
    p.valid = phonenumbers.is_valid_number(num)
    p.possible = phonenumbers.is_possible_number(num)
    p.e164 = phonenumbers.format_number(num, f.E164)
    p.national = phonenumbers.format_number(num, f.NATIONAL)
    p.intl = phonenumbers.format_number(num, f.INTERNATIONAL)
    p.rfc = phonenumbers.format_number(num, f.RFC3966)
    p.cc = str(num.country_code)
    p.region = phonenumbers.region_code_for_number(num) or "N/A"
    p.country = geocoder.country_name_for_number(num, "en") or "N/A"
    p.numtype = TYPES.get(phonenumbers.number_type(num), "UNKNOWN")
    p.carrier_name = ph_carrier.name_for_number(num, "en") or "N/A"
    p.geo = geocoder.description_for_number(num, "en") or "N/A"
    p.tzs = list(ph_timezone.time_zones_for_number(num))
    p.nsn = phonenumbers.national_significant_number(num)
    p.ext = num.extension or "None"
    p.digits = re.sub(r"\D", "", p.e164)
    p.mcc = CC_MCC.get(p.cc, "")
    if p.tzs:
        try:
            import zoneinfo
            now = datetime.datetime.now(zoneinfo.ZoneInfo(p.tzs[0]))
            off = now.utcoffset().total_seconds()
            p.utc = (f"UTC{'+' if off >= 0 else '-'}"
                     f"{int(abs(off) // 3600):02d}:{int((abs(off) % 3600) // 60):02d}")
            p.localtime = now.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
    p.variants = list(dict.fromkeys(v.strip() for v in [
        p.e164, p.intl, p.national, p.rfc, p.digits, p.nsn,
        " ".join([p.digits[:3], p.digits[3:6], p.digits[6:]]),
        "-".join([p.digits[:3], p.digits[3:6], p.digits[6:]]),
    ] if v.strip()))
    p.queries = build_queries(p)
    return p


def build_queries(p: Phone) -> list:
    q = [f'"{v}"' for v in p.variants]
    if p.e164:
        q += [
            f'"{p.e164}" (phone OR contact OR mobile OR whatsapp)',
            f'"{p.e164}" (owner OR "belongs to" OR registered)',
            f'"{p.e164}" (scam OR spam OR fraud OR review)',
            f'"{p.e164}" (' + " OR ".join(f"site:{s}" for s in SOCIAL_SITES) + ")",
            f'"{p.e164}" (' + " OR ".join(f"site:{s}" for s in SPAM_SITES) + ")",
            f'"{p.nsn}" (' + " OR ".join(f"site:{s}" for s in MARKET_SITES) + ")",
            f'"{p.e164}" (site:pastebin.com OR site:justpaste.it)',
            f'"{p.e164}" (site:youtube.com OR site:tiktok.com OR site:reddit.com)',
        ]
    if p.country != "N/A":
        q.append(f'"{p.nsn}" "{p.country}"')
    return list(dict.fromkeys(q))


# ============================================================
# ENGINES
# ============================================================

def dom(u):
    try:
        h = (up.urlparse(u).hostname or "").lower()
        return h[4:] if h.startswith("www.") else h
    except Exception:
        return ""


def norm(u):
    if "duckduckgo.com/l/" in u:
        m = re.search(r"uddg=([^&]+)", u)
        if m:
            u = up.unquote(m.group(1))
    return up.unquote(html.unescape(u)).strip()


def _g(u, **kw):
    return requests.get(u, headers=HDRS, timeout=TIMEOUT, **kw)


def e_ddg(q):
    r = _g("https://html.duckduckgo.com/html/?q=" + up.quote_plus(q))
    r.raise_for_status()
    out = []
    for blk in re.findall(
            r'<div[^>]+class=["\']result[^>]*>(.*?)(?=<div[^>]+class=["\']result|</body>)',
            r.text, re.I | re.S):
        a = re.search(r'class=["\']result__a["\'][^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                      blk, re.I | re.S)
        if not a:
            continue
        s = re.search(r'class=["\']result__snippet["\'][^>]*>(.*?)</', blk, re.I | re.S)
        u = norm(a.group(1))
        out.append(Hit("DDG-HTML", q, clean(a.group(2)), u,
                       clean(s.group(1)) if s else "", dom(u)))
        if len(out) >= MAX_R:
            break
    return out


def e_ddgl(q):
    r = _g("https://lite.duckduckgo.com/lite/?q=" + up.quote_plus(q))
    r.raise_for_status()
    rows = re.findall(r'class=["\']result-link["\'][^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                      r.text, re.I | re.S)
    sn = re.findall(r'class=["\']result-snippet["\'][^>]*>(.*?)</td>', r.text, re.I | re.S)
    out = []
    for i, (u, t) in enumerate(rows):
        if not u.startswith("http"):
            continue
        u = norm(u)
        out.append(Hit("DDG-Lite", q, clean(t), u,
                       clean(sn[i]) if i < len(sn) else "", dom(u)))
        if len(out) >= MAX_R:
            break
    return out


def e_bing(q):
    r = _g("https://www.bing.com/search?q=" + up.quote_plus(q) + "&count=20")
    r.raise_for_status()
    out = []
    for blk in re.findall(r'<li class="b_algo".*?</li>', r.text, re.I | re.S):
        a = re.search(r'<h2[^>]*><a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                      blk, re.I | re.S)
        if not a:
            continue
        s = re.search(r'<p[^>]*>(.*?)</p>', blk, re.I | re.S)
        u = norm(a.group(1))
        out.append(Hit("Bing", q, clean(a.group(2)), u,
                       clean(s.group(1)) if s else "", dom(u)))
        if len(out) >= MAX_R:
            break
    return out


def e_mojeek(q):
    r = _g("https://www.mojeek.com/search?q=" + up.quote_plus(q))
    r.raise_for_status()
    out = []
    for blk in re.findall(r'<li class="r".*?</li>', r.text, re.I | re.S):
        a = re.search(r'<h2><a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                      blk, re.I | re.S)
        if not a:
            continue
        s = re.search(r'<p class="s">(.*?)</p>', blk, re.I | re.S)
        u = norm(a.group(1))
        out.append(Hit("Mojeek", q, clean(a.group(2)), u,
                       clean(s.group(1)) if s else "", dom(u)))
        if len(out) >= MAX_R:
            break
    return out


def e_searx(q):
    err = ""
    for base in SEARX:
        try:
            r = _g(base + "/search?q=" + up.quote_plus(q) + "&format=json",
                   headers={**HDRS, "Accept": "application/json"})
            r.raise_for_status()
            out = [Hit("SearXNG", q, clean(i.get("title", "")), i.get("url", ""),
                       clean(i.get("content", "")), dom(i.get("url", "")))
                   for i in r.json().get("results", [])[:MAX_R]]
            if out:
                return out
            err = "empty"
        except Exception as ex:
            err = str(ex)
    raise RuntimeError(err)


ENG = {"DDG-HTML": e_ddg, "DDG-Lite": e_ddgl, "Bing": e_bing,
       "Mojeek": e_mojeek, "SearXNG": e_searx}


def chain(q):
    return (["DDG-HTML", "Bing", "Mojeek", "SearXNG"] if "site:" in q
            else ["DDG-HTML", "DDG-Lite", "Bing", "Mojeek"])


def worker(q):
    err = ""
    for e in chain(q):
        for a in range(2):
            try:
                return ENG[e](q), None
            except Exception as ex:
                err = f"{e}: {ex}"
                if a == 0:
                    time.sleep(0.3)
    return [], err


# ============================================================
# MODULE: MESSENGER PROBES
# ============================================================

def probe_messengers(p: Phone) -> list:
    out = []
    d = p.digits
    try:
        r = _g(f"https://wa.me/{d}", allow_redirects=True)
        title_m = re.search(r"<title>(.*?)</title>", r.text, re.S)
        has_img = 'property="og:image"' in r.text
        out.append(Probe("WhatsApp", f"wa.me/{d}", f"HTTP {r.status_code}",
                         {"og_image_present": has_img,
                          "page_title": short(clean(title_m.group(1)) if title_m else "", 80)}))
    except Exception as ex:
        out.append(Probe("WhatsApp", f"wa.me/{d}", "ERROR", error=str(ex)))
    try:
        r = _g(f"https://t.me/+{d}", allow_redirects=False)
        out.append(Probe("Telegram", f"t.me/+{d}", f"HTTP {r.status_code}",
                         {"redirect": r.headers.get("location", "-")}))
    except Exception as ex:
        out.append(Probe("Telegram", f"t.me/+{d}", "ERROR", error=str(ex)))
    out.append(Probe("Viber", f"viber://chat?number=%2B{d}", "LINK-ONLY",
                     {"note": "viber:// scheme — app-resolve only"}))
    out.append(Probe("Signal", f"sgnl://private/{d}", "LINK-ONLY",
                     {"note": "sgnl:// scheme — app-resolve only"}))
    out.append(Probe("Skype", f"skype:{d}?call", "LINK-ONLY",
                     {"note": "skype: scheme — app-resolve only"}))
    return out


# ============================================================
# MODULE: SPAM-DB DIRECT SCRAPE
# ============================================================

def probe_spamdbs(p: Phone) -> list:
    out, d = [], p.digits
    try:
        r = _g(f"https://www.tellows.com/num/{d}")
        t = r.text
        score = re.search(r'(?:rating|score)[^0-9]{0,20}(\d{1,2})', t[:6000], re.I)
        searches = re.search(r'(\d+)\s*searches', t, re.I)
        comments = re.findall(r'class=["\']comment[^"\']*["\'][^>]*>(.*?)</',
                              t[:40000], re.I | re.S)[:5]
        out.append(Probe("tellows", f"/num/{d}", f"HTTP {r.status_code}",
                         {"score": score.group(1) if score else "?",
                          "searches": searches.group(1) if searches else "?",
                          "comments": [clean(c)[:140] for c in comments]}))
    except Exception as ex:
        out.append(Probe("tellows", f"/num/{d}", "ERROR", error=str(ex)))
    try:
        r = _g(f"https://spamcalls.net/en/number/{p.e164}")
        votes = re.search(r'(\d+)\s*votes', r.text, re.I)
        act = re.search(r'last activity[^<]*<[^>]*>([^<]+)', r.text, re.I)
        out.append(Probe("spamcalls.net", p.e164, f"HTTP {r.status_code}",
                         {"votes": votes.group(1) if votes else "?",
                          "last_activity": clean(act.group(1)) if act else "?"}))
    except Exception as ex:
        out.append(Probe("spamcalls.net", p.e164, "ERROR", error=str(ex)))
    try:
        r = _g(f"https://www.shouldianswer.co.uk/phone-number/{d}")
        rating = re.search(r'rating[^0-9]{0,20}(\d+)', r.text[:6000], re.I)
        cat = re.search(r'categorised as[^<]*<[^>]*>([^<]+)', r.text, re.I)
        out.append(Probe("shouldianswer", f"/{d}", f"HTTP {r.status_code}",
                         {"rating": rating.group(1) if rating else "?",
                          "category": clean(cat.group(1)) if cat else "?"}))
    except Exception as ex:
        out.append(Probe("shouldianswer", f"/{d}", "ERROR", error=str(ex)))
    return out


# ============================================================
# MODULE: SOCIAL PLATFORM PROBES
# ============================================================

def probe_social(p: Phone) -> list:
    targets = [
        ("Facebook", f"https://www.facebook.com/search/top?q={up.quote_plus(p.e164)}"),
        ("VK", f"https://vk.com/search?c[section]=people&c[q]={up.quote_plus(p.e164)}"),
        ("X", f"https://x.com/search?q={up.quote_plus(p.e164)}"),
        ("Instagram", f"https://www.instagram.com/explore/search/keyword/?q={up.quote_plus(p.e164)}"),
    ]

    def one(item):
        name, url = item
        try:
            r = _g(url, allow_redirects=True)
            return Probe(name, url[:70], f"HTTP {r.status_code}",
                         {"reachable": r.status_code == 200, "length": len(r.text)})
        except Exception as ex:
            return Probe(name, url[:70], "ERROR", error=str(ex))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        return list(ex.map(one, targets))


# ============================================================
# MODULE: WAYBACK ARCHIVE
# ============================================================

def probe_wayback(p: Phone) -> list:
    out = []
    try:
        r = _g(f"https://archive.org/wayback/available?url={up.quote_plus(p.e164)}")
        snap = r.json().get("archived_snapshots", {}).get("closest", {})
        out.append(Probe("Wayback", p.e164,
                         "SNAPSHOT" if snap else "NO-SNAPSHOT",
                         {"url": snap.get("url", ""),
                          "timestamp": snap.get("timestamp", "")}))
    except Exception as ex:
        out.append(Probe("Wayback", p.e164, "ERROR", error=str(ex)))
    try:
        r = _g("http://web.archive.org/cdx/search/cdx",
               params={"url": f"*{p.nsn}*", "limit": "15", "output": "json"})
        rows = r.json()[1:] if r.text.startswith("[") else []
        out.append(Probe("Wayback-CDX", f"*{p.nsn}*", "OK",
                         {"captures": [f"{row[1]} {row[2]}" for row in rows[:15]]}))
    except Exception as ex:
        out.append(Probe("Wayback-CDX", f"*{p.nsn}*", "ERROR", error=str(ex)))
    return out


# ============================================================
# MODULE: NEIGHBOUR SCAN
# ============================================================

def probe_neighbours(p: Phone) -> list:
    base = p.digits[:-1]

    def check(last):
        nd = base + str(last)
        if nd == p.digits:
            return None
        try:
            r = _g(f"https://www.tellows.com/num/{nd}", timeout=(4, 8))
            found = r.status_code == 200 and "Invalid phone number" not in r.text
            return Probe("Neighbour", nd, "FOUND" if found else "EMPTY",
                         {"url": f"https://www.tellows.com/num/{nd}"})
        except Exception as ex:
            return Probe("Neighbour", nd, "ERROR", error=str(ex))

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        return [r for r in ex.map(check, range(10)) if r]


# ============================================================
# MODULE: CARRIER IP INTEL
# ============================================================

def ip_intel(p: Phone) -> list:
    target = ""
    if p.carrier_name and p.carrier_name != "N/A":
        for key, d in CARRIER_DOMS.items():
            if key in p.carrier_name.lower():
                target = d
                break
    if not target:
        return []
    try:
        ips = sorted({ai[4][0] for ai in socket.getaddrinfo(target, 443, socket.AF_INET)})[:5]
    except Exception as ex:
        return [Probe("IP-Intel", target, "ERROR", error=f"DNS: {ex}")]
    geo = {}
    for ip in ips[:3]:
        try:
            r = requests.get(f"http://ip-api.com/json/{ip}",
                             params={"fields": "status,country,regionName,city,isp,org,as,lat,lon"},
                             timeout=TIMEOUT)
            j = r.json()
            if j.get("status") == "success":
                geo[ip] = j
        except Exception:
            pass
    return [Probe("IP-Intel", target, "OK", {"ips": ips, "geo": geo})]


# ============================================================
# MODULE: DIALING & REGULATORY
# ============================================================

def reg_info(p: Phone) -> dict:
    info = REGION_INFO.get(p.region, {})
    return {
        "ITU region": info.get("itu", "N/A"),
        "Emergency numbers": info.get("emergency", "N/A"),
        "National prefix": info.get("national_prefix", "N/A"),
        "Trunk prefix": info.get("trunk", "N/A"),
        "Country calling code": "+" + p.cc,
        "E.164 max length (region)": "varies — see numbering plan",
        "Dialled locally": p.national,
        "Dialled internationally": p.intl,
    }


# ============================================================
# MODULE: API LOOKUPS
# ============================================================

def api_numverify(p):
    if not ENV["NUMVERIFY_API_KEY"]:
        return None
    r = requests.get("https://apilayer.net/api/validate",
                     params={"access_key": ENV["NUMVERIFY_API_KEY"], "number": p.digits},
                     timeout=TIMEOUT)
    d = r.json()
    return [f"valid={d.get('valid')} country={d.get('country_name')} "
            f"type={d.get('line_type')} carrier={d.get('carrier')} "
            f"location={d.get('location')}"]


def api_twilio(p):
    if not (ENV["TWILIO_ACCOUNT_SID"] and ENV["TWILIO_AUTH_TOKEN"]):
        return None
    a = base64.b64encode(
        f'{ENV["TWILIO_ACCOUNT_SID"]}:{ENV["TWILIO_AUTH_TOKEN"]}'.encode()).decode()
    r = requests.get(f"https://lookups.twilio.com/v1/PhoneNumbers/{p.e164}",
                     params={"Type": "carrier"},
                     headers={"Authorization": f"Basic {a}"}, timeout=TIMEOUT)
    c = r.json().get("carrier", {})
    return [f"type={c.get('type')} carrier={c.get('name')} "
            f"mnc={c.get('mobile_network_code')}"]


def api_gcs(p):
    if not (ENV["GOOGLE_CSE_KEY"] and ENV["GOOGLE_CSE_ID"]):
        return None
    out = []
    for q in [x for x in p.queries if x.startswith('"')][:6]:
        try:
            r = requests.get("https://www.googleapis.com/customsearch/v1",
                             params={"key": ENV["GOOGLE_CSE_KEY"],
                                     "cx": ENV["GOOGLE_CSE_ID"],
                                     "q": q, "num": 10}, timeout=TIMEOUT)
            for it in r.json().get("items", []):
                out.append(Hit("Google-CSE", q, clean(it.get("title", "")),
                               it.get("link", ""), clean(it.get("snippet", "")),
                               dom(it.get("link", ""))))
        except Exception:
            continue
    return out


# ============================================================
# DEEP LINKS
# ============================================================

def deep_links(p: Phone):
    d, q = p.digits, up.quote_plus(p.e164)
    return [("Truecaller", f"https://www.truecaller.com/search/int/{d}"),
            ("Sync.me", f"https://sync.me/search/?number={q}"),
            ("WhatsApp", f"https://wa.me/{d}"),
            ("Telegram", f"https://t.me/+{d}"),
            ("tellows", f"https://www.tellows.com/num/{d}"),
            ("shouldianswer", f"https://www.shouldianswer.co.uk/phone-number/{d}"),
            ("spamcalls", f"https://spamcalls.net/en/number/{p.e164}"),
            ("NumLookup", f"https://www.numlookup.com/?number={d}"),
            ("Google", f"https://www.google.com/search?q=%22{q}%22"),
            ("Yandex", f"https://yandex.com/search/?text=%22{q}%22"),
            ("Facebook", f"https://www.facebook.com/search/top?q={q}"),
            ("VK", f"https://vk.com/search?c[section]=people&c[q]={q}"),
            ("Eyecon", f"https://eyecon.online/search?q={d}"),
            ("Getcontact", f"https://getcontact.com/number/{d}")]


# ============================================================
# SCAN ORCHESTRATOR
# ============================================================

def scan(p: Phone, quick: bool = False) -> Report:
    rep = Report(phone=p, deep=deep_links(p), reginfo=reg_info(p))
    t0 = time.perf_counter()

    spin("[1/8] Commercial API lookups")
    for name, fn in [("NumVerify", api_numverify), ("Twilio", api_twilio)]:
        try:
            res = fn(p)
            if res:
                rep.probes.append(Probe(f"API:{name}", p.e164, "OK", {"raw": res}))
                rep.sources.append(Src(f"API:{name}", "OK", 1))
        except Exception as ex:
            rep.sources.append(Src(f"API:{name}", "FAILED", error=short(str(ex), 100)))
    g = api_gcs(p)
    if g:
        rep.hits.extend(g)
        rep.sources.append(Src("Google-CSE", "OK", len(g)))

    spin("[2/8] Messenger probes")
    rep.probes.extend(probe_messengers(p))

    spin("[3/8] Spam-database direct scrape")
    rep.probes.extend(probe_spamdbs(p))

    spin("[4/8] Social platform probes")
    rep.probes.extend(probe_social(p))

    if not quick:
        spin("[5/8] Wayback archive check")
        rep.probes.extend(probe_wayback(p))
        spin("[6/8] Neighbour permutation scan")
        rep.probes.extend(probe_neighbours(p))
    else:
        spin("[5/8] skipped (quick mode)")
        spin("[6/8] skipped (quick mode)")

    spin("[7/8] Carrier infrastructure IP intel")
    rep.ip_intel = ip_intel(p)

    spin("[8/8] Concurrent multi-engine search")
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = {ex.submit(worker, q): q for q in p.queries}
        for fut in concurrent.futures.as_completed(futs):
            q = futs[fut]
            try:
                res, err = fut.result()
            except Exception as exx:
                res, err = [], str(exx)
            if err:
                rep.sources.append(Src(f"Search[{short(q, 38)}]", "FAILED",
                                       error=short(err, 110)))
                continue
            rep.hits.extend(res)
            rep.sources.append(Src(f"Search[{short(q, 38)}]", "OK", len(res)))

    seen, out = set(), []
    for h in rep.hits:
        uk = h.url.lower().rstrip("/")
        ck = (h.domain, re.sub(r"\W+", " ", h.title.lower()).strip())
        if uk in seen or ck in seen:
            continue
        seen.add(uk)
        seen.add(ck)
        out.append(h)
    rep.hits = out
    rep.elapsed = time.perf_counter() - t0
    return rep


# ============================================================
# RENDER — readable, wrapped, aligned
# ============================================================

def render(rep: Report):
    p = rep.phone
    print()
    print(rule())
    print(P("ZYRO PHONE OSINT — RAW RECON DATA v6.0".center(W()), CYA, True))
    print(P(f"Target: {p.e164}   |   {datetime.datetime.now():%Y-%m-%d %H:%M:%S}"
            f"   |   {rep.elapsed:.1f}s".center(W()), D))
    print(rule())

    sec("NUMBER DECODE", 1)
    for k, v in [("Input", p.raw), ("E.164", p.e164), ("National", p.national),
                 ("International", p.intl), ("RFC3966", p.rfc),
                 ("Country code", "+" + p.cc), ("Region ISO", p.region),
                 ("Country", p.country), ("NSN", p.nsn),
                 ("Extension", p.ext), ("Full digits", p.digits),
                 ("Valid", p.valid), ("Possible", p.possible)]:
        fld(k, v)

    sec("TELECOM METADATA", 2)
    for k, v in [("Number type", p.numtype), ("Carrier", p.carrier_name),
                 ("MCC/MNC", p.mcc or "N/A"), ("Geocoder area", p.geo),
                 ("Timezone(s)", ", ".join(p.tzs) or "N/A"),
                 ("UTC offset", p.utc or "N/A"),
                 ("Local time now", p.localtime or "N/A")]:
        fld(k, v)

    sec("DIALING & REGULATORY", 3)
    for k, v in rep.reginfo.items():
        fld(k, v)

    sec("API RAW RESPONSES", 4)
    apis = [x for x in rep.probes if x.module.startswith("API:")]
    if not apis:
        print("  " + P("(no API keys configured — set env vars to enable)", D))
    for a in apis:
        print("  " + P(a.module, CYA, True) + "  " + a.target)
        for line_ in a.data.get("raw", []):
            print(wrap(line_, W(), 7))

    sec("MESSENGER PROBES", 5)
    for x in rep.probes:
        if x.module not in ("WhatsApp", "Telegram", "Viber", "Signal", "Skype"):
            continue
        print("  " + P(x.module.ljust(12), CYA, True) + x.target.ljust(28) + x.status)
        for k, v in x.data.items():
            print(wrap(f"{k}: {v}", W(), 9))
        if x.error:
            print(wrap("ERROR: " + x.error, W(), 9))

    sec("SPAM-DATABASE DIRECT SCRAPE", 6)
    for x in rep.probes:
        if x.module not in ("tellows", "spamcalls.net", "shouldianswer"):
            continue
        print("  " + P(x.module.ljust(16), CYA, True) + x.target.ljust(20) + x.status)
        for k, v in x.data.items():
            print(wrap(f"{k}: {v}", W(), 9))
        if x.error:
            print(wrap("ERROR: " + x.error, W(), 9))

    sec("SOCIAL PLATFORM PROBES", 7)
    for x in rep.probes:
        if x.module not in ("Facebook", "VK", "X", "Instagram"):
            continue
        print("  " + P(x.module.ljust(12), CYA, True) + x.status.ljust(12) +
              "len=" + str(x.data.get("length", "-")) +
              ("  ERROR: " + x.error if x.error else ""))

    sec("WAYBACK / ARCHIVE", 8)
    for x in rep.probes:
        if not x.module.startswith("Wayback"):
            continue
        print("  " + P(x.module.ljust(14), CYA, True) + "[" + x.target + "] -> " + x.status)
        for k, v in x.data.items():
            print(wrap(f"{k}: {v}", W(), 9))
        if x.error:
            print(wrap("ERROR: " + x.error, W(), 9))

    sec("NEIGHBOUR PERMUTATION SCAN (last digit, tellows)", 9)
    nb = [x for x in rep.probes if x.module == "Neighbour"]
    found = [x for x in nb if x.status == "FOUND"]
    errors = [x for x in nb if x.status == "ERROR"]
    print("  scanned=10   found=" + P(str(len(found)), GREEN if found else D, bool(found)) +
          "   errors=" + str(len(errors)))
    for x in found:
        print("       " + P(x.target, CYA, True) + "  " + x.data.get("url", ""))

    sec("CARRIER INFRASTRUCTURE IP INTEL", 10)
    if not rep.ip_intel:
        print("  " + P("(no carrier domain mapping for this carrier)", D))
    for x in rep.ip_intel:
        print("  " + P(x.target, CYA, True) + "  ->  " + x.status)
        if x.error:
            print(wrap("ERROR: " + x.error, W(), 7))
        for ip in x.data.get("ips", []):
            print("       IP   " + ip)
        for ip, g in x.data.get("geo", {}).items():
            print(wrap(f"GEO  {ip}: {g.get('city')}, {g.get('regionName')}, "
                       f"{g.get('country')} | {g.get('as')} | {g.get('isp')}",
                       W(), 7))

    sec("PUBLIC WEB EVIDENCE (all engines, deduped)", 11)
    if not rep.hits:
        print("  " + P("(no hits)", YELLOW))
    for i, h in enumerate(rep.hits[:MAX_SHOW], 1):
        print()
        print("  " + P(f"[{i:02}]", CYA, True) + " " + P(short(h.title, 95), WHT, True))
        print("       " + P("ENGINE ", D) + h.engine +
              "   " + P("QUERY ", D) + short(h.query, 60))
        print("       " + P("DOMAIN ", D) + (h.domain or "N/A"))
        if h.snippet:
            print(wrap("CONTEXT: " + h.snippet, W(), 7))
        print(wrap("URL: " + h.url, W(), 7))

    sec("DEEP-LINK VERIFICATION URLS", 12)
    for n, u in rep.deep:
        print("  " + P(n.ljust(16), CYA, True) + short(u, W() - 22))

    sec("RAW SOURCE LOG", 13)
    ok = sum(1 for s in rep.sources if s.status == "OK")
    fail = sum(1 for s in rep.sources if s.status == "FAILED")
    fld("Successful", str(ok))
    fld("Failed", str(fail))
    for s in rep.sources:
        mark = P("OK  ", GREEN, True) if s.status == "OK" else P("FAIL", RED, True)
        print("  " + mark + " " + short(s.name, W() - 14) +
              (f"  [{s.count}]" if s.status == "OK" else "") +
              ("  " + P(short(s.error, 90), D) if s.error else ""))

    print()
    print(rule())
    print(P("RAW DATA END".center(W()), GREEN, True))
    print(rule())
    print()


def render_json(rep: Report):
    out = {
        "target": asdict(rep.phone),
        "regulatory": rep.reginfo,
        "probes": [asdict(x) for x in rep.probes],
        "ip_intel": [asdict(x) for x in rep.ip_intel],
        "hits": [asdict(h) for h in rep.hits],
        "deep_links": rep.deep,
        "sources": [asdict(s) for s in rep.sources],
        "elapsed_s": round(rep.elapsed, 2),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))


# ============================================================
# MAIN
# ============================================================

def main():
    global STRIP
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("number", nargs="?", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args, _ = ap.parse_known_args()
    STRIP = args.no_color

    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()
    print(rule())
    print(P("ZYRO PHONE OSINT — RAW RECON ENGINE".center(W()), CYA, True))
    print(P(f"v{VERSION} | pure results | 11 modules | "
            f"quick={'on' if args.quick else 'off'}".center(W()), D))
    print(rule())
    apis = [n for n, v in [("NumVerify", ENV["NUMVERIFY_API_KEY"]),
                           ("GoogleCSE", ENV["GOOGLE_CSE_KEY"] and ENV["GOOGLE_CSE_ID"]),
                           ("Twilio", ENV["TWILIO_ACCOUNT_SID"])] if v]
    print("  APIs: " + (", ".join(apis) if apis else "none (env keys to enable)"))
    print()

    raw = args.number
    if not raw:
        try:
            raw = input(P("Phone number > ", CYA, True)).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
    if not raw:
        print(P("[ERROR] Empty input.", RED, True))
        return

    try:
        spin("Decoding number")
        p = decode(raw)
    except Exception as ex:
        print(P("[ERROR] " + str(ex), RED, True))
        return

    try:
        rep = scan(p, quick=args.quick)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        return
    except Exception as ex:
        print(P("[ERROR] " + str(ex), RED, True))
        return

    if args.json:
        render_json(rep)
    else:
        render(rep)


if __name__ == "__main__":
    main()

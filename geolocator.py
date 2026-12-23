#!/usr/bin/env python3
# ==========================================
#   QR INTEL v1.0
#   Decode + analyze QR codes
#   Generate consent-gated geo QR
#   Termux compatible
#   Requires: pip install pyzbar pillow qrcode requests
# ==========================================

import os
import sys
import re
import io
import json
import time
import socket
import urllib.parse

# ---------- Colors ----------
class C:
    E   = '\033'
    RED = f'{E}[0;31m'
    GRN = f'{E}[0;32m'
    YEL = f'{E}[1;33m'
    BLU = f'{E}[0;34m'
    MAG = f'{E}[0;35m'
    CYN = f'{E}[0;36m'
    WHT = f'{E}[1;37m'
    DIM = f'{E}[2m'
    B   = f'{E}[1m'
    NC  = f'{E}[0m'

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/121.0 Safari/537.36"

try:
    from pyzbar.pyzbar import decode as zbar_decode
    from PIL import Image
except ImportError:
    print("\n  Missing pyzbar/pillow — run: pip install pyzbar pillow\n")
    sys.exit(1)

try:
    import qrcode
    HAS_QRGEN = True
except ImportError:
    HAS_QRGEN = False

try:
    import requests
except ImportError:
    requests = None

# ---------- Helpers ----------
def clear():
    if os.name == 'nt': os.system('cls')
    else: sys.stdout.write('\033[2J\033[H'); sys.stdout.flush()

def banner(sub="QR INTEL v1.0"):
    print()
    print(f"  {C.CYN}{C.B}╔═══════════════════════════════════════════════════╗{C.NC}")
    print(f"  {C.CYN}{C.B}║  {sub:<49}║{C.NC}")
    print(f"  {C.CYN}{C.B}╚═══════════════════════════════════════════════════╝{C.NC}")
    print()

def sec(t):
    print(f"\n  {C.MAG}{C.B}▸ {t}{C.NC}")
    print(f"  {C.DIM}{'─' * 52}{C.NC}")

def ok(m):   print(f"  {C.GRN}✓{C.NC} {m}")
def err(m):  print(f"  {C.RED}✘{C.NC} {m}")
def info(m): print(f"  {C.DIM}·{C.NC} {m}")
def warn(m): print(f"  {C.YEL}!{C.NC} {m}")

def spinner(text, cycles=1, delay=0.08):
    frames = ['⠋','⠙','⠹','⠸','⠼','⠴','⠦','⠧','⠇','⠏']
    for i in range(cycles * len(frames)):
        sys.stdout.write(f"\r  {C.CYN}{frames[i%len(frames)]}{C.NC} {text}")
        sys.stdout.flush(); time.sleep(delay)
    sys.stdout.write(f"\r  {C.GRN}✓{C.NC} {text}{' '*10}\n"); sys.stdout.flush()

# ---------- QR Decode ----------
def decode_qr(image_path):
    """Returns list of decoded payloads (strings)."""
    try:
        img = Image.open(image_path)
    except Exception as e:
        return {"error": f"cannot open image: {e}"}
    results = zbar_decode(img)
    if not results:
        return {"payloads": []}
    return {"payloads": [
        {"type": r.type, "data": r.data.decode("utf-8", errors="ignore")}
        for r in results
    ]}

# ---------- Payload parser ----------
GEO_RE     = re.compile(r'^geo:(-?\d+\.?\d*),(-?\d+\.?\d*)(?:,(\d+\.?\d*))?', re.I)
WIFI_RE    = re.compile(r'^WIFI:(.*)', re.I)
VCARD_RE   = re.compile(r'^BEGIN:VCARD', re.I)
MAILTO_RE  = re.compile(r'^mailto:(.*)', re.I)
TEL_RE     = re.compile(r'^(?:tel|TEL):(.*)', re.I)
SMSTO_RE   = re.compile(r'^smsto:(.*)', re.I)
URL_RE     = re.compile(r'^https?://', re.I)

def parse_payload(p):
    """Returns dict describing the payload semantically."""
    if GEO_RE.match(p):
        m = GEO_RE.match(p)
        return {"kind": "geo",
                "lat": float(m.group(1)), "lon": float(m.group(2)),
                "alt": m.group(3),
                "maps": f"https://www.google.com/maps?q={m.group(1)},{m.group(2)}"}
    if WIFI_RE.match(p):
        body = WIFI_RE.match(p).group(1)
        fields = {}
        for part in body.split(';'):
            if ':' in part:
                k, v = part.split(':', 1)
                fields[k.upper()] = v
        return {"kind": "wifi", "fields": fields}
    if VCARD_RE.match(p):
        return {"kind": "vcard", "raw": p[:500]}
    if MAILTO_RE.match(p):
        return {"kind": "email", "value": MAILTO_RE.match(p).group(1)}
    if TEL_RE.match(p):
        return {"kind": "phone", "value": TEL_RE.match(p).group(1)}
    if SMSTO_RE.match(p):
        return {"kind": "sms", "value": SMSTO_RE.match(p).group(1)}
    if URL_RE.match(p):
        return {"kind": "url", "value": p}
    return {"kind": "text", "value": p}

# ---------- URL enrichment (server-side, safe) ----------
def resolve_redirects(url, max_hops=6):
    """Follows redirect chain, returns list of (url, status)."""
    if requests is None:
        return {"error": "requests not installed"}
    chain = []
    try:
        r = requests.get(url, headers={"User-Agent": UA},
                         allow_redirects=True, timeout=15, stream=True)
        for h in r.history:
            chain.append((h.url, h.status_code))
        chain.append((r.url, r.status_code))
    except Exception as e:
        return {"error": str(e)}
    return {"chain": chain, "final": chain[-1][0] if chain else url}

def domain_age_days(host):
    """RDAP lookup for domain registration date. Works for most TLDs."""
    if requests is None: return None
    try:
        base = ".".join(host.split(".")[-2:])
        r = requests.get(f"https://rdap.org/domain/{base}",
                         headers={"User-Agent": UA}, timeout=10)
        if r.status_code != 200: return None
        data = r.json()
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                from datetime import datetime
                dt = datetime.fromisoformat(
                    ev["eventDate"].replace("Z","+00:00"))
                return (datetime.now(dt.tzinfo) - dt).days
    except Exception:
        return None
    return None

def ip_geo(host):
    """Server-side IP geo for the domain (not the scanner's)."""
    if requests is None: return None
    try:
        ip = socket.gethostbyname(host)
        r = requests.get(f"https://ipapi.co/{ip}/json/",
                         headers={"User-Agent": UA}, timeout=10)
        if r.status_code == 200:
            d = r.json()
            return {"ip": ip, "country": d.get("country_name"),
                    "city": d.get("city"), "org": d.get("org"),
                    "asn": d.get("asn")}
    except Exception:
        return None
    return None

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click",
                   "work", "zip", "mov", "country", "kim", "party"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
              "buff.ly", "ow.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}

def analyze_url(url):
    """Returns suspicion flags + enrichment."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    flags = []
    tld = host.split(".")[-1].lower() if "." in host else ""
    if tld in SUSPICIOUS_TLDS: flags.append(f"suspicious TLD .{tld}")
    if host in SHORTENERS or any(host.endswith("."+s) for s in SHORTENERS):
        flags.append("URL shortener")
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', host): flags.append("raw IP host")
    if "xn--" in host: flags.append("punycode / IDN")
    if url.count("@") > 0 and parsed.username: flags.append("userinfo @ trick")
    if len(url) > 200: flags.append("very long URL")
    return {
        "host": host,
        "scheme": parsed.scheme,
        "path": parsed.path[:80],
        "flags": flags,
    }

# ---------- Actions ----------
def action_decode():
    clear(); banner()
    print(f"  {C.CYN}» Decode QR / barcode from image{C.NC}\n")
    p = input(f"  {C.YEL}Image path: {C.NC}").strip().strip("'\"")
    if not os.path.isfile(p):
        err("File not found"); return
    clear(); banner()
    spinner("Decoding", 1, 0.06)
    res = decode_qr(p)
    if "error" in res:
        err(res["error"]); return
    if not res["payloads"]:
        warn("No QR/barcode detected"); return
    ok(f"{len(res['payloads'])} code(s) decoded")

    for i, item in enumerate(res["payloads"], 1):
        sec(f"Code #{i}  ({item['type']})")
        raw = item["data"]
        print(f"  {C.DIM}raw:{C.NC} {C.WHT}{raw[:200]}{C.NC}")
        parsed = parse_payload(raw)
        print(f"  {C.DIM}type:{C.NC} {C.GRN}{parsed['kind']}{C.NC}")

        if parsed["kind"] == "geo":
            print(f"  {C.DIM}lat/lon:{C.NC} {parsed['lat']}, {parsed['lon']}")
            print(f"  {C.DIM}maps:{C.NC} {C.CYN}{parsed['maps']}{C.NC}")
            info("This is a static coordinate — no tracking involved")

        elif parsed["kind"] == "wifi":
            warn("WiFi credentials embedded — treat as sensitive")
            for k, v in parsed["fields"].items():
                print(f"  {C.DIM}{k}:{C.NC} {C.WHT}{v}{C.NC}")

        elif parsed["kind"] == "url":
            info("Enriching URL (server-side, not the scanner's IP)")
            redirects = resolve_redirects(parsed["value"])
            if "chain" in redirects:
                for u, s in redirects["chain"]:
                    print(f"  {C.DIM}→{C.NC} [{s}] {u[:110]}")
            analysis = analyze_url(redirects.get("final", parsed["value"]))
            if analysis["flags"]:
                warn("Flags: " + ", ".join(analysis["flags"]))
            else:
                ok("No obvious red flags")
            age = domain_age_days(analysis["host"])
            if age is not None:
                color = C.GRN if age > 365 else (C.YEL if age > 30 else C.RED)
                print(f"  {C.DIM}domain age:{C.NC} {color}{age} days{C.NC}")
            geo = ip_geo(analysis["host"])
            if geo:
                print(f"  {C.DIM}server IP:{C.NC} {geo['ip']} "
                      f"({geo.get('country') or '?'}, {geo.get('org') or '?'})")

        elif parsed["kind"] in ("email", "phone", "sms"):
            print(f"  {C.DIM}value:{C.NC} {parsed['value']}")

        else:
            warn("Unstructured text payload")

def action_generate_geo():
    clear(); banner()
    print(f"  {C.CYN}» Generate consent-gated location QR{C.NC}")
    print(f"  {C.DIM}The QR opens a page the user must tap Allow on.{C.NC}")
    print(f"  {C.DIM}No silent collection. You host the page.{C.NC}\n")
    if not HAS_QRGEN:
        err("Missing qrcode — run: pip install qrcode[pil]"); return
    url = input(f"  {C.YEL}Your landing page URL: {C.NC}").strip()
    if not url.startswith("http"):
        err("Must be an http(s) URL"); return
    out = input(f"  {C.YEL}Output PNG path [qr.png]: {C.NC}").strip() or "qr.png"
    try:
        img = qrcode.make(url)
        img.save(out)
        ok(f"Saved {out}")
        info("Host a page at that URL that calls navigator.geolocation")
        info("with a visible 'Share my location' button. Log only on Allow.")
    except Exception as e:
        err(f"QR generation failed: {e}")

def action_generate_geo_static():
    clear(); banner()
    print(f"  {C.CYN}» Generate static geo QR (coordinates in QR){C.NC}")
    print(f"  {C.DIM}No tracking — the QR just contains a geo: URI.{C.NC}\n")
    if not HAS_QRGEN:
        err("Missing qrcode — run: pip install qrcode[pil]"); return
    try:
        lat = float(input(f"  {C.YEL}Latitude:  {C.NC}").strip())
        lon = float(input(f"  {C.YEL}Longitude: {C.NC}").strip())
    except ValueError:
        err("Invalid numbers"); return
    uri = f"geo:{lat},{lon}"
    out = input(f"  {C.YEL}Output PNG [geo_qr.png]: {C.NC}").strip() or "geo_qr.png"
    img = qrcode.make(uri)
    img.save(out)
    ok(f"Saved {out}  →  payload: {uri}")
    info("Scanner will open a map at these coordinates — no data collected")

# ---------- Menu ----------
def main():
    while True:
        clear(); banner()
        print(f"  {C.GRN}{C.B}1){C.NC}  Decode QR from image    {C.DIM}(geo, wifi, url, vcard, …){C.NC}")
        print(f"  {C.CYN}{C.B}2){C.NC}  Generate static geo QR  {C.DIM}(coordinates baked in){C.NC}")
        print(f"  {C.YEL}{C.B}3){C.NC}  Generate consent geo QR {C.DIM}(page you host, user taps Allow){C.NC}")
        print(f"  {C.DIM}{C.B}4){C.NC}  Exit")
        print()
        print(f"  {C.MAG}{'─' * 52}{C.NC}")
        print(f"  {C.DIM}No silent tracking · no fingerprinting · no consent bypass{C.NC}")
        print()
        try:
            c = input(f"  {C.DIM}Choice [1-4]: {C.NC}").strip()
        except (EOFError, KeyboardInterrupt):
            print(); return
        if c in ('4', '0'):
            clear(); print(f"  {C.GRN}Bye.{C.NC}\n"); sys.exit(0)
        try:
            if c == '1':   action_decode()
            elif c == '2': action_generate_geo_static()
            elif c == '3': action_generate_geo()
        except KeyboardInterrupt:
            print(f"\n  {C.YEL}Cancelled.{C.NC}"); time.sleep(0.5)
        except Exception as e:
            print(f"\n  {C.RED}Error: {e}{C.NC}"); time.sleep(1.5)
        if c in ('1','2','3'):
            try: input(f"\n  {C.DIM}↵ Enter to return...{C.NC}")
            except (EOFError, KeyboardInterrupt): pass

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n  {C.YEL}Interrupted.{C.NC}\n"); sys.exit(0)

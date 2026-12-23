#!/usr/bin/env python3
# ==========================================
#   IP LOCATOR - Terminal Menu App
#   No dependencies (stdlib only)
# ==========================================

import sys
import os
import json
import socket
import urllib.request
import urllib.error
import time

# ---------- Colors ----------
class C:
    ESC  = '\033'
    RED  = f'{ESC}[0;31m'
    GRN  = f'{ESC}[0;32m'
    YEL  = f'{ESC}[1;33m'
    BLU  = f'{ESC}[0;34m'
    MAG  = f'{ESC}[0;35m'
    CYN  = f'{ESC}[0;36m'
    WHT  = f'{ESC}[1;37m'
    DIM  = f'{ESC}[2m'
    BOLD = f'{ESC}[1m'
    NC   = f'{ESC}[0m'

def clear():
    os.system('clear' if os.name != 'nt' else 'cls')

def banner():
    print()
    print(f"  {C.CYN}{C.BOLD}╔══════════════════════════════════════════╗{C.NC}")
    print(f"  {C.CYN}{C.BOLD}║        I P   L O C A T O R               ║{C.NC}")
    print(f"  {C.CYN}{C.BOLD}╚══════════════════════════════════════════╝{C.NC}")
    print()

# ---------- API fetchers ----------
def fetch(url, timeout=8):
    try:
        req = urllib.request.Request(
            url,
            headers={'User-Agent': 'Mozilla/5.0 IPLocator/1.0'}
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8', errors='ignore'))
    except Exception as e:
        return {'_error': str(e)}

def lookup_ipwho(ip):
    """ipwho.is — free, no key, generous limits"""
    return fetch(f"https://ipwho.is/{ip}")

def lookup_ipapi(ip):
    """ipapi.co — free, no key, 1000/day"""
    return fetch(f"https://ipapi.co/{ip}/json/")

def lookup_ipinfo(ip):
    """ipinfo.io — free, no key, 50k/month"""
    return fetch(f"https://ipinfo.io/{ip}/json")

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

def is_private_ip(ip):
    """Check if IP is in private ranges"""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 10: return True
    if a == 172 and 16 <= b <= 31: return True
    if a == 192 and b == 168: return True
    if a == 127: return True
    return False

# ---------- Display ----------
def print_section(title):
    print()
    print(f"  {C.MAG}┌─ {C.BOLD}{title}{C.NC}{C.MAG} {'─' * (36 - len(title))}┐{C.NC}")
    print(f"  {C.MAG}│{C.NC}")

def print_row(label, value, color=None):
    if value is None or value == "" or value == "None":
        return
    c = color or C.WHT
    print(f"  {C.MAG}│{C.NC}  {C.DIM}{label:<14}{C.NC} {c}{value}{C.NC}")

def print_section_end():
    print(f"  {C.MAG}│{C.NC}")
    print(f"  {C.MAG}└{'─' * 42}┘{C.NC}")

def ascii_map(flag_emoji, country):
    """Simple visual placeholder for location"""
    print(f"  {C.MAG}│{C.NC}  {C.CYN}{flag_emoji}  {country}{C.NC}")

# ---------- Main lookup ----------
def locate(ip):
    clear()
    banner()
    print(f"  {C.YEL}▸ Querying: {C.WHT}{C.BOLD}{ip}{C.NC}")
    print()

    # Spinner
    spin = ['⠋','⠙','⠹','⠸','⠼','⠴','⠦','⠧','⠇','⠏']
    for i in range(12):
        print(f"\r  {C.CYN}{spin[i % len(spin)]}{C.NC}  {C.DIM}Fetching data...{C.NC}", end='', flush=True)
        time.sleep(0.04)
    print("\r" + " " * 50 + "\r", end='', flush=True)

    # Gather data
    d1 = lookup_ipwho(ip)
    d2 = lookup_ipapi(ip)
    d3 = lookup_ipinfo(ip)
    rdns = reverse_dns(ip)

    # Error check
    if d1.get('_error') and d2.get('_error') and d3.get('_error'):
        print(f"  {C.RED}✘ Failed to reach any API.{C.NC}")
        print(f"  {C.DIM}Check your internet connection.{C.NC}")
        print()
        input(f"  {C.DIM}Press Enter to continue...{C.NC}")
        return

    # ---- CONNECTION ----
    print_section("CONNECTION")
    print_row("IP", ip, C.CYN + C.BOLD)
    if d1.get('type'):
        print_row("Type", d1['type'].upper(), C.GRN)
    if d1.get('continent'):
        print_row("Continent", d1['continent'])
    if d1.get('connection', {}).get('isp'):
        print_row("ISP", d1['connection']['isp'], C.YEL)
    if d1.get('connection', {}).get('org'):
        print_row("Org", d1['connection']['org'])
    if d1.get('connection', {}).get('asn'):
        print_row("ASN", f"AS{d1['connection']['asn']}")
    if d1.get('connection', {}).get('domain'):
        print_row("Domain", d1['connection']['domain'], C.BLU)
    if rdns:
        print_row("rDNS", rdns, C.DIM)
    print_section_end()

    # ---- LOCATION ----
    country = d1.get('country') or d2.get('country_name') or d3.get('country')
    city    = d1.get('city')    or d2.get('city')         or d3.get('city')
    region  = d1.get('region')  or d2.get('region')       or d3.get('region')
    postal  = d1.get('postal')  or d2.get('postal')       or d3.get('postal')
    lat     = d1.get('latitude')  or d2.get('latitude')
    lon     = d1.get('longitude') or d2.get('longitude')
    tz      = d1.get('timezone', {}).get('id') or d2.get('timezone') or d3.get('timezone')

    # Fallback coordinates from ipinfo (format "lat,lon")
    if not lat and d3.get('loc'):
        try:
            lat, lon = d3['loc'].split(',')
        except Exception:
            pass

    flag = d1.get('flag', {}).get('emoji', '') if isinstance(d1.get('flag'), dict) else ''

    print_section("LOCATION")
    if flag and country:
        ascii_map(flag, country)
    else:
        print_row("Country", country, C.GRN)
    if country and flag:
        print_row("Country", country, C.GRN)
    if d1.get('country_code') or d2.get('country_code') or d3.get('country'):
        code = d1.get('country_code') or d2.get('country_code') or d3.get('country')
        print_row("Code", code, C.DIM)
    if region:  print_row("Region", region)
    if city:    print_row("City", city, C.YEL)
    if postal:  print_row("Postal", postal)
    if lat and lon:
        print_row("Coords", f"{lat}, {lon}", C.CYN)
        print_row("Map", f"https://www.google.com/maps?q={lat},{lon}", C.BLU)
    if tz:      print_row("Timezone", tz)
    print_section_end()

    # ---- TIME ----
    if d1.get('timezone', {}).get('current_time'):
        print_section("TIME")
        print_row("Local Time", d1['timezone']['current_time'], C.GRN)
        if d1['timezone'].get('utc'):
            print_row("UTC Offset", d1['timezone']['utc'], C.DIM)
        print_section_end()

    # ---- SECURITY ----
    print_section("SECURITY")
    if d1.get('security'):
        s = d1['security']
        def yn(v):
            return f"{C.GRN}yes{C.NC}" if v else f"{C.RED}no{C.NC}"
        print_row("Proxy",  "yes" if s.get('proxy') else "no",
                  C.RED if s.get('proxy') else C.GRN)
        print_row("VPN",    "yes" if s.get('vpn') else "no",
                  C.RED if s.get('vpn') else C.GRN)
        print_row("Tor",    "yes" if s.get('tor') else "no",
                  C.RED if s.get('tor') else C.GRN)
        print_row("Hosting", "yes" if s.get('hosting') else "no",
                  C.YEL if s.get('hosting') else C.GRN)
    else:
        print_row("Privacy", "unknown", C.DIM)
    if is_private_ip(ip):
        print_row("Private", f"{C.YEL}YES — non-routable{C.NC}")
    print_section_end()

    print()
    input(f"  {C.DIM}Press Enter to return to menu...{C.NC}")

# ---------- Menu ----------
def main_menu():
    while True:
        clear()
        banner()

        print(f"  {C.CYN}1){C.NC}  Lookup an IP address")
        print(f"  {C.CYN}2){C.NC}  Lookup my own public IP")
        print(f"  {C.CYN}3){C.NC}  Lookup a domain (resolve to IP)")
        print(f"  {C.CYN}4){C.NC}  About")
        print(f"  {C.DIM}0){C.NC}  Exit")
        print()
        print(f"  {C.MAG}{'─' * 44}{C.NC}")
        choice = input(f"  {C.DIM}Choice [0-4]: {C.NC}").strip()

        if choice == '0':
            clear()
            print(f"  {C.GRN}Bye.{C.NC}\n")
            sys.exit(0)

        elif choice == '1':
            ip = input(f"  {C.YEL}Enter IP address: {C.NC}").strip()
            if ip:
                locate(ip)

        elif choice == '2':
            print(f"  {C.DIM}Detecting your public IP...{C.NC}")
            my = fetch("https://api.ipify.org?format=json")
            if my.get('ip'):
                locate(my['ip'])
            else:
                print(f"  {C.RED}✘ Could not detect your IP.{C.NC}")
                input(f"  {C.DIM}Press Enter...{C.NC}")

        elif choice == '3':
            domain = input(f"  {C.YEL}Enter domain: {C.NC}").strip()
            if domain:
                try:
                    ip = socket.gethostbyname(domain)
                    print(f"  {C.GRN}✓ Resolved {domain} → {ip}{C.NC}")
                    time.sleep(0.8)
                    locate(ip)
                except Exception as e:
                    print(f"  {C.RED}✘ Could not resolve: {e}{C.NC}")
                    input(f"  {C.DIM}Press Enter...{C.NC}")

        elif choice == '4':
            clear()
            banner()
            print(f"  {C.YEL}IP Locator v1.0{C.NC}")
            print(f"  {C.DIM}Uses free public APIs:{C.NC}")
            print(f"    {C.CYN}·{C.NC} ipwho.is")
            print(f"    {C.CYN}·{C.NC} ipapi.co")
            print(f"    {C.CYN}·{C.NC} ipinfo.io")
            print()
            print(f"  {C.DIM}No API keys required. No dependencies.{C.NC}")
            print()
            input(f"  {C.DIM}Press Enter to return...{C.NC}")

if __name__ == '__main__':
    try:
        main_menu()
    except KeyboardInterrupt:
        print(f"\n  {C.YEL}Interrupted.{C.NC}\n")
        sys.exit(0)

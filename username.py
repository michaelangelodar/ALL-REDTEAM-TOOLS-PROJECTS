#!/usr/bin/env python3
# ==========================================
#   USERNAME INTEL SUITE v7.0 - SOCIAL
#   Social media only · Termux compatible
#   No files · Live visualization
# ==========================================

import os
import sys
import re
import ssl
import time
import logging
import asyncio
import socket

logging.getLogger('aiohttp').setLevel(logging.CRITICAL)
logging.getLogger('asyncio').setLevel(logging.CRITICAL)
logging.getLogger('charset_normalizer').setLevel(logging.CRITICAL)

try:
    import aiohttp
except ImportError:
    print("\n  Missing aiohttp — run: pip3 install aiohttp\n")
    sys.exit(1)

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
    UL  = f'{E}[4m'
    NC  = f'{E}[0m'

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36")

# ==========================================
#   HELPERS & ANIMATION
# ==========================================
def clear():
    if os.name == 'nt':
        os.system('cls')
    else:
        sys.stdout.write('\033[2J\033[H')
        sys.stdout.flush()

def banner(sub="SOCIAL INTEL v7.0"):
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

def bar(value, maxv, width=30, color=C.GRN):
    fill = int(width * value / maxv) if maxv else 0
    return f"{color}{'█' * fill}{C.DIM}{'░' * (width - fill)}{C.NC}"

def spinner_dots(text, cycles=3, delay=0.12):
    frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
    for i in range(cycles * len(frames)):
        sys.stdout.write(f"\r  {C.CYN}{frames[i % len(frames)]}{C.NC} {text}")
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write(f"\r  {C.GRN}✓{C.NC} {text}{' ' * 10}\n")
    sys.stdout.flush()

def fade_in(text, color=C.WHT, delay=0.012):
    sys.stdout.write("  ")
    for ch in text:
        sys.stdout.write(f"{color}{ch}{C.NC}")
        sys.stdout.flush()
        time.sleep(delay)
    print()

def pulse_line(text, color=C.MAG, width=52, cycles=2):
    for _ in range(cycles):
        sys.stdout.write(f"\r  {color}{'━' * width}{C.NC}")
        sys.stdout.flush()
        time.sleep(0.16)
        sys.stdout.write(f"\r  {C.DIM}{'─' * width}{C.NC}")
        sys.stdout.flush()
        time.sleep(0.10)
    sys.stdout.write(f"\r  {color}{'━' * width}{C.NC}\n")
    sys.stdout.flush()

def wave_banner(text, color=C.CYN, delay=0.03):
    palette = [C.CYN, C.BLU, C.MAG, C.GRN, C.YEL]
    sys.stdout.write("  ")
    for i, ch in enumerate(text):
        sys.stdout.write(f"{palette[i % len(palette)]}{C.B}{ch}{C.NC}")
        sys.stdout.flush()
        time.sleep(delay)
    print()

# ==========================================
#   SITE DATABASE (20 social platforms)
# ==========================================
SITES = {
    "Facebook":     ("https://www.facebook.com/{}", "social"),
    "YouTube":      ("https://www.youtube.com/@{}", "social"),
    "Spotify":      ("https://open.spotify.com/user/{}", "media"),
    "Instagram":    ("https://www.instagram.com/{}/", "social"),
    "PayPal":       ("https://www.paypal.me/{}", "money"),
    "Telegram":     ("https://t.me/{}", "social"),
    "WhatsApp":     ("https://wa.me/{}", "social"),
    "Omegle":       ("https://omegle.com/{}", "social"),
    "Tinder":       ("https://tinder.com/@{}", "social"),
    "Snapchat":     ("https://www.snapchat.com/add/{}", "social"),
    "X (Twitter)":  ("https://x.com/{}", "social"),
    "Threads":      ("https://www.threads.net/@{}", "social"),
    "TikTok":       ("https://www.tiktok.com/@{}", "social"),
    "Reddit":       ("https://www.reddit.com/user/{}", "social"),
    "Discord":      ("https://discord.com/users/{}", "social"),
    "Gmail":        ("https://mail.google.com/mail/u/{}", "email"),
    "Chess.com":    ("https://www.chess.com/member/{}", "gaming"),
    "Roblox":       ("https://www.roblox.com/user.aspx?username={}", "gaming"),
    "GitHub":       ("https://github.com/{}", "dev"),
    "LinkedIn":     ("https://www.linkedin.com/in/{}", "social"),
    "Pinterest":    ("https://www.pinterest.com/{}/", "social"),
    "Twitch":       ("https://www.twitch.tv/{}", "gaming"),
    "Steam":        ("https://steamcommunity.com/id/{}", "gaming"),
}

CAT_ICON = {
    "dev":      "⚙",
    "social":   "👥",
    "gaming":   "🎮",
    "media":    "🎵",
    "money":    "💰",
    "email":    "✉",
    "forums":   "💬",
    "creative": "🎨",
    "misc":     "•",
}

NEGATIVE_KW = [
    'page not found', 'user not found', 'does not exist', 'no longer available',
    'nothing here', 'sorry, nobody', 'couldn\'t find', 'could not find',
    'profile not found', 'account suspended', 'user doesn\'t exist',
    'this account doesn\'t exist', 'no user', 'invalid user',
    'this page could not be found', '404 not found', 'page doesn\'t exist',
    'sorry, this page', 'not a valid', 'oops!', 'whoops', 'no longer exists',
    'this account is private', 'account is deactivated', 'deactivated',
    'account has been suspended', 'banned', 'permanently banned',
    'this user has been removed', 'user has been removed',
    'profile is not available', 'profile unavailable', 'user not available',
    'could not be found', 'cannot be found', 'we couldn\'t find',
    'we could not find', 'no results found', 'no results for',
    'this page isn\'t available', 'this page is not available',
    'the page you requested', 'the page you are looking for',
    'sorry, we couldn\'t find that page', 'sorry, that page doesn\'t exist',
    'this account does not exist', 'this profile does not exist',
    'there is no user', 'no such user', 'unknown user',
    'invalid username', 'username is not valid',
    'you might have mistyped', 'check the url and try again',
    'return to the home page', 'go back to home',
    'error 404', 'error: 404', 'http 404',
    'this content is not available', 'content not available',
    'this post is not available', 'this video is not available',
    'this product is no longer available', 'no longer in service',
    'please check the address', 'please verify the url',
    'the profile you are looking for', 'the user you are looking for',
    'that user doesn\'t exist', 'that page doesn\'t exist',
    'whoops, that page is gone', 'oops, that page is gone',
    'looks like you took a wrong turn', 'looks like something went wrong',
    'we can\'t find that page', 'we cannot find that page',
    'this page could not be found on our server',
    'the requested url was not found',
    'the requested page could not be found',
]

# ==========================================
#   DNS PRE-WARMER
# ==========================================
async def prewarm_dns(sites):
    hosts = set()
    for tpl, cat in sites.values():
        m = re.search(r'https?://([^/{}]+)', tpl)
        if m:
            hosts.add(m.group(1))
    loop = asyncio.get_event_loop()
    def resolve(h):
        try: return socket.gethostbyname(h)
        except Exception: return None
    results = await asyncio.gather(
        *[loop.run_in_executor(None, resolve, h) for h in hosts],
        return_exceptions=True)
    resolved = sum(1 for r in results if isinstance(r, str) and r)
    return resolved, len(hosts)

# ==========================================
#   SCANNER
# ==========================================
class Scanner:
    def __init__(self, concurrency=30, connect_timeout=5, read_timeout=7, retries=1):
        self.sem = asyncio.Semaphore(concurrency)
        self.ct = connect_timeout
        self.rt = read_timeout
        self.retries = retries
        self.session = None
        self.found = []
        self.checked = 0
        self.total = 0
        self._last_line_len = 0

    async def __aenter__(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        resolver = aiohttp.ThreadedResolver()
        conn = aiohttp.TCPConnector(
            limit=100, limit_per_host=5, ssl=ctx,
            ttl_dns_cache=900, use_dns_cache=True,
            enable_cleanup_closed=True, force_close=False,
            happy_eyeballs_delay=0.25, resolver=resolver)
        to = aiohttp.ClientTimeout(total=self.ct + self.rt,
                                    connect=self.ct, sock_read=self.rt)
        self.session = aiohttp.ClientSession(
            connector=conn, timeout=to,
            headers={"User-Agent": UA, "Accept": "*/*",
                     "Accept-Language": "en-US,en;q=0.9"},
            skip_auto_headers={"Accept-Encoding"})
        return self

    async def __aexit__(self, *a):
        if self.session:
            try: await asyncio.wait_for(self.session.close(), timeout=3)
            except Exception: pass

    async def _check_one(self, name, tpl, username):
        url = tpl.format(username)
        for attempt in range(self.retries + 1):
            try:
                async with self.session.get(url, allow_redirects=True,
                                            max_redirects=5) as r:
                    if r.status != 200:
                        return (name, url, False)
                    body = bytearray()
                    async for chunk in r.content.iter_chunked(8192):
                        body.extend(chunk)
                        if len(body) >= 65536:
                            break
                    text = body.decode('utf-8', errors='ignore').lower()

                    for w in NEGATIVE_KW:
                        if w in text:
                            return (name, url, False)

                    if len(body) < 3000:
                        return (name, url, False)

                    username_l = username.lower()
                    if username_l in text:
                        return (name, url, True)

                    if len(body) >= 15000:
                        markers = (
                            'profile', 'account', 'followers', 'following',
                            'joined', 'member since', 'reputation', 'karma',
                            'posts', 'contributions', 'repositories', 'projects',
                            'biography', 'about', 'avatar', 'username',
                        )
                        marker_hits = sum(1 for m in markers if m in text)
                        if marker_hits >= 2:
                            return (name, url, True)

                    return (name, url, False)
            except asyncio.TimeoutError:
                if attempt == self.retries: return (name, url, None)
                await asyncio.sleep(0.2)
            except (aiohttp.ClientError, ConnectionResetError,
                    socket.gaierror, OSError):
                if attempt == self.retries: return (name, url, None)
                await asyncio.sleep(0.2)
            except Exception:
                return (name, url, None)
        return (name, url, None)

    def _progress(self):
        w = 30
        fill = int(w * self.checked / self.total) if self.total else 0
        pct = int(100 * self.checked / self.total) if self.total else 0
        color = C.GRN if pct >= 75 else (C.YEL if pct >= 35 else C.CYN)
        bar_str = f"{color}{'█' * fill}{C.DIM}{'░' * (w - fill)}{C.NC}"
        line = f"\r  {bar_str} {C.WHT}{self.checked:>4}{C.NC}{C.DIM}/{self.total}{C.NC}  {color}{pct:>3}%{C.NC}  "
        pad = max(0, self._last_line_len - len(line) + 1)
        sys.stdout.write(line + (" " * pad))
        sys.stdout.flush()
        self._last_line_len = len(line)

    async def _wrapped(self, name, tpl, cat, username):
        async with self.sem:
            result = await self._check_one(name, tpl, username)
        self.checked += 1
        self._progress()
        name, url, hit = result
        if hit:
            self.found.append((name, url, cat))
            icon = CAT_ICON.get(cat, "•")
            sys.stdout.write(f"\n  {C.GRN}✓{C.NC} {icon} {C.B}{name:<18}{C.NC} {C.CYN}{url}{C.NC}\n")
            sys.stdout.flush()
            self._last_line_len = 0
        return result

    async def scan(self, username):
        self.found = []
        self.checked = 0
        self.total = len(SITES)
        self._last_line_len = 0
        tasks = [asyncio.create_task(self._wrapped(n, t[0], t[1], username))
                 for n, t in SITES.items()]
        hard_limit = max(30, self.total // 2)
        try:
            await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True),
                                   timeout=hard_limit)
        except asyncio.TimeoutError:
            for t in tasks:
                if not t.done(): t.cancel()
        sys.stdout.write(f"\r  {C.GRN}✓{C.NC} Scan complete{' ' * 60}\n")
        sys.stdout.flush()
        return self.found

async def scan_one(username):
    async with Scanner() as s:
        return await s.scan(username)

# ==========================================
#   VISUALIZATION HELPERS
# ==========================================
def viz_category_breakdown(found):
    if not found: return
    from collections import Counter
    counts = Counter(cat for _, _, cat in found)
    maxv = max(counts.values())
    print(f"  {C.DIM}{'category':<12} {'hits':>5}   distribution{C.NC}")
    for cat, cnt in counts.most_common():
        icon = CAT_ICON.get(cat, "•")
        color = C.GRN if cnt >= maxv * 0.6 else (C.YEL if cnt >= maxv * 0.3 else C.CYN)
        bar_str = bar(cnt, maxv, width=20, color=color)
        print(f"  {icon} {C.B}{cat:<10}{C.NC} {C.WHT}{cnt:>4}{C.NC}   {bar_str}")

def viz_confidence(found, total_sites):
    print(f"  {C.DIM}Confidence score is based on hit density across categories.{C.NC}")
    cats_hit = set(cat for _, _, cat in found)
    total_cats = len(set(cat for _, cat in SITES.values()))
    score = int(100 * len(cats_hit) / total_cats) if total_cats else 0
    color = C.GRN if score > 60 else (C.YEL if score > 30 else C.RED)
    print(f"\n  {C.B}Cross-Category Score{C.NC}  "
          f"{bar(score, 100, 30, color)} {color}{score}%{C.NC}")
    print(f"  {C.DIM}Found in {len(cats_hit)}/{total_cats} categories{C.NC}")

def viz_timeline(found):
    print()
    print(f"  {C.DIM}Discoveries by category:{C.NC}")
    for cat in CAT_ICON:
        hits = [n for n, _, c in found if c == cat]
        if not hits: continue
        icon = CAT_ICON.get(cat, "•")
        dots = f"{C.GRN}●{C.NC}" * min(len(hits), 40)
        print(f"  {icon} {C.DIM}{cat:<10}{C.NC} {dots} {C.WHT}({len(hits)}){C.NC}")

def viz_summary(found, username, elapsed):
    print()
    print(f"  {C.MAG}{C.B}╔══════════════════════════════════════════════════╗{C.NC}")
    print(f"  {C.MAG}{C.B}║            I N T E L L I G E N C E               ║{C.NC}")
    print(f"  {C.MAG}{C.B}╚══════════════════════════════════════════════════╝{C.NC}")
    print()
    print(f"  {C.DIM}Target{C.NC}      {C.B}{username}{C.NC}")
    print(f"  {C.DIM}Platforms{C.NC}   {C.WHT}{len(SITES)}{C.NC} scanned")
    print(f"  {C.DIM}Found{C.NC}       {C.B}{C.GRN}{len(found)}{C.NC} accounts")
    print(f"  {C.DIM}Time{C.NC}        {C.WHT}{elapsed:.1f}s{C.NC}")
    if found:
        print(f"  {C.DIM}Coverage{C.NC}    {bar(len(found), len(SITES), 30)} "
              f"{C.WHT}{int(100*len(found)/len(SITES))}%{C.NC}")
    print()

# ==========================================
#   ACTIONS
# ==========================================
async def action_scan():
    clear(); banner()
    print(f"  {C.CYN}» Username scan across {len(SITES)} social platforms{C.NC}\n")
    u = input(f"  {C.YEL}Username: {C.NC}").strip()
    if not u: return
    clear(); banner()

    wave_banner(f"Scanning '{u}' — {len(SITES)} platforms", C.CYN, 0.004)
    pulse_line("", C.MAG, 52, 1)
    print()

    spinner_dots("Prewarming DNS cache", 2, 0.10)
    resolved, total = await prewarm_dns(SITES)
    info(f"Resolved {resolved}/{total} hosts")

    t0 = time.time()
    found = await scan_one(u)
    elapsed = time.time() - t0

    viz_summary(found, u, elapsed)
    if not found:
        warn("No profiles found")
        return

    sec("Category Breakdown")
    viz_category_breakdown(found)
    viz_confidence(found, len(SITES))
    viz_timeline(found)

    sec("All Findings")
    for name, url, cat in sorted(found, key=lambda x: (x[2], x[0])):
        icon = CAT_ICON.get(cat, "•")
        print(f"  {icon} {C.GRN}✓{C.NC} {C.B}{name:<18}{C.NC} {C.CYN}{url}{C.NC}")

async def action_deep():
    clear(); banner()
    u = input(f"  {C.YEL}Username: {C.NC}").strip()
    if not u: return
    clear(); banner()
    sec(f"Deep intel run: {u}")
    found = await scan_one(u)
    viz_summary(found, u, 0.0)

# ==========================================
#   MENU
# ==========================================
def main():
    while True:
        clear(); banner()
        print(f"  {C.GRN}{C.B}1){C.NC}  Social scan          {C.DIM}({len(SITES)} platforms){C.NC}")
        print(f"  {C.CYN}{C.B}2){C.NC}  Deep intel           {C.DIM}(scan + summary){C.NC}")
        print(f"  {C.DIM}{C.B}3){C.NC}  Exit")
        print()
        print(f"  {C.MAG}{'─' * 52}{C.NC}")
        print(f"  {C.DIM}Social media only · Live visualization · No files{C.NC}")
        print()
        try:
            c = input(f"  {C.DIM}Choice [1-3]: {C.NC}").strip()
        except (EOFError, KeyboardInterrupt):
            print(); return
        if c in ('3', '0'):
            clear(); print(f"  {C.GRN}Bye.{C.NC}\n"); sys.exit(0)
        try:
            if c == '1':   asyncio.run(action_scan())
            elif c == '2': asyncio.run(action_deep())
        except KeyboardInterrupt:
            print(f"\n  {C.YEL}Cancelled.{C.NC}"); time.sleep(0.5)
        except Exception as e:
            print(f"\n  {C.RED}Error: {e}{C.NC}"); time.sleep(1.5)
        if c in ('1', '2'):
            try: input(f"\n  {C.DIM}↵ Enter to return...{C.NC}")
            except (EOFError, KeyboardInterrupt): pass

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n  {C.YEL}Interrupted.{C.NC}\n"); sys.exit(0)

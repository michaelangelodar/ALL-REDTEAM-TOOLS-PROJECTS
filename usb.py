#!/usr/bin/env python3
"""
adbgrab.py v4.0 — Fast, bulletproof automated Android info grabber.

Plaintext guarantee: every artifact this tool writes is human-readable
(.txt / .csv / .json / pulled files). No encryption, no redaction, no
password gating. MANIFEST.sha256 is additive — originals remain readable.

Requires: adb in PATH, device with USB debugging already authorized.
Does NOT bypass auth, locks, or encryption.

Exit codes: 0 ok · 1 usage · 2 no device · 3 partial · 130 interrupted
"""

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

VERSION = "4.0"

# ═══════════════════════════════════════════════════════════════════
#  COLORS
# ═══════════════════════════════════════════════════════════════════
class C:
    R="\033[0m"; B="\033[1m"; DIM="\033[2m"
    RED="\033[31m"; GRN="\033[32m"; YEL="\033[33m"
    BLU="\033[34m"; MAG="\033[35m"; CYA="\033[36m"
    OK="\033[92m"; WARN="\033[93m"; ERR="\033[91m"

_STATE = {"verbose": False, "quiet": False, "log": None}

def _strip_ansi(s): return re.sub(r"\x1b\[[0-9;]*m", "", s)

def _emit(msg, color=None, stream=None):
    if stream is None: stream = sys.stdout
    text = f"{getattr(C, color)}{msg}{C.R}" if color else msg
    if not _STATE["quiet"]:
        print(text, file=stream, flush=True)
    if _STATE["log"]:
        try: _STATE["log"].write(_strip_ansi(msg) + "\n"); _STATE["log"].flush()
        except Exception: pass

def say(m="", c=None): _emit(m, c)
def ok(m):   _emit(f"  {C.OK}✓{C.R} {m}")
def warn(m): _emit(f"  {C.YEL}!{C.R} {m}", stream=sys.stderr)
def err(m):  _emit(f"  {C.ERR}✗{C.R} {m}", stream=sys.stderr)
def info(m):
    if _STATE["verbose"]: _emit(f"  {C.DIM}·{C.R} {m}")
def head(m): _emit(f"\n{C.MAG}{C.B}▸ {m}{C.R}")

def clear():
    if _STATE["quiet"]: return
    os.system("cls" if os.name == "nt" else "clear")

def ask(prompt, default=""):
    if _STATE["quiet"]: return default
    tag = f" [{default}]" if default else ""
    try:
        v = input(f"{C.GRN}{prompt}{tag}: {C.R}").strip()
        return v if v else default
    except (EOFError, KeyboardInterrupt):
        return default

def confirm(prompt, default="y"):
    return ask(prompt, default).lower() in ("y", "yes")

def progress(label, done, total, extra=""):
    if _STATE["quiet"] or total <= 0: return
    pct = done / total * 100
    bar_len = 24
    filled = int(bar_len * done / total)
    bar = "█" * filled + "░" * (bar_len - filled)
    print(f"\r  {C.DIM}{label} [{bar}] {done}/{total} ({pct:5.1f}%) {extra}{C.R}",
          end="", flush=True)

def progress_done():
    if not _STATE["quiet"]: print()

# ═══════════════════════════════════════════════════════════════════
#  SAFE EXTRACTORS (anchored, lookahead-safe)
# ═══════════════════════════════════════════════════════════════════
_INT_RE   = re.compile(r"(?<![\d.])-?\d+(?![\d.])")
_FLOAT_RE = re.compile(r"(?<![\d.])-?\d+(?:\.\d+)?(?![\d.])")

def safe_int(t, default=0):
    if t is None: return default
    m = _INT_RE.search(str(t))
    if not m: return default
    try: return int(m.group())
    except ValueError: return default

def safe_float(t, default=0.0):
    if t is None: return default
    m = _FLOAT_RE.search(str(t))
    if not m: return default
    try: return float(m.group())
    except ValueError: return default

def safe_str(t, default=""): return str(t) if t is not None else default

def memkb_to_human(kb):
    try: kb = int(kb)
    except (TypeError, ValueError): return "?"
    for u in ("KB","MB","GB","TB"):
        if kb < 1024: return f"{kb:.1f} {u}"
        kb /= 1024.0
    return f"{kb:.1f} PB"

def human_bytes(b):
    try: b = float(b)
    except (TypeError, ValueError): return "?"
    for u in ("B","KiB","MiB","GiB","TiB"):
        if b < 1024: return f"{b:.1f}{u}"
        b /= 1024.0
    return f"{b:.1f}PiB"

def parse_kv_line(line):
    """Parse 'a=1, b=two words, c=3' honoring quotes and nested braces.
    Handles commas inside values correctly."""
    out = {}
    depth = 0; in_q = False; q = ""; buf = ""; tokens = []
    for ch in line:
        if in_q:
            buf += ch
            if ch == q: in_q = False
            continue
        if ch in ("'", '"'):
            in_q = True; q = ch; buf += ch; continue
        if ch == "{": depth += 1
        elif ch == "}": depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            tokens.append(buf.strip()); buf = ""; continue
        buf += ch
    if buf.strip(): tokens.append(buf.strip())
    for t in tokens:
        if "=" not in t: continue
        k, v = t.split("=", 1)
        k = k.strip(); v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "ERROR"

# ═══════════════════════════════════════════════════════════════════
#  ADB WRAPPER (list-form only)
# ═══════════════════════════════════════════════════════════════════
@dataclass
class Proc:
    code: int; out: str; err: str

def run(argv, timeout=120) -> Proc:
    if not isinstance(argv, (list, tuple)):
        raise TypeError("run() requires list argv")
    try:
        r = subprocess.run(list(argv), capture_output=True, text=True,
                           timeout=timeout, encoding="utf-8", errors="replace")
        return Proc(r.returncode, r.stdout or "", r.stderr or "")
    except subprocess.TimeoutExpired:
        return Proc(124, "", f"timeout {timeout}s")
    except FileNotFoundError as e:
        return Proc(127, "", str(e))
    except Exception as e:
        return Proc(1, "", str(e))

class Adb:
    def __init__(self, serial=None, timeout=120):
        self.serial = serial; self.timeout = timeout
    def _base(self):
        return ["adb"] + (["-s", self.serial] if self.serial else [])
    def sh(self, *a, timeout=None) -> Proc:
        return run(self._base() + ["shell", *a], timeout=timeout or self.timeout)
    def raw(self, *a, timeout=None) -> Proc:
        return run(self._base() + list(a), timeout=timeout or self.timeout)
    def pull(self, remote, local: Path, timeout=3600) -> Proc:
        local.parent.mkdir(parents=True, exist_ok=True)
        return self.raw("pull", remote, str(local), timeout=timeout)

def have(tool): return shutil.which(tool) is not None

# ═══════════════════════════════════════════════════════════════════
#  STATE
# ═══════════════════════════════════════════════════════════════════
@dataclass
class Finding:
    level: str; category: str; message: str; detail: str = ""

@dataclass
class State:
    serial: Optional[str] = None
    vendor: str = "generic"
    rooted: bool = False
    api: int = 0
    props: dict = field(default_factory=dict)
    session: Optional[Path] = None
    start_time: float = 0.0
    findings: list = field(default_factory=list)
    bytes_written: int = 0
    max_bytes: int = 0        # 0 = unlimited
    jobs: int = 4
    pulled: list = field(default_factory=list)  # (relpath, size, sha256)
    partial: bool = False
    ran_any: bool = False

    def add(self, lvl, cat, msg, detail=""):
        self.findings.append(Finding(lvl, cat, msg, detail))

    def budget_ok(self, extra=0):
        if self.max_bytes <= 0: return True
        return self.bytes_written + extra <= self.max_bytes

S = State()
ADB: Optional[Adb] = None

# ═══════════════════════════════════════════════════════════════════
#  OUTPUT
# ═══════════════════════════════════════════════════════════════════
def out(cat: str) -> Path:
    d = S.session / cat; d.mkdir(parents=True, exist_ok=True); return d

def _write(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(content), encoding="utf-8")
    S.bytes_written += len(str(content).encode("utf-8", "replace"))

def save(cat, name, content):
    if content is None: return None
    try:
        p = out(cat) / name
        if not S.budget_ok(len(str(content))):
            warn(f"budget cap hit, skipping {name}"); S.partial = True; return None
        _write(p, content); return p
    except Exception as e:
        warn(f"save {name}: {e}"); S.partial = True; return None

def save_json(cat, name, data):
    return save(cat, name, json.dumps(data, indent=2, default=str))

def write_csv(path: Path, rows: Iterable[dict]):
    rows = list(rows)
    if not rows: return
    keys = sorted({k for r in rows for k in r})
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader(); w.writerows(rows)
        S.bytes_written += path.stat().st_size
    except Exception as e:
        warn(f"csv {path.name}: {e}"); S.partial = True

def cat_size(cat):
    d = S.session / cat
    if not d.exists(): return 0, 0
    files = [f for f in d.rglob("*") if f.is_file()]
    return len(files), sum(f.stat().st_size for f in files)

def record_pull(local: Path):
    try:
        rel = str(local.relative_to(S.session))
        size = local.stat().st_size
        S.pulled.append((rel, size, sha256_file(local)))
        S.bytes_written += size
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════════
#  DEVICE
# ═══════════════════════════════════════════════════════════════════
def adb_restart():
    run(["adb","kill-server"], timeout=10); time.sleep(0.4)
    run(["adb","start-server"], timeout=15); time.sleep(0.3)

def list_devices():
    p = run(["adb","devices"])
    if p.code != 0: return []
    return [(l.split()[0], l.split()[1]) for l in p.out.splitlines()[1:]
            if len(l.split()) >= 2]

def wait_for_device(timeout=300):
    say(f"{C.YEL}Waiting for Android device via USB...{C.R}")
    say(f"{C.DIM}  Enable USB debugging, then plug in.{C.R}\n")
    start = time.time(); last = 0.0
    while time.time() - start < timeout:
        for serial, status in list_devices():
            if status == "device":
                if not _STATE["quiet"]: print()
                return serial
            if status == "unauthorized" and time.time() - last > 5:
                say(f"{C.WARN}  Device detected — tap ALLOW on phone{C.R}")
                last = time.time()
        if not _STATE["quiet"]:
            print(f"\r  {C.DIM}waiting... {int(time.time()-start)}s{C.R}",
                  end="", flush=True)
        time.sleep(1)
    if not _STATE["quiet"]: print()
    return None

def fetch_props(adb: Adb):
    """ONE getprop call, parsed locally. 10x faster than v3."""
    wanted = {
        "ro.product.model","ro.product.brand","ro.product.manufacturer",
        "ro.build.version.release","ro.build.version.sdk",
        "ro.product.cpu.abi","ro.serialno","ro.build.fingerprint",
        "ro.build.date","ro.build.version.security_patch",
        "ro.boot.verifiedbootstate","ro.boot.flash.locked",
        "ro.crypto.state","ro.product.name","ro.product.device",
        "ro.build.description","ro.build.id","ro.build.type",
        "ro.build.tags","ro.build.host","ro.build.user",
        "ro.debuggable","ro.secure",
    }
    props = {k: "?" for k in wanted}
    p = adb.sh("getprop", timeout=25)
    if p.code == 0:
        for line in p.out.splitlines():
            m = re.match(r"\[([^\]]+)\]: \[(.*)\]", line)
            if m and m.group(1) in wanted:
                props[m.group(1)] = m.group(2)
    try: api = int(props.get("ro.build.version.sdk","0") or 0)
    except ValueError: api = 0

    # IP (single call)
    p = adb.sh("ip","-f","inet","addr","show","wlan0", timeout=10)
    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", p.out)
    props["ip"] = m.group(1) if m else "?"

    # Battery
    p = adb.sh("dumpsys","battery", timeout=10)
    m = re.search(r"level:\s*(\d+)", p.out)
    props["battery"] = f"{m.group(1)}%" if m else "?"

    # Root
    p = adb.sh("su","-c","id", timeout=8)
    props["rooted"] = "uid=0" in p.out

    # Storage
    p = adb.sh("df","-h","/data", timeout=10)
    props["storage_total"] = "?"
    for line in p.out.splitlines():
        if "/data" in line:
            parts = line.split()
            if len(parts) >= 4:
                props["storage_total"] = (
                    f"{parts[1]} total, {parts[2]} used, {parts[3]} free")
    return props, api

def detect_vendor(props):
    t = f"{props.get('ro.product.brand','')} {props.get('ro.product.manufacturer','')}".lower()
    for k in ("xiaomi","redmi","poco"):
        if k in t: return "xiaomi"
    for k in ("samsung","huawei","honor","oneplus","oppo","realme","vivo","google","pixel"):
        if k in t: return k
    return "generic"

def discover_paths(adb: Adb):
    """ONE batched shell test. ~16x faster than v3."""
    base = [
        "/sdcard","/sdcard/DCIM","/sdcard/DCIM/Camera",
        "/sdcard/Pictures","/sdcard/Pictures/Screenshots",
        "/sdcard/Download","/sdcard/Documents","/sdcard/Movies",
        "/sdcard/Music",
        # Android 11+ scoped-storage locations
        "/sdcard/Android/media/com.whatsapp/WhatsApp/Media",
        "/sdcard/Android/media/org.telegram.messenger",
        "/sdcard/Android/data","/sdcard/Android/obb",
        # Legacy (Android <=10) — harmless if absent
        "/sdcard/WhatsApp","/sdcard/Telegram",
    ]
    extras = {
        "xiaomi":["/sdcard/MIUI","/sdcard/MIUI/backup"],
        "samsung":["/sdcard/Samsung"], "huawei":["/sdcard/Huawei"],
        "honor":["/sdcard/Honor"], "oneplus":["/sdcard/OnePlus"],
        "oppo":["/sdcard/OPPO"], "realme":["/sdcard/realme"],
        "vivo":["/sdcard/vivo"], "google":["/sdcard/Pixel"],
    }
    base.extend(extras.get(S.vendor, []))
    script = ";".join(f"[ -d '{p}' ] && echo {p}" for p in base)
    p = adb.sh(script, timeout=15)
    seen = {l.strip() for l in p.out.splitlines() if l.strip().startswith("/")}
    order = {p: i for i, p in enumerate(base)}
    return sorted(seen, key=lambda x: order.get(x, 10**9))

# ═══════════════════════════════════════════════════════════════════
#  CATEGORIES
# ═══════════════════════════════════════════════════════════════════
def grab_device_info():
    head("Device Info")
    p = S.props
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    content = f"""ANDROID DEVICE INFORMATION
{'='*64}
Generated: {now}

HARDWARE
  Model              {p.get('ro.product.model','?')}
  Brand              {p.get('ro.product.brand','?')}
  Manufacturer       {p.get('ro.product.manufacturer','?')}
  Product name       {p.get('ro.product.name','?')}
  Device code        {p.get('ro.product.device','?')}
  CPU architecture   {p.get('ro.product.cpu.abi','?')}
  Serial number      {p.get('ro.serialno','?')}

ANDROID SYSTEM
  Version            {p.get('ro.build.version.release','?')}
  SDK / API level    {p.get('ro.build.version.sdk','?')}
  Security patch     {p.get('ro.build.version.security_patch','?')}
  Build ID           {p.get('ro.build.id','?')}
  Build type         {p.get('ro.build.type','?')}
  Build date         {p.get('ro.build.date','?')}
  Build tags         {p.get('ro.build.tags','?')}
  Build host         {p.get('ro.build.host','?')}

SECURITY
  Verified boot      {p.get('ro.boot.verifiedbootstate','?')}
  Bootloader locked  {p.get('ro.boot.flash.locked','?')}
  Encryption         {p.get('ro.crypto.state','?')}
  ro.debuggable      {p.get('ro.debuggable','?')}
  ro.secure          {p.get('ro.secure','?')}
  Rooted             {'yes' if p.get('rooted') else 'no'}

STATUS
  Wi-Fi IP           {p.get('ip','?')}
  Battery            {p.get('battery','?')}
  Storage            {p.get('storage_total','?')}

Fingerprint:
  {p.get('ro.build.fingerprint','?')}

Description:
  {p.get('ro.build.description','?')}
"""
    save("01_device_info","device_report.txt", content)
    save_json("01_device_info","device.json", p)
    ok("Device report written")

def grab_system():
    head("System")
    # CPU
    cpu = ADB.sh("cat","/proc/cpuinfo").out
    cores = cpu.count("processor\t:") or cpu.count("processor :")
    model = "?"
    for kw in ("Hardware","model name","Processor"):
        m = re.search(rf"{kw}\s*:\s*(.+)", cpu)
        if m: model = m.group(1).strip(); break
    bogo = 0.0
    m = re.search(r"BogoMIPS\s*:\s*([\d.]+)", cpu)
    if m: bogo = safe_float(m.group(1))
    save("02_system","cpu_report.txt",
         f"CPU INFORMATION\n{'='*60}\nModel: {model}\nCores: {cores}\n"
         f"BogoMIPS: {bogo}\n\n{cpu}")
    save("02_system","cpu_raw.txt", cpu)

    # Memory
    mem = ADB.sh("cat","/proc/meminfo").out
    md = {}
    for line in mem.splitlines():
        if ":" in line:
            k, v = line.split(":", 1); md[k.strip()] = v.strip()
    tk = safe_int(md.get("MemTotal","0"))
    ak = safe_int(md.get("MemAvailable", md.get("MemFree","0")))
    uk = tk - ak
    st = safe_int(md.get("SwapTotal","0"))
    sf = safe_int(md.get("SwapFree","0"))
    su = st - sf
    usage = (uk/tk*100) if tk else 0
    swap_pct = (su/st*100) if st else 0
    save("02_system","memory_report.txt",
         f"MEMORY\n{'='*60}\n"
         f"Total: {memkb_to_human(tk)}  Avail: {memkb_to_human(ak)}\n"
         f"Used:  {memkb_to_human(uk)}  ({usage:.1f}%)\n"
         f"Swap:  {memkb_to_human(su)}/{memkb_to_human(st)} ({swap_pct:.1f}%)\n\n{mem}")
    if usage > 90: S.add("CRITICAL","System", f"Memory {usage:.0f}%")
    elif usage > 75: S.add("WARN","System", f"Memory {usage:.0f}%")

    # Storage
    df = ADB.sh("df","-h").out
    rep = "STORAGE\n" + "="*60 + "\n\n"; dp = 0
    for line in df.splitlines():
        if line.startswith("Filesystem") or not line.strip(): continue
        parts = line.split()
        if len(parts) >= 6:
            rep += f"{parts[5]:<24} {parts[1]:>6} used {parts[2]:>6} " \
                   f"avail {parts[3]:>6} ({parts[4]})\n"
            if parts[5] == "/data": dp = safe_int(parts[4])
    save("02_system","storage_report.txt", rep)
    save("02_system","storage_raw.txt", df)
    if dp > 95: S.add("CRITICAL","Storage", f"/data {dp}%")
    elif dp > 85: S.add("WARN","Storage", f"/data {dp}%")

    # Uptime / load
    save("02_system","uptime.txt", ADB.sh("uptime").out)
    la = ADB.sh("cat","/proc/loadavg").out
    save("02_system","loadavg.txt", la)
    lv = safe_float(la.split()[0] if la.strip() else "0")
    if cores and lv > cores * 2:
        S.add("WARN","System", f"Load {lv:.2f} on {cores} cores")

    save("02_system","getprop_full.txt", ADB.sh("getprop").out)
    ok(f"System ({cat_size('02_system')[0]} files)")

def grab_network():
    head("Network")
    iface = ADB.sh("ip","-brief","addr").out
    save("03_network","interfaces.txt", iface)
    save("03_network","routes.txt", ADB.sh("ip","route").out)
    arp = ADB.sh("ip","neigh").out
    save("03_network","arp.txt", arp)
    # DNS via getprop (no shell grep)
    gp = ADB.sh("getprop").out
    save("03_network","dns.txt",
         "\n".join(l for l in gp.splitlines() if "net.dns" in l))
    conns = ADB.sh("netstat","-tupn").out
    if not conns.strip(): conns = ADB.sh("ss","-tupn").out
    save("03_network","connections.txt", conns)
    save("03_network","wifi_info.txt",
         ADB.sh("dumpsys","wifi", timeout=45).out)
    ok(f"Network ({cat_size('03_network')[0]} files)")

def grab_apps():
    head("Apps")
    user_raw = ADB.sh("pm","list","packages","-3", timeout=25).out
    sys_raw  = ADB.sh("pm","list","packages","-s", timeout=25).out
    user = sorted(l.replace("package:","").strip()
                  for l in user_raw.splitlines() if l.strip())
    sysa = sorted(l.replace("package:","").strip()
                  for l in sys_raw.splitlines() if l.strip())

    rep = f"INSTALLED APPS\n{'='*60}\n"
    rep += f"User: {len(user)}   System: {len(sysa)}\n\n"
    rep += "USER\n" + "-"*60 + "\n" + "\n".join(user) + "\n\n"
    rep += "SYSTEM\n" + "-"*60 + "\n" + "\n".join(sysa) + "\n"
    save("04_apps","apps_report.txt", rep)

    # versions: concurrent
    info(f"Reading {len(user)} app versions (jobs={S.jobs})...")
    rows = []
    def one(pkg):
        d = ADB.sh("dumpsys","package", pkg, timeout=15).out
        row = {"package": pkg}
        for key in ("versionName","versionCode","firstInstallTime",
                    "lastUpdateTime","targetSdk","minSdk"):
            m = re.search(rf"{key}=([^\s]+)", d)
            if m: row[key] = m.group(1)
        return row
    done = 0
    with ThreadPoolExecutor(max_workers=S.jobs) as ex:
        futs = {ex.submit(one, pkg): pkg for pkg in user}
        for f in as_completed(futs):
            rows.append(f.result())
            done += 1
            progress("versions", done, len(user))
    progress_done()
    if rows: write_csv(out("04_apps") / "user_apps_versions.csv", rows)
    save_json("04_apps","apps.json",
              {"user": user, "system": sysa,
               "user_count": len(user), "system_count": len(sysa)})
    ok(f"Apps: {len(user)} user, {len(sysa)} system")

def grab_accounts():
    head("Accounts & Users")
    save("05_accounts","users.txt", ADB.sh("pm","list","users").out)
    dump = ADB.sh("dumpsys","account", timeout=45).out
    save("05_accounts","accounts_raw.txt", dump)
    blocks = re.findall(r"Account \{name=([^,]+), type=([^}]+)\}", dump)
    rep = f"ACCOUNTS ({len(blocks)})\n{'='*60}\n"
    for n, t in blocks: rep += f"  {n}  ({t})\n"
    save("05_accounts","accounts_report.txt", rep)
    ok(f"Accounts: {len(blocks)}")

def _content_query(cat, name, uri):
    """Run content query, parse robustly, report blocking honestly."""
    api = S.api
    p = ADB.sh("content","query","--uri", uri, timeout=60)
    raw = p.out or ""
    save(cat, f"{name}_raw.txt", raw)
    if p.err.strip(): save(cat, f"{name}_stderr.txt", p.err)

    rows = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("Row:"): continue
        row = parse_kv_line(line)
        if row: rows.append(row)

    if not rows:
        if api >= 30 and not S.rooted:
            S.add("INFO", cat, f"{name}: blocked on API {api} (non-root)",
                  "Use root, or export from a user app with READ_SMS etc.")
        else:
            S.add("INFO", cat, f"{name}: 0 rows returned")
    return rows

def grab_contacts():
    head("Contacts")
    rows = _content_query("06_contacts","contacts","content://contacts/phones/")
    rep = f"CONTACTS ({len(rows)})\n{'='*60}\n"
    for r in rows[:50]:
        rep += f"  {r.get('display_name', r.get('display_name_alt','?'))}  " \
               f"{r.get('data1','')}\n"
    save("06_contacts","contacts_report.txt", rep)
    if rows: write_csv(out("06_contacts")/"contacts.csv", rows)
    ok(f"Contacts: {len(rows)} rows")

def grab_sms():
    head("SMS")
    rows = _content_query("07_sms","sms","content://sms/")
    types = {}; senders = {}
    for r in rows:
        types[r.get("type","?")] = types.get(r.get("type","?"),0) + 1
        a = r.get("address","?"); senders[a] = senders.get(a,0) + 1
    tn = {"1":"Inbox","2":"Sent","3":"Draft","4":"Outbox","5":"Failed","6":"Queued"}
    rep = f"SMS ({len(rows)})\n{'='*60}\nBy type:\n"
    for t, c in sorted(types.items()): rep += f"  {tn.get(t,t)}: {c}\n"
    rep += "\nTop senders:\n"
    for a, c in sorted(senders.items(), key=lambda x: -x[1])[:30]:
        rep += f"  {a}: {c}\n"
    save("07_sms","sms_report.txt", rep)
    if rows: write_csv(out("07_sms")/"sms.csv", rows)
    ok(f"SMS: {len(rows)} rows")

def grab_calls():
    head("Call Log")
    rows = _content_query("08_calls","calls","content://call_log/calls")
    types = {}; nums = {}; durs = []
    for r in rows:
        types[r.get("type","?")] = types.get(r.get("type","?"),0) + 1
        n = r.get("number","?"); nums[n] = nums.get(n,0) + 1
        durs.append(safe_int(r.get("duration","0")))
    tn = {"1":"Incoming","2":"Outgoing","3":"Missed","4":"Voicemail",
          "5":"Rejected","6":"Blocked"}
    rep = f"CALL LOG ({len(rows)})\n{'='*60}\nBy type:\n"
    for t, c in sorted(types.items()): rep += f"  {tn.get(t,t)}: {c}\n"
    rep += f"\nTotal duration: {sum(durs)}s\nTop numbers:\n"
    for n, c in sorted(nums.items(), key=lambda x: -x[1])[:30]:
        rep += f"  {n}: {c}\n"
    save("08_calls","calls_report.txt", rep)
    if rows: write_csv(out("08_calls")/"calls.csv", rows)
    ok(f"Calls: {len(rows)} rows")

def grab_media_paths():
    head("Media Paths")
    paths = discover_paths(ADB)
    rep = f"MEDIA PATHS ({len(paths)})\n{'='*60}\n"
    rows = []
    for p in paths:
        so = ADB.sh("du","-sh", p, timeout=20).out.split()
        size = so[0] if so else "?"
        cnt = (ADB.sh("sh","-c", f"ls '{p}' 2>/dev/null | wc -l",
                      timeout=10).out or "").strip()
        rep += f"  {p}  size={size}  items={cnt}\n"
        rows.append({"path": p, "size": size, "items": cnt})
    save("09_media_paths","paths_report.txt", rep)
    save("09_media_paths","paths.txt", "\n".join(paths))
    save_json("09_media_paths","paths.json", rows)
    ok(f"Media paths: {len(paths)}")

def _pull_one_media(remote: str):
    name = remote.replace("/sdcard/","").replace("/","_")
    dest = out("09_media") / name
    info(f"pull {remote}")
    ADB.pull(remote, dest, timeout=7200)
    if dest.exists():
        cnt = sum(1 for _ in dest.rglob("*") if _.is_file())
        size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
        for f in dest.rglob("*"):
            if f.is_file(): record_pull(f)
        return (name, cnt, size)
    return (name, 0, 0)

def grab_media_files(paths):
    head("Media Files")
    if not paths: warn("no media paths"); return
    done = 0; total_files = 0; total_size = 0
    with ThreadPoolExecutor(max_workers=max(1, S.jobs // 2)) as ex:
        futs = {ex.submit(_pull_one_media, p): p for p in paths}
        for f in as_completed(futs):
            name, c, s = f.result()
            total_files += c; total_size += s; done += 1
            progress("media", done, len(paths), f"{name}")
    progress_done()
    ok(f"Media: {total_files} files ({human_bytes(total_size)})")

def grab_security():
    head("Security")
    p = S.props
    sysc = (ADB.sh("sh","-c","ls /system/etc/security/cacerts 2>/dev/null | wc -l").out or "").strip() or "?"
    userc = (ADB.sh("sh","-c","ls /data/misc/user/0/cacerts-added 2>/dev/null | wc -l").out or "").strip() or "?"
    userc_list = ADB.sh("sh","-c","ls /data/misc/user/0/cacerts-added 2>/dev/null").out or ""
    selinux = (ADB.sh("getenforce").out or "").strip() or "?"
    verifier = (ADB.sh("settings","get","global","package_verifier_enable").out or "").strip() or "?"
    unknown = (ADB.sh("settings","get","global","install_non_market_apps").out or "").strip() or "?"
    devopt = (ADB.sh("settings","get","global","development_settings_enabled").out or "").strip() or "?"
    adbnet = (ADB.sh("getprop","service.adb.tcp.port").out or "").strip()

    warn_list = []
    if p.get("rooted"): warn_list.append("Device is ROOTED"); S.add("WARN","Security","Device rooted")
    if userc not in ("0","?",""):
        warn_list.append(f"{userc} user CA cert(s)"); S.add("WARN","Security",f"{userc} user CAs")
    if verifier == "0": warn_list.append("Play Protect OFF"); S.add("WARN","Security","Verifier disabled")
    if unknown == "1": warn_list.append("Unknown sources ON"); S.add("WARN","Security","Unknown sources enabled")
    if adbnet: warn_list.append(f"ADB over network (port {adbnet})"); S.add("CRITICAL","Security",f"ADB tcpip {adbnet}")
    if selinux.lower() == "permissive":
        warn_list.append("SELinux Permissive"); S.add("CRITICAL","Security","SELinux permissive")
    if p.get("ro.debuggable") == "1":
        warn_list.append("ro.debuggable=1"); S.add("WARN","Security","ro.debuggable=1")

    rep = f"""SECURITY AUDIT
{'='*60}
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Verified boot      {p.get('ro.boot.verifiedbootstate','?')}
Bootloader locked  {p.get('ro.boot.flash.locked','?')}
SELinux            {selinux}
Encryption         {p.get('ro.crypto.state','?')}
Rooted             {'YES' if p.get('rooted') else 'no'}
Developer options  {devopt}
Play Protect       {verifier}
Unknown sources    {unknown}
ADB over network   {adbnet or 'disabled'}

System CA certs    {sysc}
User CA certs      {userc}
User-installed:
{userc_list or '  (none)'}

FINDINGS
{'-'*60}
"""
    if warn_list:
        for w in warn_list: rep += f"  ! {w}\n"
    else:
        rep += "  No significant issues.\n"
    save("10_security","security_audit.txt", rep)
    ok(f"Security ({len(warn_list)} findings)")

def grab_processes():
    head("Processes")
    ps = ADB.sh("ps","-A").out
    save("11_processes","processes_raw.txt", ps)
    groups = {}
    for line in ps.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 9:
            groups.setdefault(parts[0], []).append(" ".join(parts[8:]))
    total = sum(len(v) for v in groups.values())
    rep = f"PROCESSES ({total})\n{'='*60}\n"
    for u, procs in sorted(groups.items(), key=lambda x: -len(x[1])):
        rep += f"\n{u} ({len(procs)}):\n"
        for proc in procs[:80]: rep += f"  {proc}\n"
        if len(procs) > 80: rep += f"  ... +{len(procs)-80} more\n"
    save("11_processes","processes_report.txt", rep)
    rows = []
    for line in ps.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 9:
            rows.append({"user": parts[0], "pid": parts[1], "ppid": parts[2],
                         "name": " ".join(parts[8:])})
    if rows: write_csv(out("11_processes")/"processes.csv", rows)
    ok(f"Processes: {total}")

def grab_services():
    head("Services")
    save("12_services","services.txt",
         ADB.sh("dumpsys","activity","services", timeout=45).out)
    ok("Services saved")

def grab_scheduled():
    head("Scheduled Tasks")
    save("13_scheduled","jobs.txt",
         ADB.sh("dumpsys","jobscheduler", timeout=45).out)
    save("13_scheduled","alarms.txt",
         ADB.sh("dumpsys","alarm", timeout=45).out)
    ok("Scheduled saved")

def grab_installed_apks():
    head("Installed APKs")
    user_raw = ADB.sh("pm","list","packages","-3", timeout=25).out
    pkgs = sorted(l.replace("package:","").strip()
                  for l in user_raw.splitlines() if l.strip())
    if not pkgs: warn("no user packages"); return
    apk_dir = out("14_apks")

    def one(pkg):
        po = ADB.sh("pm","path", pkg, timeout=10).out
        if "package:" not in po: return (pkg, 0)
        apk_path = po.replace("package:","").strip().splitlines()[0]
        dest = apk_dir / f"{pkg}.apk"
        if dest.exists() and dest.stat().st_size > 0:
            return (pkg, dest.stat().st_size)
        ADB.pull(apk_path, dest, timeout=180)
        if dest.exists():
            record_pull(dest)
            return (pkg, dest.stat().st_size)
        return (pkg, 0)

    done = 0; pulled = 0; total_size = 0
    with ThreadPoolExecutor(max_workers=S.jobs) as ex:
        futs = {ex.submit(one, pkg): pkg for pkg in pkgs}
        for f in as_completed(futs):
            pkg, size = f.result()
            if size > 0: pulled += 1; total_size += size
            done += 1
            progress("apks", done, len(pkgs), f"{pkg[:30]}")
    progress_done()
    ok(f"APKs: {pulled}/{len(pkgs)} ({human_bytes(total_size)})")

def grab_top_folders():
    head("Top Folders")
    raw = ADB.sh("du","-h","-d","2","/sdcard", timeout=120).out
    lines = [l for l in raw.splitlines() if l.strip()]
    try:
        lines.sort(key=lambda l: safe_int(l.split("\t")[0]) if "\t" in l else
                   safe_int(l.split()[0]) if l.split() else 0)
    except Exception: pass
    top = lines[-30:]
    rep = f"TOP FOLDERS ({len(lines)} scanned)\n{'='*60}\n"
    for line in reversed(top): rep += line + "\n"
    save("16_top_folders","top_folders.txt", rep)
    ok(f"Top folders ({len(lines)} scanned)")

def grab_extras():
    head("Extras")
    parts = ["EXTRA SYSTEM INFO\n" + "="*60 + "\n\n"]
    parts.append("Kernel:\n" + (ADB.sh("uname","-a").out or "") + "\n\n")
    parts.append("id:\n" + (ADB.sh("id").out or "") + "\n\n")
    parts.append("BATTERY:\n" + (ADB.sh("dumpsys","battery", timeout=20).out or "") + "\n\n")
    parts.append("BLUETOOTH:\n" +
                 (ADB.sh("dumpsys","bluetooth_manager", timeout=20).out or "") + "\n")
    save("15_extras","extras.txt", "".join(parts))
    ok("Extras saved")

# ═══════════════════════════════════════════════════════════════════
#  MANIFEST + REPORT
# ═══════════════════════════════════════════════════════════════════
def write_manifest():
    if not S.pulled: return
    lines = [f"{h}  {rel}" for rel, _, h in S.pulled]
    save("", "MANIFEST.sha256", "\n".join(lines) + "\n")
    ok(f"MANIFEST.sha256 ({len(S.pulled)} entries)")

def generate_report():
    head("Final Report")
    p = S.props
    elapsed = int(time.time() - S.start_time)
    total_files = 0; total_size = 0
    for d in sorted(S.session.iterdir()):
        if not d.is_dir(): continue
        files = [f for f in d.rglob("*") if f.is_file()]
        total_files += len(files)
        total_size += sum(f.stat().st_size for f in files)

    rep = f"""ANDROID DEVICE GRAB — FINAL REPORT
{'='*64}

Generated:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Duration:     {elapsed}s
Session:      {S.session}
Tool version: adbgrab v{VERSION}

DEVICE
  Model          {p.get('ro.product.model','?')}
  Brand          {p.get('ro.product.brand','?')}
  Manufacturer   {p.get('ro.product.manufacturer','?')}
  Android        {p.get('ro.build.version.release','?')} (API {S.api})
  Serial         {p.get('ro.serialno','?')}
  Vendor class   {S.vendor}
  Rooted         {'yes' if p.get('rooted') else 'no'}
  Wi-Fi IP       {p.get('ip','?')}
  Battery        {p.get('battery','?')}
  Storage        {p.get('storage_total','?')}

COLLECTED DATA
  Total files    {total_files}
  Total size     {human_bytes(total_size)}

  By category:
"""
    for d in sorted(S.session.iterdir()):
        if not d.is_dir(): continue
        files = [f for f in d.rglob("*") if f.is_file()]
        rep += f"    {d.name:<24} {len(files):>5} files  " \
               f"{human_bytes(sum(f.stat().st_size for f in files)):>10}\n"

    rep += f"\nFINDINGS ({len(S.findings)})\n{'-'*64}\n"
    if S.findings:
        for f in S.findings:
            rep += f"  [{f.level:<8}] [{f.category:<10}] {f.message}\n"
            if f.detail: rep += f"      {f.detail}\n"
    else:
        rep += "  None.\n"

    if S.pulled:
        rep += f"\nPULLED ARTIFACTS ({len(S.pulled)})\n{'-'*64}\n"
        for rel, size, h in S.pulled[:200]:
            rep += f"  {h[:16]}  {human_bytes(size):>10}  {rel}\n"
        if len(S.pulled) > 200:
            rep += f"  ... +{len(S.pulled)-200} more (see MANIFEST.sha256)\n"

    save("", "REPORT.txt", rep)

    # Minimal valid markdown
    md = [f"# Android Device Grab\n",
          f"- Generated: {datetime.now().isoformat(timespec='seconds')}",
          f"- Session: `{S.session}`",
          f"- Device: **{p.get('ro.product.model','?')}** "
          f"({p.get('ro.product.brand','?')}), "
          f"Android {p.get('ro.build.version.release','?')} (API {S.api})",
          f"- Rooted: {'yes' if p.get('rooted') else 'no'}",
          f"- Files: {total_files} ({human_bytes(total_size)})\n",
          "## Findings\n"]
    if S.findings:
        for f in S.findings:
            md.append(f"- **{f.level}** · {f.category} · {f.message}")
    else:
        md.append("- None")
    md.append("\n## Categories\n")
    for d in sorted(S.session.iterdir()):
        if not d.is_dir(): continue
        files = [f for f in d.rglob("*") if f.is_file()]
        md.append(f"- `{d.name}` — {len(files)} files")
    md.append("")
    save("", "REPORT.md", "\n".join(md))

    ok("REPORT.txt + REPORT.md")
    return total_files, total_size

def print_summary(total_files, total_size):
    say()
    say(f"{C.MAG}{C.B}{'═'*55}{C.R}")
    say(f"{C.OK}{C.B}                GRAB COMPLETE{C.R}")
    say(f"{C.MAG}{C.B}{'═'*55}{C.R}\n")
    say(f"  {C.B}Output:{C.R} {C.CYA}{S.session}{C.R}")
    say(f"  {C.B}Total:{C.R}  {total_files} files ({human_bytes(total_size)})\n")
    for d in sorted(S.session.iterdir()):
        if not d.is_dir(): continue
        files = [f for f in d.rglob("*") if f.is_file()]
        say(f"    {C.CYA}{d.name:<24}{C.R} {len(files):>5} files  "
            f"{C.DIM}{human_bytes(sum(f.stat().st_size for f in files))}{C.R}")
    if S.findings:
        say(f"\n  {C.B}Findings:{C.R}")
        for f in S.findings:
            col = {"INFO":C.CYA,"WARN":C.YEL,"CRITICAL":C.ERR}.get(f.level,C.R)
            say(f"    {col}[{f.level}]{C.R} {f.message}")
    say(f"\n  {C.B}Read first:{C.R} {C.CYA}{S.session}/REPORT.txt{C.R}\n")

# ═══════════════════════════════════════════════════════════════════
#  PRESETS
# ═══════════════════════════════════════════════════════════════════
CATEGORIES = {
    "device":     grab_device_info,
    "system":     grab_system,
    "network":    grab_network,
    "apps":       grab_apps,
    "accounts":   grab_accounts,
    "contacts":   grab_contacts,
    "sms":        grab_sms,
    "calls":      grab_calls,
    "media_paths":grab_media_paths,
    "security":   grab_security,
    "processes":  grab_processes,
    "services":   grab_services,
    "scheduled":  grab_scheduled,
    "apks":       grab_installed_apks,
    "top_folders":grab_top_folders,
    "extras":     grab_extras,
}

PRESET_QUICK = ["device","system","apps","security","extras"]
PRESET_STANDARD = ["device","system","network","apps","accounts",
                   "contacts","sms","calls","media_paths","security",
                   "processes","services","scheduled","top_folders","extras"]
PRESET_FULL = PRESET_STANDARD + ["apks"]

def run_categories(names, with_media=False):
    for name in names:
        fn = CATEGORIES.get(name)
        if not fn:
            warn(f"unknown category {name}"); continue
        try:
            fn()
            S.ran_any = True
        except Exception as e:
            err(f"{name} failed: {e}"); S.partial = True
    if with_media:
        try:
            paths = discover_paths(ADB)
            media = [p for p in paths if any(x in p for x in
                ["DCIM","Pictures","Download","Movies","Documents","Music",
                 "WhatsApp","Telegram"])]
            grab_media_files(media)
            S.ran_any = True
        except Exception as e:
            err(f"media failed: {e}"); S.partial = True

# ═══════════════════════════════════════════════════════════════════
#  MENU
# ═══════════════════════════════════════════════════════════════════
def main_menu():
    while True:
        clear()
        say(f"{C.MAG}{C.B}{'═'*58}{C.R}")
        say(f"{C.B}           ADB GRAB v{VERSION}  ·  {len(CATEGORIES)} categories{C.R}")
        say(f"{C.MAG}{C.B}{'═'*58}{C.R}\n")
        if S.props:
            p = S.props
            say(f"  {C.B}Device:{C.R} {p.get('ro.product.model','?')} "
                f"({p.get('ro.product.brand','?')})  "
                f"API {S.api}  {'rooted' if p.get('rooted') else 'not rooted'}")
            say(f"  {C.B}Output:{C.R} {S.session}\n")
        say(f"  {C.GRN}1{C.R} QUICK        device + system + apps + security  {C.DIM}(~20s){C.R}")
        say(f"  {C.GRN}2{C.R} STANDARD     all text data                      {C.DIM}(~90s){C.R}")
        say(f"  {C.GRN}3{C.R} FULL         standard + APKs                    {C.DIM}(~3min){C.R}")
        say(f"  {C.GRN}4{C.R} MEDIA        standard + all photos/videos       {C.DIM}(varies){C.R}")
        say(f"  {C.GRN}5{C.R} EVERYTHING   full + media                       {C.DIM}(long){C.R}\n")
        say(f"  {C.GRN}6{C.R} Pick categories manually")
        say(f"  {C.GRN}7{C.R} Device info only")
        say(f"  {C.GRN}8{C.R} Security only")
        say(f"  {C.GRN}9{C.R} Top folders\n")
        say(f"  {C.RED}q{C.R} Quit\n")
        ch = ask("")
        if ch.lower() == "q": return
        if   ch == "1": run_categories(PRESET_QUICK)
        elif ch == "2": run_categories(PRESET_STANDARD)
        elif ch == "3": run_categories(PRESET_FULL)
        elif ch == "4": run_categories(PRESET_STANDARD, with_media=True)
        elif ch == "5": run_categories(PRESET_FULL, with_media=True)
        elif ch == "6": custom_pick()
        elif ch == "7": run_categories(["device"])
        elif ch == "8": run_categories(["security"])
        elif ch == "9": run_categories(["top_folders"])
        else: continue
        if S.ran_any:
            write_manifest()
            tf, ts = generate_report()
            print_summary(tf, ts)
        ask("Press Enter to return...")

def custom_pick():
    clear()
    names = list(CATEGORIES.keys())
    say(f"{C.MAG}{C.B}═══ CUSTOM PICK ═══{C.R}\n")
    for i, n in enumerate(names, 1): say(f"  {C.GRN}{i:>2}.{C.R} {n}")
    say(f"\n  {C.GRN}a{C.R} ALL   {C.GRN}0{C.R} Cancel\n")
    ch = ask("", "0")
    if ch in ("0",""): return
    if ch.lower() == "a":
        run_categories(names); return
    try:
        idxs = [int(x.strip())-1 for x in ch.split(",")]
        chosen = [names[i] for i in idxs if 0 <= i < len(names)]
        run_categories(chosen)
    except (ValueError, IndexError):
        warn("Invalid selection")

# ═══════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════
def parse_args():
    ap = argparse.ArgumentParser(
        prog="adbgrab", description=f"adbgrab v{VERSION}")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--standard", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--media", action="store_true")
    ap.add_argument("--everything", action="store_true")
    ap.add_argument("--all", action="store_true", help="run all categories")
    ap.add_argument("--only", help="comma-separated category names")
    ap.add_argument("--list", action="store_true", help="list categories")
    ap.add_argument("--out", help="output directory")
    ap.add_argument("--jobs", type=int, default=4,
                    help="parallel pull jobs (default 4)")
    ap.add_argument("--no-media", action="store_true",
                    help="skip media even if preset includes it")
    ap.add_argument("--no-apks", action="store_true",
                    help="skip APK pull")
    ap.add_argument("--max-bytes", type=int, default=0,
                    help="host disk cap in bytes (0=unlimited)")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    return ap.parse_args()

def main():
    args = parse_args()
    _STATE["verbose"] = args.verbose
    _STATE["quiet"]   = args.quiet
    S.jobs = max(1, args.jobs)
    S.max_bytes = args.max_bytes

    if args.list:
        for n in CATEGORIES: print(n)
        return 0

    if not have("adb"):
        err("adb not in PATH"); return 1

    clear()
    say(f"{C.MAG}{C.B}{'═'*58}{C.R}")
    say(f"{C.B}         ADB GRAB v{VERSION}  ·  Automated Collection{C.R}")
    say(f"{C.MAG}{C.B}{'═'*58}{C.R}")

    adb_restart()
    serial = wait_for_device()
    if not serial:
        err("no device"); return 2
    S.serial = serial; ADB = Adb(serial)

    info("Reading device properties...")
    try:
        S.props, S.api = fetch_props(ADB)
    except Exception as e:
        err(f"prop read failed: {e}"); return 3
    S.vendor = detect_vendor(S.props)
    S.rooted = bool(S.props.get("rooted"))
    ok(f"Device: {S.props.get('ro.product.model','?')}  API {S.api}")

    base = Path(args.out).expanduser() if args.out else Path.home()/"adb_grabs"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    model = re.sub(r"[^\w]+","_", S.props.get("ro.product.model","device"))
    S.session = base / f"{ts}_{model}"
    S.session.mkdir(parents=True, exist_ok=True)
    try:
        _STATE["log"] = open(S.session/"adbgrab.log","w",encoding="utf-8")
    except Exception:
        _STATE["log"] = None
    S.start_time = time.time()
    ok(f"Session: {S.session}\n")

    # signal handler — write partial report on Ctrl-C
    def on_sigint(signum, frame):
        say(f"\n{C.YEL}interrupted — writing partial report{C.R}")
        try:
            if S.ran_any:
                write_manifest(); generate_report()
        except Exception: pass
        sys.exit(130)
    signal.signal(signal.SIGINT, on_sigint)

    try:
        if args.list: pass
        elif args.only:
            names = [n.strip() for n in args.only.split(",") if n.strip()]
            run_categories(names, with_media=args.media and not args.no_media)
        elif args.everything or args.all:
            run_categories(PRESET_FULL,
                           with_media=not args.no_media)
        elif args.media:
            run_categories(PRESET_STANDARD, with_media=not args.no_media)
        elif args.full:
            cats = PRESET_FULL if not args.no_apks else PRESET_STANDARD
            run_categories(cats)
        elif args.standard:
            run_categories(PRESET_STANDARD)
        elif args.quick:
            run_categories(PRESET_QUICK)
        else:
            main_menu()
            return 0

        if S.ran_any:
            write_manifest()
            tf, ts_ = generate_report()
            print_summary(tf, ts_)
        return 0 if not S.partial else 3
    except SystemExit:
        raise
    except Exception as e:
        err(f"unhandled: {e}"); S.partial = True
        return 3
    finally:
        if _STATE["log"]:
            try: _STATE["log"].close()
            except Exception: pass

if __name__ == "__main__":
    sys.exit(main())

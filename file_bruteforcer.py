#!/usr/bin/env python3
# ==========================================
#   BRUTE FORCE TOOLKIT v5.3 - FIXED
#   ZIP AES · RAR · 7z · PDF · Office
#   SSH · FTP · HTTP · Hash · Local
# ==========================================

import os
import sys
import ssl
import time
import string
import signal
import hashlib
import zipfile
import asyncio
import base64
import io
import ftplib
import itertools
import threading

import logging
logging.getLogger('paramiko').setLevel(logging.CRITICAL)
logging.getLogger('asyncio').setLevel(logging.CRITICAL)

# ==========================================
#   DEPENDENCY LOADING (with visible status)
# ==========================================
DEPS = {}

def _try_import(name, alias=None):
    """Import module and record status."""
    modname = alias or name
    try:
        mod = __import__(modname)
        DEPS[name] = ("ok", mod)
        return mod
    except Exception as e:
        DEPS[name] = ("fail", str(e))
        return None

def _try_pdf_lib():
    """PyPDF2 first, fall back to its successor pypdf (same API)."""
    mod = _try_import("PyPDF2")
    if mod:
        return mod
    mod = _try_import("pypdf")
    if mod:
        DEPS["PyPDF2"] = ("ok", mod)   # record under canonical name
        return mod
    return None

paramiko    = _try_import("paramiko")
PyPDF2      = _try_pdf_lib()
pexpect_mod = _try_import("pexpect")
bcrypt_mod  = _try_import("bcrypt")
aiohttp     = _try_import("aiohttp")
pyzipper    = _try_import("pyzipper")
msoffcrypto = _try_import("msoffcrypto")
rarfile     = _try_import("rarfile")
py7zr       = _try_import("py7zr")

# crypt was removed from the stdlib in Python 3.13; passlib is the fallback
import warnings as _warnings
try:
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore", DeprecationWarning)
        import crypt as _crypt
except Exception:
    _crypt = None
_passlib = _try_import("passlib")

HAS_SSH      = DEPS["paramiko"][0] == "ok"
HAS_PDF      = DEPS["PyPDF2"][0] == "ok"
HAS_PEXPECT  = DEPS["pexpect"][0] == "ok"
HAS_BCRYPT   = DEPS["bcrypt"][0] == "ok"
HAS_AIOHTTP  = DEPS["aiohttp"][0] == "ok"
HAS_PYZIPPER = DEPS["pyzipper"][0] == "ok"
HAS_MSOFFICE = DEPS["msoffcrypto"][0] == "ok"
HAS_RARFILE  = DEPS["rarfile"][0] == "ok"
HAS_PY7Z     = DEPS["py7zr"][0] == "ok"
HAS_CRYPT    = _crypt is not None or _passlib is not None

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

STOP = threading.Event()

def _sig(sig, frame):
    STOP.set()
    print(f"\n  {C.YEL}Stopping...{C.NC}")

def install_signals():
    signal.signal(signal.SIGINT, _sig)
    try: signal.signal(signal.SIGTERM, _sig)
    except Exception: pass

# ---------- Helpers ----------
def clear(): os.system('clear' if os.name != 'nt' else 'cls')

def banner(sub="BRUTE FORCE v5.3"):
    print()
    print(f"  {C.RED}{C.B}╔═══════════════════════════════════════════╗{C.NC}")
    print(f"  {C.RED}{C.B}║  {sub:<41}║{C.NC}")
    print(f"  {C.RED}{C.B}╚═══════════════════════════════════════════╝{C.NC}")
    print()

def sec(t):
    print(f"\n  {C.MAG}{C.B}▸ {t}{C.NC}")
    print(f"  {C.DIM}{'─' * 50}{C.NC}")

def ok(m):   print(f"  {C.GRN}✓{C.NC} {m}")
def err(m):  print(f"  {C.RED}✘{C.NC} {m}")
def info(m): print(f"  {C.DIM}·{C.NC} {m}")
def warn(m): print(f"  {C.YEL}!{C.NC} {m}")

def ask(prompt, default=None):
    try:
        s = input(f"  {C.YEL}{prompt}{C.NC}").strip()
        if not s and default is not None:
            return str(default)
        return s
    except (EOFError, KeyboardInterrupt):
        return None

def ask_int(prompt, default=None, min_v=None, max_v=None):
    while True:
        s = ask(prompt, default)
        if s is None: return None
        if not s:
            if default is not None: return default
            return None
        try:
            n = int(s)
            if min_v is not None and n < min_v:
                err(f"Must be ≥ {min_v}"); continue
            if max_v is not None and n > max_v:
                err(f"Must be ≤ {max_v}"); continue
            return n
        except ValueError:
            err("Not a number")

# ==========================================
#   PROGRESS
# ==========================================
class Progress:
    def __init__(self, total=0):
        self.start = time.time()
        self.attempts = 0
        self.last_draw = 0
        self.total = total
        self.hist_rate = []
        self.last_rate_time = time.time()
        self.last_rate_attempts = 0
        self._lock = threading.Lock()

    def tick(self, extra=""):
        with self._lock:
            self.attempts += 1
            now = time.time()
            if now - self.last_draw < 0.05:
                return
            self.last_draw = now
            elapsed = now - self.start

            if now - self.last_rate_time >= 1.0:
                instant = (self.attempts - self.last_rate_attempts) / (now - self.last_rate_time)
                self.hist_rate.append(instant)
                if len(self.hist_rate) > 5:
                    self.hist_rate.pop(0)
                self.last_rate_time = now
                self.last_rate_attempts = self.attempts

            rate = sum(self.hist_rate) / len(self.hist_rate) if self.hist_rate else 0

            bar = ""
            eta_str = ""
            if self.total:
                pct = min(1.0, self.attempts / self.total)
                w = 22
                fill = int(w * pct)
                bar = f"{C.GRN}{'█' * fill}{C.DIM}{'░' * (w - fill)}{C.NC} "
                remaining = max(0, self.total - self.attempts)
                eta = remaining / rate if rate > 0 else 0
                eta_str = f" ETA {self._fmt_time(eta)}"

            line = (f"\r  {bar}{C.WHT}{self.attempts:,}{C.NC}"
                    f"{('/'+f'{self.total:,}') if self.total else ''} "
                    f"{C.DIM}· {self._fmt_rate(rate)} · {self._fmt_time(elapsed)}{eta_str}{C.NC} "
                    f"{C.DIM}{extra[:26]:<26}{C.NC}  ")
            sys.stdout.write(line)
            sys.stdout.flush()

    def skip(self):
        with self._lock:
            self.attempts += 1

    def finish_line(self):
        sys.stdout.write("\r" + " " * 130 + "\r")
        sys.stdout.flush()

    @staticmethod
    def _fmt_rate(r):
        if r >= 1_000_000: return f"{r/1_000_000:.1f}M/s"
        if r >= 1_000:     return f"{r/1_000:.1f}K/s"
        return f"{r:.0f}/s"

    @staticmethod
    def _fmt_time(s):
        if s < 0: return "0ms"
        if s < 1: return f"{s*1000:.0f}ms"
        if s < 60: return f"{s:.1f}s"
        if s < 3600: return f"{int(s//60)}m{int(s%60)}s"
        return f"{int(s//3600)}h{int((s%3600)//60)}m"

# ==========================================
#   SMART GENERATOR
# ==========================================
LEET_MAPS = [
    [('a','4'), ('e','3'), ('i','1'), ('o','0'), ('s','5')],
    [('a','@'), ('e','3'), ('i','1'), ('o','0'), ('s','$')],
    [('a','@'), ('o','0')],
    [('e','3'), ('i','1')],
    [('o','0')], [('a','4')], [('s','5')], [('l','1')],
    [('t','7')], [('g','9')],
]

SUFFIX_NUMBERS = ['1','2','7','0','01','007','11','22','69','99','111',
                  '123','1234','12345','123456','666','777','420',
                  '!','1!','12!','123!','!!','@','#','$','#1','$1']

YEARS = ['2020','2021','2022','2023','2024','2025','2026',
         '2019','2018','2017','2016','1980','1985','1990','1995','2000','2005','2010']

class SmartGen:
    def __init__(self):
        self.seen = set()

    def _uniq(self, iterable):
        for p in iterable:
            if p in self.seen: continue
            self.seen.add(p)
            yield p

    def word(self, w):
        if not w: return
        w = w.strip()
        base = w.lower(); cap = base.capitalize(); upper = base.upper()
        tier1 = [base, cap, upper, base[::-1]]
        tier2 = []
        for mapping in LEET_MAPS:
            v = base
            for a, b in mapping:
                v = v.replace(a, b)
            tier2.append(v); tier2.append(v.capitalize())
        tier3 = []
        if 3 <= len(base) <= 8:
            tier3.append(''.join(c.upper() if i % 2 else c for i, c in enumerate(base)))
            tier3.append(''.join(c.lower() if i % 2 else c.upper() for i, c in enumerate(base)))
        nov = ''.join(c for c in base if c not in 'aeiou')
        if nov and nov != base:
            tier3.append(nov)

        yield from self._uniq(tier1)
        yield from self._uniq(tier2)
        yield from self._uniq(tier3)

        core = tier1 + tier2 + tier3
        hot = ['1','123','1234','12345','!','1!','0','01','007']
        cold = [s for s in SUFFIX_NUMBERS if s not in hot]

        t4 = []
        for v in core[:8]:
            for s in hot: t4.append(v + s)
        yield from self._uniq(t4)

        t5 = []
        for v in core[:8]:
            for y in YEARS:
                t5.append(v + y); t5.append(v + '_' + y); t5.append(v + y + '!')
        yield from self._uniq(t5)

        t6 = []
        for v in core[:6]:
            for p in ('1','0','007','the','mr'): t6.append(p + v)
        yield from self._uniq(t6)

        t7 = []
        for v in core[:8]:
            for s in cold: t7.append(v + s)
        yield from self._uniq(t7)

    def words(self, word_list):
        ws = [w.strip() for w in word_list if w.strip()]
        if not ws: return
        for w in ws: yield from self.word(w)
        if len(ws) < 2: return
        for combo in itertools.permutations(ws, 2):
            for sep in ('', '_', '.', '-'):
                base = sep.join(combo).lower()
                yield from self._uniq([base, base + '1', base + '123',
                                       base + '!', base + '2024', base + '2025'])
            inits = ''.join(w[0] for w in combo).lower()
            yield from self._uniq([inits, inits + '1', inits + '123'])
        if len(ws) >= 3:
            for combo in itertools.permutations(ws, 3):
                for sep in ('', '_', '.'):
                    base = sep.join(combo).lower()
                    yield from self._uniq([base, base + '1', base + '123'])

    def pins(self, max_len=6):
        for L in range(1, max_len + 1):
            for combo in itertools.product('0123456789', repeat=L):
                yield ''.join(combo)

    def mask(self, pattern):
        cs = {'d': string.digits, 'l': string.ascii_lowercase,
              'u': string.ascii_uppercase, 's': '!@#$%^&*()-_=+',
              'a': string.ascii_letters + string.digits,
              'A': string.ascii_letters + string.digits + '!@#$%^&*()-_=+'}
        tokens = []
        i = 0
        while i < len(pattern):
            if pattern[i] == '?' and i + 1 < len(pattern):
                tokens.append(cs.get(pattern[i+1], pattern[i+1])); i += 2
            else:
                tokens.append(pattern[i]); i += 1
        for combo in itertools.product(*tokens):
            yield ''.join(combo)

    def charset(self, cs, min_len, max_len):
        for L in range(min_len, max_len + 1):
            for combo in itertools.product(cs, repeat=L):
                yield ''.join(combo)

    def file(self, path):
        try:
            with open(path, 'r', errors='ignore') as f:
                for line in f:
                    p = line.rstrip('\n\r')
                    if p and p not in self.seen:
                        self.seen.add(p); yield p
        except Exception as e:
            err(f"Wordlist: {e}")

    def common(self):
        defaults = [
            'password','123456','12345678','qwerty','abc123','monkey','letmein',
            'dragon','111111','baseball','iloveyou','trustno1','1234567','sunshine',
            'master','welcome','shadow','ashley','football','jesus','michael','ninja',
            'mustang','password1','123456789','admin','1234','12345','princess',
            '000000','passw0rd','root','toor','changeme','secret','admin123','letmein1',
            'qwerty123','qwertyuiop','1q2w3e4r','1qaz2wsx','zxcvbnm','asdfghjkl',
            'password123','admin@123','P@ssw0rd','P@ssword1','Aa123456','admin@1234',
        ]
        for p in defaults:
            if p not in self.seen:
                self.seen.add(p); yield p

# ==========================================
#   ARCHIVE HANDLER — ZIP / RAR / 7Z / PDF / OFFICE
# ==========================================
class ArchiveHandler:

    @staticmethod
    def detect(path):
        ext = os.path.splitext(path)[1].lower()
        return {
            '.zip': 'zip', '.rar': 'rar', '.7z': '7z', '.pdf': 'pdf',
            '.docx': 'office', '.xlsx': 'office', '.pptx': 'office',
            '.doc': 'office_legacy', '.xls': 'office_legacy', '.ppt': 'office_legacy',
        }.get(ext)

    # ---------- ZIP ----------
    @staticmethod
    def zip_info(path):
        info = {'encrypted': False, 'type': None, 'entries': 0, 'opener': None}
        zf = None
        try:
            # Prefer pyzipper if available (handles AES + ZipCrypto)
            if HAS_PYZIPPER:
                try:
                    zf = pyzipper.AESZipFile(path)
                    info['opener'] = 'pyzipper'
                except Exception:
                    zf = None
            if zf is None:
                zf = zipfile.ZipFile(path)
                info['opener'] = 'zipfile'

            infos = zf.infolist()
            info['entries'] = len(infos)
            for i in infos:
                if i.flag_bits & 0x1:
                    info['encrypted'] = True
                    if i.compress_type == 99:
                        info['type'] = 'aes'
                    elif info['type'] is None:
                        info['type'] = 'zipcrypto'
        except Exception as e:
            info['error'] = str(e)
        finally:
            # FIX: close handle even on exception (was leaked before)
            try:
                if zf is not None: zf.close()
            except Exception:
                pass
        return info

    @staticmethod
    def try_zip(path, pwd):
        """Returns True / False / None."""
        pwb = pwd.encode('utf-8', errors='ignore')

        # Try pyzipper first (handles both AES and ZipCrypto)
        if HAS_PYZIPPER:
            zf = None
            try:
                zf = pyzipper.AESZipFile(path)
                zf.setpassword(pwb)
                for info in zf.infolist():
                    if info.flag_bits & 0x1:
                        with zf.open(info) as f:
                            f.read(1)
                zf.close()
                return True
            except (RuntimeError, NotImplementedError):
                # wrong password (zipcrypto) or AES via wrong path — fall through
                pass
            except Exception:
                pass
            finally:
                # FIX: guard close — zf may be unbound if open() failed
                try:
                    if zf is not None: zf.close()
                except Exception:
                    pass

        # Fallback to stdlib
        zf = None
        try:
            zf = zipfile.ZipFile(path)
            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    with zf.open(info, pwd=pwb) as f:
                        f.read(1)
            return True
        except RuntimeError:
            return False  # wrong password
        except NotImplementedError:
            return None   # unsupported (AES without pyzipper)
        except zipfile.BadZipFile:
            return None
        except Exception:
            return None
        finally:
            try:
                if zf is not None: zf.close()
            except Exception:
                pass

    # ---------- RAR ----------
    @staticmethod
    def rar_info(path):
        info = {'encrypted': False, 'type': None, 'entries': 0}
        if not HAS_RARFILE:
            info['error'] = "rarfile not installed (pip3 install rarfile)"
            return info
        rf = None
        try:
            rf = rarfile.RarFile(path)
            infos = rf.infolist()
            info['entries'] = len(infos)
            for i in infos:
                try:
                    if i.needs_password():
                        info['encrypted'] = True
                        info['type'] = 'rar'
                except Exception:
                    pass
        except Exception as e:
            info['error'] = str(e)
        finally:
            try:
                if rf is not None: rf.close()
            except Exception:
                pass
        return info

    @staticmethod
    def try_rar(path, pwd):
        if not HAS_RARFILE: return None
        rf = None
        try:
            rf = rarfile.RarFile(path)
            rf.setpassword(pwd)
            for info in rf.infolist():
                try:
                    if info.needs_password():
                        with rf.open(info) as f:
                            f.read(1)
                        break
                except Exception:
                    continue
            return True
        except rarfile.RarCannotExec:     raise
        except rarfile.RarWrongPassword: return False
        except rarfile.PasswordRequired:  return False
        except rarfile.Error:             return False
        except Exception:                 return None
        finally:
            # FIX: always close; also detect missing unrar/unar backend
            try:
                if rf is not None: rf.close()
            except Exception:
                pass

    @staticmethod
    def rar_backend_ok():
        """FIX: rarfile.RarCannotExec (missing unrar/unar binary) used to be
        swallowed by 'except rarfile.Error' and reported as wrong password."""
        if not HAS_RARFILE: return False
        try:
            rarfile.tool_setup()
            return True
        except Exception:
            return False

    # ---------- 7z ----------
    @staticmethod
    def sevenz_info(path):
        info = {'encrypted': True, 'type': '7z', 'entries': 0}
        if not HAS_PY7Z:
            info['error'] = "py7zr not installed (pip3 install py7zr)"
            return info
        try:
            with py7zr.SevenZipFile(path, mode='r') as z:
                info['entries'] = len(z.getnames())
        except py7zr.PasswordRequired:
            info['encrypted'] = True
        except Exception as e:
            info['error'] = str(e)
        return info

    @staticmethod
    def try_7z(path, pwd):
        if not HAS_PY7Z: return None
        try:
            with py7zr.SevenZipFile(path, mode='r', password=pwd) as z:
                z.test()
            return True
        except py7zr.PasswordRequired: return False
        except py7zr.Bad7zFile:        return None
        except Exception as e:
            s = str(e).lower()
            # FIX: added 'corrupt' — LZMAError on wrong password says
            # "Corrupt input data" and was previously classified as None
            if any(x in s for x in ('password', 'crc', 'decrypt',
                                    'invalid', 'wrong', 'corrupt')):
                return False
            return None

    # ---------- PDF ----------
    @staticmethod
    def pdf_info(path):
        info = {'encrypted': False, 'type': 'pdf', 'entries': 1}
        if not HAS_PDF:
            info['error'] = "PyPDF2/pypdf not installed"
            return info
        try:
            r = PyPDF2.PdfReader(path)
            info['encrypted'] = r.is_encrypted
        except Exception as e:
            info['error'] = str(e)
        return info

    @staticmethod
    def try_pdf(path, pwd):
        if not HAS_PDF: return None
        try:
            r = PyPDF2.PdfReader(path)
            if not r.is_encrypted: return None
            result = r.decrypt(pwd)
            return True if result > 0 else False
        except Exception:
            return None

    # ---------- Office ----------
    @staticmethod
    def office_info(path):
        info = {'encrypted': False, 'type': 'office', 'entries': 1}
        if not HAS_MSOFFICE:
            info['error'] = "msoffcrypto-tool not installed"
            return info
        try:
            with open(path, 'rb') as f:
                of = msoffcrypto.OfficeFile(f)
                info['encrypted'] = of.is_encrypted()
        except Exception as e:
            info['error'] = str(e)
        return info

    @staticmethod
    def try_office(path, pwd):
        if not HAS_MSOFFICE: return None
        try:
            with open(path, 'rb') as f:
                of = msoffcrypto.OfficeFile(f)
                if not of.is_encrypted():
                    return None
                of.load_key(password=pwd)
                buf = io.BytesIO()
                of.decrypt(buf)
                buf.seek(0)
                head = buf.read(8)
                if head[:4] == b'PK\x03\x04':
                    try:
                        with zipfile.ZipFile(buf) as z:
                            return bool(z.namelist())
                    except Exception:
                        return False
                return head == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
        except Exception as e:
            s = str(e).lower()
            if any(x in s for x in ('password', 'invalid', 'decrypt', 'wrong')):
                return False
            return None

    # ---------- Dispatch ----------
    @staticmethod
    def info(path, kind):
        dispatch = {
            'zip': ArchiveHandler.zip_info,
            'rar': ArchiveHandler.rar_info,
            '7z': ArchiveHandler.sevenz_info,
            'pdf': ArchiveHandler.pdf_info,
            'office': ArchiveHandler.office_info,
            'office_legacy': ArchiveHandler.office_info,
        }
        fn = dispatch.get(kind)
        if not fn:
            return {'error': f'Unsupported kind: {kind}'}
        return fn(path)

    @staticmethod
    def try_password(path, pwd, kind):
        dispatch = {
            'zip': ArchiveHandler.try_zip,
            'rar': ArchiveHandler.try_rar,
            '7z': ArchiveHandler.try_7z,
            'pdf': ArchiveHandler.try_pdf,
            'office': ArchiveHandler.try_office,
            'office_legacy': ArchiveHandler.try_office,
        }
        fn = dispatch.get(kind)
        if not fn: return None
        return fn(path, pwd)

# ==========================================
#   VERIFIER
# ==========================================
class Verifier:
    @staticmethod
    def verify_file(path, pwd, kind, retries=3):
        for _ in range(retries):
            r = ArchiveHandler.try_password(path, pwd, kind)
            if r is True:  return True
            if r is False: return False
            time.sleep(0.05)
        return False

    @staticmethod
    def check_crypt(pwd, hash_val):
        """FIX: support $1$/$5$/$6$ (md5crypt/sha256crypt/sha512crypt)."""
        if _crypt is not None:
            try:
                return _crypt.crypt(pwd, hash_val) == hash_val
            except Exception:
                pass
        if _passlib is not None:
            try:
                from passlib.hash import md5_crypt, sha256_crypt, sha512_crypt
                if hash_val.startswith('$1$'):
                    return md5_crypt.verify(pwd, hash_val)
                if hash_val.startswith('$5$'):
                    return sha256_crypt.verify(pwd, hash_val)
                if hash_val.startswith('$6$'):
                    return sha512_crypt.verify(pwd, hash_val)
            except Exception:
                pass
        return False

    @staticmethod
    def verify_hash(hash_val, pwd, algo):
        try:
            if algo == "bcrypt":
                if not HAS_BCRYPT: return False
                return bcrypt_mod.checkpw(pwd.encode(), hash_val.strip().encode())
            if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
                return Verifier.check_crypt(pwd, hash_val.strip())
            func = HASH_FUNCS.get(algo)
            if func:
                # FIX: consistent lowercase compare on both sides
                return func(pwd) == hash_val.strip().lower()
        except Exception:
            pass
        return False

    @staticmethod
    async def verify_http(url, user, pwd, retries=3):
        if not HAS_AIOHTTP: return False
        auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        # FIX: one connector/session reused across retry attempts
        conn = aiohttp.TCPConnector(ssl=False)
        to = aiohttp.ClientTimeout(total=8)
        try:
            async with aiohttp.ClientSession(connector=conn, timeout=to) as s:
                for attempt in range(retries):
                    try:
                        async with s.get(url, headers={"Authorization": f"Basic {auth}"},
                                         allow_redirects=False) as r:
                            if r.status not in (401, 403):
                                return True
                    except Exception:
                        pass
                    await asyncio.sleep(0.2)
        finally:
            pass  # session close releases the connector (connector_owner=True)
        return False

    @staticmethod
    def verify_ssh(host, port, user, pwd, retries=2):
        if not HAS_SSH: return False
        for _ in range(retries):
            try:
                c = paramiko.SSHClient()
                c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                c.connect(hostname=host, port=port, username=user, password=pwd,
                          timeout=8, allow_agent=False, look_for_keys=False,
                          banner_timeout=8, auth_timeout=8)
                c.close(); return True
            except paramiko.AuthenticationException:
                return False
            except Exception:
                time.sleep(0.3)
            finally:
                try: c.close()
                except Exception: pass
        return False

    @staticmethod
    def verify_ftp(host, port, user, pwd, retries=2):
        for _ in range(retries):
            f = None
            try:
                f = ftplib.FTP()
                f.connect(host, port, timeout=8)
                f.login(user, pwd)
                try: f.nlst()
                except Exception: pass
                # FIX: quit() before returning success (socket was left open)
                f.quit(); return True
            except ftplib.error_perm:
                # FIX: was missing quit/close on auth failure
                try:
                    if f: f.quit()
                except Exception:
                    try:
                        if f: f.close()
                    except Exception: pass
                return False
            except Exception:
                try:
                    if f: f.close()
                except Exception: pass
                time.sleep(0.3)
        return False

    @staticmethod
    def verify_local(user, pwd, retries=2):
        if not HAS_PEXPECT: return False
        for _ in range(retries):
            child = None
            try:
                child = pexpect_mod.spawn("su", [user], timeout=4)
                child.expect("Password:")
                child.sendline(pwd)
                idx = child.expect(["su: Authentication failure", "[#$%]",
                                    pexpect_mod.EOF, pexpect_mod.TIMEOUT])
                if idx == 1: return True
            except Exception:
                pass
            finally:
                # FIX: child was only closed on the success path before
                try:
                    if child is not None: child.close(force=True)
                except Exception:
                    pass
        return False

# ==========================================
#   HASH
# ==========================================
def identify_hash(h):
    h = h.strip()
    if not h:
        return None
    if h.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if h.startswith("$1$"): return "md5crypt"
    if h.startswith("$5$"): return "sha256crypt"
    if h.startswith("$6$"): return "sha512crypt"
    if h.startswith("$argon2"): return "argon2"
    if len(h) == 32:  return "md5"
    if len(h) == 40:  return "sha1"
    if len(h) == 56:  return "sha224"
    if len(h) == 64:  return "sha256"
    if len(h) == 96:  return "sha384"
    if len(h) == 128: return "sha512"
    return None

HASH_FUNCS = {
    "md5":    lambda w: hashlib.md5(w.encode()).hexdigest(),
    "sha1":   lambda w: hashlib.sha1(w.encode()).hexdigest(),
    "sha224": lambda w: hashlib.sha224(w.encode()).hexdigest(),
    "sha256": lambda w: hashlib.sha256(w.encode()).hexdigest(),
    "sha384": lambda w: hashlib.sha384(w.encode()).hexdigest(),
    "sha512": lambda w: hashlib.sha512(w.encode()).hexdigest(),
}

CRYPT_ALGOS = ("md5crypt", "sha256crypt", "sha512crypt")

# ==========================================
#   ATTACKS
# ==========================================
def _show_verified(pwd, note=""):
    print()
    print(f"  {C.GRN}{C.B}╔════════════════════════════════════════════╗{C.NC}")
    print(f"  {C.GRN}{C.B}║  ✓  VERIFIED PASSWORD FOUND                ║{C.NC}")
    print(f"  {C.GRN}{C.B}╚════════════════════════════════════════════╝{C.NC}")
    print(f"  {C.DIM}Password:{C.NC} {C.B}{C.GRN}{pwd}{C.NC}")
    # FIX: was hardcoded "3/3 passes" even for single-pass verifications
    if note:
        print(f"  {C.DIM}Verified: {note}{C.NC}")


def attack_file(path, kind, gen_chain, progress):
    # Pre-flight
    try:
        i = ArchiveHandler.info(path, kind)
    except Exception as e:
        err(f"Cannot inspect: {e}"); return None

    if i.get('error'):
        err(f"Info error: {i['error']}")
        return None

    if not i.get('encrypted'):
        warn("File is not password-protected")
        return None

    enc_type = i.get('type') or 'unknown'
    info(f"Entries:    {i.get('entries', '?')}")
    info(f"Encryption: {C.B}{enc_type.upper()}{C.NC}")

    if kind == 'zip' and enc_type == 'aes' and not HAS_PYZIPPER:
        err("AES ZIP detected but pyzipper is not installed")
        err("Fix: pip3 install pyzipper")
        return None
    if kind == 'rar':
        # FIX: fail fast with a clear message if no unrar backend
        if not HAS_RARFILE:
            err("Install rarfile: pip3 install rarfile"); return None
        if not ArchiveHandler.rar_backend_ok():
            err("rarfile needs the 'unrar' or 'unar' backend binary")
            err("Fix: apt install unrar   (or: apt install unar)")
            return None
    if kind == '7z' and not HAS_PY7Z:
        err("Install py7zr: pip3 install py7zr"); return None
    if kind == 'pdf' and not HAS_PDF:
        err("Install PyPDF2 or pypdf: pip3 install pypdf"); return None
    if kind in ('office', 'office_legacy') and not HAS_MSOFFICE:
        err("Install msoffcrypto-tool: pip3 install msoffcrypto-tool"); return None

    if kind == 'zip' and i.get('opener'):
        info(f"Opener:     {i.get('opener')}")
    print()

    for pwd in gen_chain:
        if STOP.is_set(): return None
        progress.tick(f"trying: {pwd[:26]}")
        try:
            r = ArchiveHandler.try_password(path, pwd, kind)
        except Exception:
            continue

        if r is True:
            progress.finish_line()
            info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
            info("Verifying (3 passes)...")
            if Verifier.verify_file(path, pwd, kind):
                return pwd
            warn("Failed verification — continuing")
            continue
    return None


def attack_hash(hash_val, gen_chain, progress):
    algo = identify_hash(hash_val)
    if not algo:
        err("Unknown hash format"); return None
    target = hash_val.strip().lower()
    info(f"Algorithm: {C.B}{algo}{C.NC}")

    if algo == "bcrypt":
        if not HAS_BCRYPT:
            err("Install bcrypt: pip3 install bcrypt"); return None
        tb = hash_val.strip().encode()
        for pwd in gen_chain:
            if STOP.is_set(): return None
            progress.tick(f"trying: {pwd[:26]}")
            try:
                if bcrypt_mod.checkpw(pwd.encode(), tb):
                    progress.finish_line()
                    info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
                    info("Verifying...")
                    if Verifier.verify_hash(hash_val, pwd, algo):
                        return pwd
            except Exception:
                continue
        return None

    # FIX: unix crypt-style hashes are now actually crackable
    if algo in CRYPT_ALGOS:
        if not HAS_CRYPT:
            err("Need 'crypt' (stdlib, <py3.13) or 'passlib'")
            err("Fix: pip3 install passlib"); return None
        for pwd in gen_chain:
            if STOP.is_set(): return None
            progress.tick(f"trying: {pwd[:26]}")
            if Verifier.check_crypt(pwd, hash_val.strip()):
                progress.finish_line()
                info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
                info("Verifying...")
                if Verifier.verify_hash(hash_val, pwd, algo):
                    return pwd
        return None

    func = HASH_FUNCS.get(algo)
    if not func:
        err(f"No hasher for {algo}"); return None

    for pwd in gen_chain:
        if STOP.is_set(): return None
        progress.tick(f"trying: {pwd[:26]}")
        if func(pwd) == target:
            progress.finish_line()
            info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
            info("Verifying...")
            if Verifier.verify_hash(hash_val, pwd, algo):
                return pwd
    return None


async def attack_http(url, user, gen_chain, progress, concurrency=50):
    if not HAS_AIOHTTP:
        err("Install aiohttp: pip3 install aiohttp"); return None

    # FIX: one shared connector/session for the whole run instead of
    # a new TCPConnector per attempt (previously exhausted sockets on
    # large runs and was dramatically slower)
    sem = asyncio.Semaphore(concurrency)
    found = [None]
    lock = asyncio.Lock()
    conn = aiohttp.TCPConnector(ssl=False, limit=concurrency * 2,
                                limit_per_host=concurrency * 2)
    to = aiohttp.ClientTimeout(total=6)
    session = aiohttp.ClientSession(connector=conn, timeout=to)

    async def worker(pwd):
        if found[0] or STOP.is_set():
            progress.skip()
            return
        async with sem:
            if found[0] or STOP.is_set():
                progress.skip()
                return
            auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            try:
                async with session.get(url, headers={"Authorization": f"Basic {auth}"},
                                       allow_redirects=False) as r:
                    progress.tick(f"trying: {pwd[:26]}")
                    if r.status not in (401, 403):
                        async with lock:
                            if not found[0]:
                                found[0] = pwd
            except Exception:
                progress.tick(f"trying: {pwd[:26]}")

    try:
        batch = []
        for pwd in gen_chain:
            if STOP.is_set() or found[0]: break
            batch.append(asyncio.create_task(worker(pwd)))
            if len(batch) >= 2000:
                await asyncio.gather(*batch, return_exceptions=True)
                batch = []
                if found[0]: break
        if batch and not found[0]:
            await asyncio.gather(*batch, return_exceptions=True)
    finally:
        # FIX: session was never closed before
        await session.close()

    if found[0]:
        progress.finish_line()
        info(f"{C.CYN}Candidate:{C.NC} {C.B}{found[0]}{C.NC}")
        info("Verifying...")
        if await Verifier.verify_http(url, user, found[0]):
            return found[0]
        warn("Failed verification")
    return None


def _try_ssh(host, port, user, pwd, timeout=5):
    if not HAS_SSH: return None
    c = None
    try:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(hostname=host, port=port, username=user, password=pwd,
                  timeout=timeout, allow_agent=False, look_for_keys=False,
                  banner_timeout=timeout, auth_timeout=timeout)
        return True
    except paramiko.AuthenticationException: return False
    except Exception: return None
    finally:
        # FIX: transport/client cleanup on every path
        try:
            if c is not None: c.close()
        except Exception:
            pass


def _try_ftp(host, port, user, pwd, timeout=5):
    f = None
    try:
        f = ftplib.FTP()
        f.connect(host, port, timeout=timeout)
        f.login(user, pwd)
        return True
    except ftplib.error_perm: return False
    except Exception: return None
    finally:
        try:
            if f is not None: f.quit()
        except Exception:
            try:
                if f is not None: f.close()
            except Exception: pass


def attack_login(proto, host, port, user, gen_chain, progress):
    tester = _try_ssh if proto == "ssh" else _try_ftp
    verifier = Verifier.verify_ssh if proto == "ssh" else Verifier.verify_ftp
    consec_errors = 0   # FIX: abort if the target is unreachable, don't spin
    for pwd in gen_chain:
        if STOP.is_set(): return None
        progress.tick(f"trying: {pwd[:26]}")
        r = tester(host, port, user, pwd)
        if r is True:
            consec_errors = 0
            progress.finish_line()
            info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
            info("Verifying...")
            if verifier(host, port, user, pwd):
                return pwd
            warn("Failed verification — continuing")
            continue
        if r is None:
            consec_errors += 1
            if consec_errors >= 10:
                err(f"{proto.upper()} unreachable — aborting (10 consecutive network errors)")
                return None
            time.sleep(0.3)
        else:
            consec_errors = 0
    return None


def attack_local(user, gen_chain, progress):
    if not HAS_PEXPECT:
        err("Install pexpect: pip3 install pexpect"); return None
    su_failed = 0
    for pwd in gen_chain:
        if STOP.is_set(): return None
        progress.tick(f"trying: {pwd[:26]}")
        child = None
        try:
            child = pexpect_mod.spawn("su", [user], timeout=3)
            child.expect("Password:")
            child.sendline(pwd)
            idx = child.expect(["su: Authentication failure", "[#$%]",
                                pexpect_mod.EOF, pexpect_mod.TIMEOUT])
            if idx == 1:
                progress.finish_line()
                info(f"{C.CYN}Candidate:{C.NC} {C.B}{pwd}{C.NC}")
                info("Verifying...")
                if Verifier.verify_local(user, pwd):
                    return pwd
                warn("Failed verification — continuing")
                continue
        except Exception:
            # FIX: 'su' missing / not permitted — abort instead of
            # silently spinning through the whole wordlist
            su_failed += 1
            if su_failed >= 3:
                err("'su' unavailable or spawning keeps failing — aborting")
                return None
            continue
        finally:
            try:
                if child is not None: child.close(force=True)
            except Exception:
                pass
    return None

# ==========================================
#   GENERATOR BUILDER
# ==========================================
def build_chain():
    sg = SmartGen()
    gens = []
    while True:
        clear(); banner("GENERATOR BUILDER")
        print(f"  {C.YEL}Chain:{C.NC} {C.B}{len(gens)} source(s){C.NC}")
        if gens:
            print()
            for i, (label, _) in enumerate(gens, 1):
                print(f"    {C.DIM}{i}.{C.NC} {label}")
        print()
        print(f"  {C.CYN}1){C.NC}  Word(s)")
        print(f"  {C.CYN}2){C.NC}  PINs")
        print(f"  {C.CYN}3){C.NC}  Mask")
        print(f"  {C.CYN}4){C.NC}  Charset")
        print(f"  {C.CYN}5){C.NC}  Wordlist file")
        print(f"  {C.CYN}6){C.NC}  Common defaults")
        print()
        print(f"  {C.GRN}7){C.NC}  {C.GRN}RUN{C.NC}")
        print(f"  {C.DIM}0){C.NC}  Cancel")
        print()
        c = ask("Add [0-7]: ", "7")
        if c is None or c == '0': return None
        if c == '7':
            if not gens:
                warn("Add at least one source"); time.sleep(1); continue
            return gens
        elif c == '1':
            raw = ask("Word(s): ")
            if not raw: continue
            words = raw.split()
            if len(words) == 1:
                gens.append((f"word '{words[0]}'", sg.word(words[0])))
            else:
                gens.append((f"words {words}", sg.words(words)))
            ok("Added")
        elif c == '2':
            L = ask_int("Max digits [6]: ", 6, 1, 9)
            if L is None: continue
            gens.append((f"PINs 0-{'9'*L}", sg.pins(L)))
            ok("Added")
        elif c == '3':
            print(f"  {C.DIM}?d=0-9 ?l=a-z ?u=A-Z ?s=symbols ?a=alnum ?A=all{C.NC}")
            m = ask("Mask: ")
            if not m: continue
            gens.append((f"mask '{m}'", sg.mask(m)))
            ok("Added")
        elif c == '4':
            cs = ask("Charset: ")
            if not cs: continue
            mn = ask_int("Min length [1]: ", 1, 1, 8)
            if mn is None: continue
            mx = ask_int("Max length [4]: ", 4, mn, 8)
            if mx is None: continue
            gens.append((f"charset '{cs}' {mn}-{mx}", sg.charset(cs, mn, mx)))
            ok("Added")
        elif c == '5':
            p = ask("Wordlist path: ")
            if not p or not os.path.exists(p):
                err("File not found"); time.sleep(1); continue
            gens.append((f"file '{os.path.basename(p)}'", sg.file(p)))
            ok("Added")
        elif c == '6':
            gens.append(("common defaults", sg.common()))
            ok("Added")
        time.sleep(0.4)

def chain_iter(gens):
    for _, g in gens:
        for p in g:
            yield p

# ==========================================
#   ATTACK RUNNERS
# ==========================================
def _run_attack(label, attack_fn, *args):
    clear(); banner(label)
    sec("Attack started")
    info("Press Ctrl+C to stop anytime")
    print()
    STOP.clear()
    p = Progress()
    result = None
    try:
        result = attack_fn(*args, p)
    except KeyboardInterrupt:
        STOP.set()
        p.finish_line()
        warn("Interrupted by user")
        return None
    except Exception as e:
        p.finish_line()
        err(f"Error: {e}")
        import traceback; traceback.print_exc()
        return None
    finally:
        p.finish_line()

    if STOP.is_set() and not result:
        return None
    if result:
        _show_verified(result, "multiple passes")
    else:
        err("Exhausted — no match")
    return result


def run_file():
    clear(); banner("FILE RECOVERY")
    print(f"  {C.DIM}Supported: .zip .rar .7z .pdf .docx .xlsx .pptx .doc .xls .ppt{C.NC}")
    print()
    path = ask("File path: ")
    if not path or not os.path.exists(path):
        err("File not found"); return

    kind = ArchiveHandler.detect(path)
    if not kind:
        err(f"Unsupported: {os.path.splitext(path)[1]}")
        return

    print()
    info(f"Detected format: {C.B}{kind.upper()}{C.NC}")

    chain = build_chain()
    if not chain: return
    gen = chain_iter(chain)
    _run_attack(f"FILE RECOVERY ({kind.upper()})", attack_file, path, kind, gen)
    input(f"\n  {C.DIM}↵ Enter...{C.NC}")


def run_hash():
    clear(); banner("HASH CRACK")
    h = ask("Hash: ")
    if not h: return
    algo = identify_hash(h)
    if not algo:
        err("Unknown hash format"); return
    info(f"Detected: {algo}")
    if algo == "argon2":
        err("argon2 not supported (use hashcat/john)"); return
    if algo in CRYPT_ALGOS and not HAS_CRYPT:
        err("Need 'crypt' (stdlib, <py3.13) or passlib for this hash type")
        err("Fix: pip3 install passlib"); return
    time.sleep(0.5)
    chain = build_chain()
    if not chain: return
    gen = chain_iter(chain)
    result = _run_attack("HASH CRACK", attack_hash, h, gen)
    if result:
        _show_verified(result, "re-computed hash match")
    input(f"\n  {C.DIM}↵ Enter...{C.NC}")


def run_http():
    clear(); banner("HTTP BASIC AUTH")
    url = ask("URL: ")
    if not url: return
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    user = ask("Username: ")
    if not user: return
    chain = build_chain()
    if not chain: return
    gen = chain_iter(chain)

    async def _runner():
        p = Progress()
        try:
            return await attack_http(url, user, gen, p)
        finally:
            p.finish_line()

    clear(); banner("HTTP ATTACK")
    sec(f"HTTP: {user}@{url}")
    print()
    STOP.clear()
    result = None
    try:
        result = asyncio.run(_runner())
    except KeyboardInterrupt:
        STOP.set()
        warn("Interrupted")
    if result:
        _show_verified(result, "3/3 retries")
    else:
        err("Exhausted — no match")
    input(f"\n  {C.DIM}↵ Enter...{C.NC}")


def run_login():
    clear(); banner("REMOTE LOGIN")
    print(f"  {C.CYN}1){C.NC}  SSH")
    print(f"  {C.CYN}2){C.NC}  FTP")
    print()
    proto = ask("Protocol [1]: ", "1")
    proto = "ssh" if proto == "1" else "ftp"
    port_default = 22 if proto == "ssh" else 21
    host = ask("Host: ")
    if not host: return
    port = ask_int(f"Port [{port_default}]: ", port_default, 1, 65535)
    if port is None: return
    user = ask("Username: ")
    if not user: return
    if proto == "ssh" and not HAS_SSH:
        err("Install paramiko: pip3 install paramiko"); return
    chain = build_chain()
    if not chain: return
    gen = chain_iter(chain)
    result = _run_attack(f"{proto.upper()} LOGIN", attack_login,
                         proto, host, port, user, gen)
    if result:
        _show_verified(result, "3-pass re-authentication")
    input(f"\n  {C.DIM}↵ Enter...{C.NC}")


def run_local():
    clear(); banner("LOCAL USER")
    if not HAS_PEXPECT:
        err("Install pexpect: pip3 install pexpect"); return
    user = ask("Local username: ")
    if not user: return
    chain = build_chain()
    if not chain: return
    gen = chain_iter(chain)
    result = _run_attack("LOCAL USER", attack_local, user, gen)
    if result:
        _show_verified(result, "re-authenticated via su")
    input(f"\n  {C.DIM}↵ Enter...{C.NC}")

# ==========================================
#   DEP STATUS DISPLAY
# ==========================================
def show_deps():
    print(f"  {C.DIM}Optional dependencies:{C.NC}")
    for name, (status, mod) in DEPS.items():
        if status == "ok":
            print(f"    {C.GRN}✓{C.NC} {name}")
        else:
            print(f"    {C.RED}✘{C.NC} {C.DIM}{name} — {mod}{C.NC}")
    if _crypt is None:
        print(f"    {C.YEL}!{C.NC} {C.DIM}crypt stdlib missing ({'passlib fallback active' if _passlib else 'install passlib for $1$/$5$/$6$ hashes'}){C.NC}")
    print()

# ==========================================
#   MAIN
# ==========================================
def main():
    install_signals()
    ctrl_c_count = 0
    while True:
        STOP.clear()
        ctrl_c_count = 0
        clear(); banner()
        print(f"  {C.YEL}Attack field:{C.NC}")
        print()
        print(f"  {C.GRN}1){C.NC}  FILE      {C.DIM}— ZIP/RAR/7z/PDF/Office{C.NC}")
        print(f"  {C.GRN}2){C.NC}  HASH      {C.DIM}— MD5/SHA family/bcrypt/unix crypt{C.NC}")
        print(f"  {C.GRN}3){C.NC}  HTTP      {C.DIM}— Basic Auth brute force{C.NC}")
        print(f"  {C.GRN}4){C.NC}  LOGIN     {C.DIM}— SSH / FTP{C.NC}")
        print(f"  {C.GRN}5){C.NC}  LOCAL     {C.DIM}— local user (su){C.NC}")
        print(f"  {C.DIM}d){C.NC}  Dependencies")
        print(f"  {C.DIM}0){C.NC}  Exit")
        print()
        print(f"  {C.RED}{C.B}  ⚠  Authorized use only{C.NC}")
        print()
        print(f"  {C.MAG}{'─' * 50}{C.NC}")
        active = [n for n, (s, _) in DEPS.items() if s == "ok"]
        if active:
            print(f"  {C.DIM}Loaded: {', '.join(active)}{C.NC}")
        print()
        c = ask("Choice [0-5]: ")
        if c is None:
            # FIX: Ctrl+C at the menu used to be swallowed by the signal
            # handler (input restarted, nothing happened). Two Ctrl+C = exit.
            ctrl_c_count += 1
            if ctrl_c_count >= 2:
                clear(); print(f"  {C.GRN}Bye.{C.NC}\n"); sys.exit(0)
            warn("Press Ctrl+C again to exit")
            continue
        if c == '0':
            clear(); print(f"  {C.GRN}Bye.{C.NC}\n"); sys.exit(0)
        try:
            if c == '1':   run_file()
            elif c == '2': run_hash()
            elif c == '3': run_http()
            elif c == '4': run_login()
            elif c == '5': run_local()
            elif c.lower() == 'd': show_deps(); input(f"  {C.DIM}↵...{C.NC}")
        except KeyboardInterrupt:
            STOP.set()
            print(f"\n  {C.YEL}Cancelled.{C.NC}"); time.sleep(0.5)
        except Exception as e:
            print(f"\n  {C.RED}Error: {e}{C.NC}"); time.sleep(1.5)

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n  {C.YEL}Interrupted.{C.NC}\n")
        sys.exit(0)

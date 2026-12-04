#!/usr/bin/env python3
"""danfoss-shield: scan a network you own for exposed Danfoss/Dixell refrigeration
controllers and block their internet access at the gateway firewall. Stopgap, not a patch."""
import argparse
import configparser
import concurrent.futures
import contextlib
import csv
import datetime
import errno
import gzip
import http.client
import io
import ipaddress
import json
import logging
import os
import re
import warnings
import stat
import secrets
import selectors
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
import urllib.request
import urllib.parse
from pathlib import Path

VERSION = "1.1.0"

DANFOSS_FINGERPRINTS = [b"StoreView", b"Danfoss", b"AK-SM", b"System Manager"]
DIXELL_FINGERPRINTS = [b"Dixell", b"XWEB"]

DANFOSS_VULN_ENDPOINT = "/xml.cgi?action=getauth"
DIXELL_VULN_ENDPOINT = "/cgi-bin/dixell.cgi"

PORTS = [80, 443, 8080, 8443, 3080, 3443]
SSL_PORTS = (443, 8443, 3443)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VULN_FOUND = 2
EXIT_MISSING_DEPS = 3
EXIT_UNVERIFIED = 4

RULE_TAG = "danfoss_shield"
NFT_TABLE = ["inet", "danfoss_shield"]
NFT_CHAIN = "forward"

MAX_SCAN_HOSTS = 65536
MAX_FIX_HOSTS = 1024

PROBE_DEADLINE_MIN = 10.0
WAN_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
SURICATA_RULE_FILE = "danfoss-shield-fromagegate.rules"

CMD_TIMEOUT = 30.0
IPT_WAIT = ["-w", "5"]
SHODAN_MAX_BYTES = 5 * 1024 * 1024
TEXT_LIMIT = 200

TIMEOUT_RANGE = (0.1, 120.0)
WORKERS_RANGE = (1, 256)
RATE_RANGE = (0.0, 1000.0)

NO_ANSWER_ERRNOS = {getattr(errno, name) for name in ("EHOSTUNREACH", "ENETUNREACH", "EHOSTDOWN", "ETIMEDOUT")
                    if hasattr(errno, name)}
NO_ANSWER_WINERRORS = {10051, 10060, 10065}

AUTH_OPEN = "open"
AUTH_CLOSED = "closed"
AUTH_UNKNOWN = "unknown"

O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class NeedsRoot(PermissionError):
    pass


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _proc(cmd, **kwargs):
    if is_root():
        kwargs.setdefault("env", {"PATH": SAFE_PATH, "LC_ALL": "C"})
    try:
        return subprocess.run(cmd, timeout=CMD_TIMEOUT, **kwargs)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"{cmd[0]} did not finish within {CMD_TIMEOUT:.0f}s") from None


def clean_text(value, limit: int = TEXT_LIMIT):
    if not isinstance(value, str):
        return value
    return "".join(ch if ch.isprintable() else "?" for ch in value)[:limit]


def data_dir() -> Path:
    return Path("/var/lib/danfoss-shield") if is_root() else Path.home() / ".local" / "share" / "danfoss-shield"


def config_dir() -> Path:
    return Path("/etc/danfoss-shield") if is_root() else Path.home() / ".config" / "danfoss-shield"


def config_file() -> Path:
    return config_dir() / "config"


def log_file() -> Path:
    return data_dir() / "danfoss-shield.log"


class ColorTheme:
    def __init__(self, disabled: bool):
        self.disabled = disabled
    @property
    def GREEN(self): return '' if self.disabled else '\033[92m'
    @property
    def WARNING(self): return '' if self.disabled else '\033[93m'
    @property
    def FAIL(self): return '' if self.disabled else '\033[91m'
    @property
    def ENDC(self): return '' if self.disabled else '\033[0m'


colors = ColorTheme(True)
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")

SGR = {"bold": "1", "dim": "2", "cyan": "36", "head": "1;36", "red": "1;91", "yellow": "93", "magenta": "95",
       "chip_red": "97;41", "chip_yellow": "30;43", "chip_magenta": "30;45", "chip_bold": "1"}
EXIT_CHIP = {0: "chip_bold", 1: "chip_magenta", 2: "chip_red", 3: "chip_yellow", 4: "chip_yellow"}
TABLE_ROW_MAX = 50


def paint(text: str, style: str) -> str:
    if colors.disabled or not style:
        return text
    return f"\033[{SGR[style]}m{text}\033[0m"


def chip(word: str, style: str) -> str:
    if colors.disabled:
        return f"[{word}]"
    return paint(f" {word} ", style)


def visible_len(text: str) -> int:
    return len(ANSI_ESCAPE.sub("", text))


def table_lines(header, rows) -> "list[str]":
    widths = [max(visible_len(c) for c in col) for col in zip(header, *rows)]

    def line(cells, style=""):
        out = []
        for i, (c, width) in enumerate(zip(cells, widths)):
            text = paint(c, style) if style else c
            out.append(text + (" " * (width - visible_len(c)) if i < len(cells) - 1 else ""))
        return "  ".join(out)
    return [line(header, "head")] + [line(r) for r in rows]


def term_width() -> int:
    try:
        width = max(40, int(os.environ.get("COLUMNS", "80")))
    except ValueError:
        width = 80
    return width


def wrap_text(text: str, indent: str = "  ") -> str:
    return textwrap.fill(text, width=term_width(), subsequent_indent=indent, break_long_words=False,
                         break_on_hyphens=False)


def label_wrap(label: str, style: str, rest: str) -> str:
    plain = f"[{label}]" if style.startswith("chip") else label
    wrapped = wrap_text(plain + rest)
    shown = chip(label, style) if style.startswith("chip") else paint(label, style)
    return shown + wrapped[len(plain):]


def exit_line(code: int, words: str) -> str:
    head = chip(f"EXIT {code}", EXIT_CHIP.get(code, "chip_magenta"))
    pad = visible_len(head) + 1
    body = textwrap.wrap(words, width=max(20, term_width() - pad), break_long_words=False,
                         break_on_hyphens=False) or [""]
    return head + " " + body[0] + "".join("\n" + " " * pad + more for more in body[1:])


class _NoLogDir(Exception):
    pass


def hostport(ip, port) -> str:
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def file_log(message: str):
    for h in logger.handlers:
        if isinstance(h, logging.FileHandler):
            try:
                h.handle(logger.makeRecord(logger.name, logging.INFO, __file__, 0, message, None, None))
            except Exception:
                pass


class _PlainFormatter(logging.Formatter):
    def format(self, record):
        return ANSI_ESCAPE.sub("", super().format(record))


CONSOLE_LABELS = (("error:", "red"), ("warning:", "yellow"), ("note:", "dim"), ("way out:", "bold"))


class _ConsoleFormatter(logging.Formatter):
    def format(self, record):
        msg = super().format(record)
        if "\n" in msg or "\033" in msg:
            return msg
        indent = msg[:len(msg) - len(msg.lstrip(" "))]
        lines = textwrap.wrap(msg, width=term_width(), subsequent_indent=indent + "  ", break_long_words=False,
                              break_on_hyphens=False) or [msg]
        body = lines[0][len(indent):]
        for label, style in CONSOLE_LABELS:
            if body.startswith(label + " ") or body == label:
                lines[0] = indent + paint(label, style) + body[len(label):]
                break
        return "\n".join(lines)


def _enable_vt(stream, kernel32=None) -> bool:
    if os.name != "nt" and kernel32 is None:
        return True
    try:
        fd = stream.fileno()
    except (AttributeError, ValueError, OSError):
        return True
    try:
        import ctypes as _ct
        if kernel32 is None:
            import msvcrt
            kernel32 = _ct.windll.kernel32
            handle = msvcrt.get_osfhandle(fd)
        else:
            handle = kernel32.GetStdHandle(fd)
        mode = _ct.c_uint32()
        if not kernel32.GetConsoleMode(handle, _ct.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def redact_argv(argv) -> str:
    out = []
    skip_next = False
    for tok in argv:
        if skip_next:
            out.append("***")
            skip_next = False
            continue
        base = tok.split("=", 1)[0]
        if base.startswith("--api") and "--api-key".startswith(base):
            if "=" in tok:
                out.append(base + "=***")
            else:
                out.append(tok)
                skip_next = True
        else:
            out.append(tok)
    return " ".join(shlex.quote(t) for t in out)


def setup_logging(verbose: bool, quiet: bool, no_color: bool, stream=None):
    global colors
    stream = sys.stdout if stream is None else stream
    try:
        os.umask(0o077)
    except Exception:
        pass

    d = data_dir()
    dir_ok = True
    try:
        d.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        dir_ok = False
        sys.stderr.write(wrap_text(f"warning: not using data dir {d} ({e}); logging to console only.") + "\n")
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass

    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING

    logger = logging.getLogger("danfoss_shield")
    logger.setLevel(logging.DEBUG)
    for old in list(logger.handlers):
        logger.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass

    lf = log_file()
    try:
        if not dir_ok:
            raise _NoLogDir()
        fd = os.open(str(lf), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW, 0o600)
        os.close(fd)
        try:
            os.chmod(lf, 0o600)
        except Exception:
            pass
        fh = logging.FileHandler(lf, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_PlainFormatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    except _NoLogDir:
        pass
    except OSError as e:
        sys.stderr.write(f"warning: not logging to {lf}: {e}\n")

    ch = logging.StreamHandler(stream)
    ch.setLevel(level)
    ch.setFormatter(_ConsoleFormatter("%(message)s"))
    logger.addHandler(ch)

    try:
        is_tty = stream.isatty()
    except (AttributeError, ValueError):
        is_tty = False
    colors = ColorTheme(no_color or bool(os.environ.get("NO_COLOR")) or not is_tty)
    if not colors.disabled and not _enable_vt(stream):
        colors = ColorTheme(True)

    try:
        uid = os.geteuid() if hasattr(os, "geteuid") else "N/A"
        logger.debug(f"Audit Context: UID={uid}, host={socket.gethostname()}, args={redact_argv(sys.argv)}")
    except Exception:
        pass

    return logger


logger = logging.getLogger("danfoss_shield")


CONFIG_DEFAULTS = {
    "subnet": "192.168.1.0/24",
    "wan": "",
    "timeout": "3.0",
    "rate_limit": "20.0",
    "workers": "30"
}
CONFIG_NUMERIC = {"timeout": (float, TIMEOUT_RANGE), "rate_limit": (float, RATE_RANGE), "workers": (int, WORKERS_RANGE)}


RATE_MIN_NONZERO = 0.1


def _in_range(kind, text: str, bounds) -> bool:
    try:
        value = kind(text)
    except (TypeError, ValueError):
        return False
    if not (value == value and bounds[0] <= value <= bounds[1]):
        return False
    return not (bounds is RATE_RANGE and 0 < value < RATE_MIN_NONZERO)


def load_config() -> dict:
    cfg = dict(CONFIG_DEFAULTS)
    try:
        cf = config_file()
        if not cf.exists():
            return cfg
        config = configparser.ConfigParser()
        config.read(cf)
        if config.has_section("danfoss-shield"):
            for key in cfg:
                if config.has_option("danfoss-shield", key):
                    cfg[key] = config.get("danfoss-shield", key).strip()
    except Exception as e:
        sys.stderr.write(f"warning: config file ignored ({type(e).__name__}: {e}); using defaults.\n")
        return dict(CONFIG_DEFAULTS)
    for key, (kind, bounds) in CONFIG_NUMERIC.items():
        if not _in_range(kind, cfg[key], bounds):
            sys.stderr.write(f"warning: config value {key}={cfg[key]!r} is not {_range_text(bounds)}; "
                             f"using the default {CONFIG_DEFAULTS[key]}.\n")
            cfg[key] = CONFIG_DEFAULTS[key]
    return cfg


def _range_text(bounds) -> str:
    if bounds is RATE_RANGE:
        return f"a number between {RATE_MIN_NONZERO} and {bounds[1]}, or 0 for no limit"
    return f"a number between {bounds[0]} and {bounds[1]}"


def plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def bounded_number(kind, bounds):
    def parse(text: str):
        if not _in_range(kind, text, bounds):
            raise argparse.ArgumentTypeError(f"must be {_range_text(bounds)}, got {text!r}")
        return kind(text)
    return parse


def check_dependencies():
    if sys.version_info < (3, 9):
        print("error: Python 3.9 or higher is required.", file=sys.stderr)
        sys.exit(EXIT_MISSING_DEPS)


def detect_firewall_backend(preference: str) -> str:
    if preference != "auto":
        return preference
    for tool, name in (("nft", "nftables"), ("iptables", "iptables")):
        try:
            if _proc([tool, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                return name
        except FileNotFoundError:
            pass
    return "none"


def auto_detect_wan_interface() -> str:
    devices = []
    for cmd in (["ip", "route", "show", "default"], ["ip", "-6", "route", "show", "default"]):
        try:
            res = _proc(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise ValueError(
                f"Could not read the default routes ({' '.join(cmd)}: {type(e).__name__}), so the WAN interface "
                f"cannot be detected safely. Pass --wan <interface>."
            )
        route_lines = res.stdout.splitlines()
        for i, line in enumerate(route_lines):
            if line.split()[:1] != ["default"] or re.search(r"\bdev\s+\S+", line):
                continue
            following = route_lines[i + 1] if i + 1 < len(route_lines) else ""
            if not (following[:1].isspace() and following.split()[:1] == ["nexthop"]):
                raise ValueError(
                    f"A default route does not name an interface ({line.strip()!r}), so the WAN interface "
                    f"cannot be detected safely. Pass --wan <interface>."
                )
        for m in re.finditer(r"\bdev\s+(\S+)", res.stdout):
            if m.group(1) not in devices:
                devices.append(m.group(1))
    if len(devices) != 1:
        found = ", ".join(devices) if devices else "none"
        raise ValueError(
            f"WAN interface not auto-detected: expected exactly one default-route interface, found {found}. "
            f"Pass --wan <interface>, and run fix once per uplink if there is more than one."
        )
    logger.warning(f"warning: WAN interface auto-detected as '{devices[0]}' (the only default-route interface). "
                   f"Pass --wan to set it explicitly.")
    return devices[0]


def resolve_wan(explicit: "str | None", configured: "str | None") -> str:
    return explicit or configured or auto_detect_wan_interface()


def validate_wan_interface(wan: str):
    if not isinstance(wan, str) or not WAN_NAME_RE.fullmatch(wan) or wan in (".", ".."):
        raise ValueError(f"WAN interface name {wan!r} is not a valid interface name "
                         f"(letters, digits, '_', '.', '-'; at most 15 characters).")
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        names = []
    if wan not in names:
        raise ValueError(f"WAN interface '{wan}' does not exist (not in /sys/class/net). List interfaces with `ip link`.")


def default_gateways() -> "tuple[list, bool]":
    gateways = []
    known = True
    for cmd in (["ip", "route", "show", "default"], ["ip", "-6", "route", "show", "default"]):
        try:
            res = _proc(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        except (OSError, subprocess.CalledProcessError):
            known = False
            continue
        for m in re.finditer(r"\bvia\s+(?:inet6?\s+)?(\S+)", res.stdout):
            try:
                addr = ipaddress.ip_address(m.group(1).split("%", 1)[0])
            except ValueError:
                known = False
                continue
            if addr not in gateways:
                gateways.append(addr)
    return gateways, known


def host_addresses() -> "tuple[list, bool]":
    try:
        res = _proc(["ip", "-o", "addr", "show"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return [], False
    found = []
    for m in re.finditer(r"\binet6?\s+([0-9A-Fa-f:.]+)", res.stdout):
        try:
            addr = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if addr not in found:
            found.append(addr)
    return found, True


def normalise_fix_target(ip: str) -> str:
    if "%" in ip:
        raise ValueError(f"fix target {ip} is a link-local address with a zone; it is not routed through the gateway, "
                         f"so there is nothing to block.")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError(f"fix target {ip!r} is not a valid IP address.")
    if getattr(addr, "ipv4_mapped", None) is not None:
        raise ValueError(f"fix target {ip} is in IPv4-mapped IPv6 form; a rule for that form would not match the "
                         f"controller's traffic. Pass the plain IPv4 address.")
    return str(addr)


def ipv6_enabled() -> bool:
    return os.path.exists("/proc/net/if_inet6") or not os.path.isdir("/proc/net")


def host_forwards(v6: bool) -> "bool | None":
    path = "/proc/sys/net/ipv6/conf/all/forwarding" if v6 else "/proc/sys/net/ipv4/ip_forward"
    try:
        return Path(path).read_text().strip() == "1"
    except Exception:
        return None


def is_ipv4_mapped(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return getattr(addr, "ipv4_mapped", None) is not None


LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fe80::/10", "fc00::/7"))


def is_local_address(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return any(addr in n for n in LOCAL_NETS if n.version == addr.version)


NUMERIC_TARGET_RE = re.compile(r"(?:0[xX][0-9a-fA-F]*|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]*|[0-9]+)){0,3}")
LEADING_ZERO_RE = re.compile(r"(?:^|\.)0[0-9]")


def resolve_target(target: str, max_hosts: int) -> "tuple[list[str], bool]":
    target = target.strip()
    if not target:
        raise ValueError("An empty target was given. Pass an address, a range or a hostname.")
    if any(ch.isspace() for ch in target):
        raise ValueError(f"Target {target!r} contains a space; give one address, range or hostname per argument.")
    if re.fullmatch(r"[0-9.]+(?:/[0-9]+)?", target) and LEADING_ZERO_RE.search(target.split("/")[0]):
        raise ValueError(
            f"Target {target} has a leading zero in an IPv4 part. The system would read it differently (010 is octal "
            f"8), so it is refused. Write it in plain dotted decimal, like 192.168.10.5.")
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.num_addresses > max_hosts:
            raise ValueError(
                f"Target {target} has {net.num_addresses} addresses, over the cap of {max_hosts}. "
                f"Narrow the range (a /16 is already 65k hosts)."
            )
        hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
        return hosts, True

    if NUMERIC_TARGET_RE.fullmatch(target):
        raise ValueError(
            f"Target {target} looks like an IPv4 address in a form Python does not accept (a leading zero, a short "
            f"form or a single number). The system would read it differently (for example 010 as octal 8), so it is "
            f"refused. Write it in plain dotted decimal, like 192.168.10.5.")
    try:
        ips = []
        for info in socket.getaddrinfo(target, None):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        if len(ips) > max_hosts:
            raise ValueError(f"Hostname {target} resolved to {len(ips)} addresses, over the cap of {max_hosts}. "
                             f"Give the addresses or a range instead.")
        if ips:
            logger.info(f"{target} resolved to: {', '.join(ips)}")
            return ips, True
        return [], False
    except socket.gaierror as e:
        reason = str(e.args[1]).lower() if len(e.args) > 1 else str(e)
        logger.warning(f"warning: {target} did not resolve ({reason}); it was not scanned")
        return [], False


def require_authorized(ips: "list[str]", authorized: bool):
    public = [ip for ip in ips if not is_local_address(ip)]
    if public and not authorized:
        sample = ", ".join(public[:5]) + (" ..." if len(public) > 5 else "")
        one = len(public) == 1
        raise ValueError(
            f"{sample} {'is a public address' if one else f'are {len(public)} public addresses'}. Probing systems "
            f"you do not own or administer can be a crime in the EU and elsewhere. If you own "
            f"{'it' if one else 'them'} or are authorized to test {'it' if one else 'them'}, re-run with --authorized."
        )


rate_limit_lock = threading.Lock()
next_request_slot = 0.0


def enforce_rate_limit(rate_limit: float):
    global next_request_slot
    if rate_limit <= 0:
        return
    interval = 1.0 / rate_limit
    with rate_limit_lock:
        now = time.monotonic()
        slot = max(now, next_request_slot)
        next_request_slot = slot + interval
    wait = slot - now
    if wait > 0:
        stop_scan.wait(wait)


def _connect(host: str, port: int, timeout: float):
    if port in SSL_PORTS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


class ProbeDeadline(Exception):
    pass


class ProbeNoAnswer(Exception):
    pass


stop_scan = threading.Event()


def _abort_connection(conn):
    sock = getattr(conn, "sock", None)
    if sock is None:
        return
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


def _fetch(host: str, port: int, path: str, timeout: float, limit: int, body_statuses=None) -> "tuple[int, bytes]":
    deadline = max(PROBE_DEADLINE_MIN, 3.0 * timeout)
    conn = _connect(host, port, timeout)
    done = threading.Event()
    expired = threading.Event()

    def watchdog():
        end = time.monotonic() + deadline
        while True:
            remaining = end - time.monotonic()
            if done.wait(max(0.0, min(0.2, remaining))):
                return
            if remaining <= 0 or stop_scan.is_set():
                break
        expired.set()
        _abort_connection(conn)
        while not done.wait(0.2):
            _abort_connection(conn)

    threading.Thread(target=watchdog, daemon=True).start()
    try:
        try:
            conn.connect()
        except ConnectionRefusedError:
            raise
        except OSError as e:
            unanswered = (isinstance(e, (TimeoutError, socket.timeout))
                          or getattr(e, "errno", None) in NO_ANSWER_ERRNOS
                          or getattr(e, "winerror", None) in NO_ANSWER_WINERRORS)
            if unanswered and getattr(conn, "sock", None) is None and not expired.is_set():
                raise ProbeNoAnswer(f"{host}:{port} did not answer") from None
            raise
        conn.request("GET", path)
        resp = conn.getresponse()
        status = resp.status
        body = b""
        if body_statuses is None or status in body_statuses:
            while len(body) < limit:
                chunk = resp.read1(min(8192, limit - len(body)))
                if not chunk:
                    break
                body += chunk
        if expired.is_set():
            raise ProbeDeadline(f"{host}:{port} exceeded the {deadline:.0f}s probe deadline")
        return status, body
    except (ProbeDeadline, ProbeNoAnswer):
        raise
    except Exception:
        if expired.is_set():
            raise ProbeDeadline(f"{host}:{port} exceeded the {deadline:.0f}s probe deadline") from None
        raise
    finally:
        done.set()
        conn.close()


XWEB_LABEL = "Dixell/Copeland XWEB"


def identify_controller(body: bytes) -> "tuple[str, str]":
    for fp in DANFOSS_FINGERPRINTS:
        if fp in body:
            return "Danfoss StoreView", fp.decode("ascii")
    for fp in DIXELL_FINGERPRINTS:
        if fp in body:
            return XWEB_LABEL, fp.decode("ascii")
    return "", ""


PORT_OK = "ok"
PORT_REFUSED = "refused"
PORT_SILENT = "silent"
PORT_ERROR = "error"


def probe_port(host: str, port: int, timeout: float, rate_limit: float) -> "tuple[bytes | None, str, str]":
    enforce_rate_limit(rate_limit)
    if stop_scan.is_set():
        return None, "", PORT_ERROR
    try:
        _status, body = _fetch(host, port, "/", timeout, 65536)
    except ConnectionRefusedError:
        return None, "", PORT_REFUSED
    except ProbeNoAnswer:
        return None, "", PORT_SILENT
    except ProbeDeadline as e:
        logger.debug(f"probe deadline: {e}")
        return None, "", PORT_ERROR
    except Exception:
        return None, "", PORT_ERROR
    ctype, _match = identify_controller(body)
    return body, ctype, PORT_OK


def http_probe(host: str, port: int, timeout: float, rate_limit: float) -> "tuple[bytes | None, str, bool]":
    body, ctype, state = probe_port(host, port, timeout, rate_limit)
    return body, ctype, state in (PORT_SILENT, PORT_ERROR)


def check_auth_endpoint(host: str, port: int, ctype: str, timeout: float, rate_limit: float) -> str:
    enforce_rate_limit(rate_limit)
    if stop_scan.is_set():
        return AUTH_UNKNOWN
    is_danfoss = "Danfoss" in ctype
    endpoint = DANFOSS_VULN_ENDPOINT if is_danfoss else DIXELL_VULN_ENDPOINT
    try:
        code, body = _fetch(host, port, endpoint, timeout, 2048, body_statuses=(200,))
    except Exception:
        return AUTH_UNKNOWN
    if code == 200:
        head = body.lstrip().lower()
        if not head or head.startswith(b"<!doctype html") or head.startswith(b"<html"):
            return AUTH_UNKNOWN
        return AUTH_OPEN
    if code in (401, 403):
        return AUTH_CLOSED
    if code == 404:
        return AUTH_CLOSED if is_danfoss else AUTH_UNKNOWN
    return AUTH_UNKNOWN


def scan_host(ip: str, timeout: float, rate_limit: float) -> "dict | None":
    found = None
    errored_ports = []
    silent_ports = []
    refused = 0
    for port in PORTS:
        if stop_scan.is_set():
            errored_ports.append(port)
            continue
        body, ctype, state = probe_port(ip, port, timeout, rate_limit)
        if state == PORT_REFUSED:
            refused += 1
        if state in (PORT_SILENT, PORT_ERROR):
            errored_ports.append(port)
            if state == PORT_SILENT:
                silent_ports.append(port)
            continue
        if not ctype:
            continue
        auth = check_auth_endpoint(ip, port, ctype, timeout, rate_limit)
        rank = {AUTH_OPEN: 3, AUTH_UNKNOWN: 2, AUTH_CLOSED: 1}
        if found is None or rank[auth] > rank[found["auth"]]:
            found = {
                "ip": ip, "port": port, "controller": ctype, "match": identify_controller(body)[1], "auth": auth,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "body_snippet": (clean_text(body[:150].decode('latin1', errors='ignore'))
                                 if (body and is_local_address(ip)) else "")
            }
    if found is not None:
        if errored_ports and found["auth"] != AUTH_OPEN:
            found["auth"] = AUTH_UNKNOWN
            found["partial_probe"] = errored_ports
        return found
    if errored_ports:
        return {"ip": ip, "port": None, "controller": "", "auth": AUTH_UNKNOWN,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "body_snippet": "", "probe_error": True,
                "silent": len(silent_ports) == len(PORTS) and not stop_scan.is_set()}
    if refused == len(PORTS):
        return {"ip": ip, "all_refused": True}
    return None


def norm_ip(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return str(ip)
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped if mapped is not None else addr)


def scan_self_addresses() -> set:
    own = {"127.0.0.1", "::1"}
    found, _known = host_addresses()
    own.update(norm_ip(str(a)) for a in found)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            own.add(norm_ip(info[4][0]))
    except OSError:
        pass
    return own


def scan_targets(targets, workers, timeout, rate_limit, max_hosts, authorized=False) -> "tuple[list[dict], dict]":
    global next_request_slot
    all_ips = []
    meta = {"unresolved": [], "total": 0, "probe_errors": 0, "silent": 0, "own": 0, "silent_own": 0, "all_refused": 0}
    for t in targets:
        ips, ok = resolve_target(t, max_hosts)
        if not ok:
            meta["unresolved"].append(t)
        all_ips.extend(ips)
    all_ips = list(dict.fromkeys(all_ips))
    require_authorized(all_ips, authorized)

    meta["total"] = len(all_ips)
    own = scan_self_addresses()
    meta["own"] = sum(1 for ip in all_ips if norm_ip(ip) in own)
    logger.info(f"Scanning {plural(len(all_ips), 'address', 'addresses')}")

    results = []
    done = 0
    stop_scan.clear()
    with rate_limit_lock:
        next_request_slot = 0.0
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futures = {pool.submit(scan_host, ip, timeout, rate_limit): ip for ip in all_ips}
        for fut in concurrent.futures.as_completed(futures):
            done += 1
            if done % 10 == 0 or done == len(all_ips):
                logger.info(f"  {done}/{len(all_ips)} scanned")
            r = fut.result()
            if not r:
                continue
            if r.get("all_refused"):
                meta["all_refused"] += 1
                continue
            if r.get("probe_error") and not r["controller"]:
                if r.get("silent"):
                    meta["silent"] += 1
                    if norm_ip(r["ip"]) in own:
                        meta["silent_own"] += 1
                else:
                    meta["probe_errors"] += 1
                continue
            results.append(r)
            logger.debug(f"{hostport(r['ip'], r['port'])}  {r['controller']}  auth {r['auth']}")
            logger.debug(f"{hostport(r['ip'], r['port'])} fingerprint matched {r.get('match', '')!r}")
    except BaseException:
        stop_scan.set()
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    return results, meta


REFUSED_NOTE = "Addresses that refused every probed port: {n} (no controller seen there; a device or an on-path party that refuses connections looks the same, so this is not proof of absence)"


def nothing_answered(meta: dict) -> bool:
    others = meta.get("total", 0) - meta.get("own", 0)
    return others > 0 and meta.get("silent", 0) - meta.get("silent_own", 0) >= others


def scan_incomplete(meta: dict, silent_ok: bool) -> bool:
    silent = meta.get("silent", 0)
    return bool(meta["unresolved"] or meta["probe_errors"] or (silent and (not silent_ok or nothing_answered(meta))))


STATUS_VULNERABLE = "vulnerable"
STATUS_INCOMPLETE = "incomplete"
STATUS_COMPLETE = "complete"
STATUS_UNVERIFIED = "unverified"
STATUS_RULE_CHECK_OFF = "rule_check_off"


def scan_exit_code(meta: dict, silent_ok: bool, open_count: int, unknown_count: int, export_failed: bool, *,
                   rule_check: bool = False, found: int = 0, not_present: int = 0) -> "tuple[int, str]":
    if open_count > 0:
        return EXIT_VULN_FOUND, STATUS_VULNERABLE
    if rule_check and not_present > 0:
        return EXIT_UNVERIFIED, STATUS_UNVERIFIED
    if export_failed or unknown_count or scan_incomplete(meta, silent_ok):
        return EXIT_ERROR, STATUS_INCOMPLETE
    if found > 0 and not rule_check:
        return EXIT_OK, STATUS_RULE_CHECK_OFF
    return EXIT_OK, STATUS_COMPLETE


STATUS_LOOKUP_ONLY = "lookup_only"
REPORT_SCHEMA = "danfoss-shield/report"
REPORT_SCHEMA_VERSION = 1
REPORT_COMMANDS = ("scan", "check", "shodan")
SCAN_RESULT_KEYS = ("ip", "port", "controller", "match", "auth", "partial_probe", "timestamp", "body_snippet", "rule",
                    "rule_reason")
SHODAN_RESULT_KEYS = ("ip", "port", "controller", "org")
SCAN_SUMMARY_COUNTS = ("total", "probe_errors", "silent", "own", "silent_own", "all_refused")


def shodan_exit_code(truncated: bool, outside: int) -> "tuple[int, str]":
    if truncated or outside:
        return EXIT_ERROR, STATUS_INCOMPLETE
    return EXIT_OK, STATUS_LOOKUP_ONLY


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def scan_summary(meta: dict, silent_ok: bool) -> dict:
    summary = {k: int(meta.get(k) or 0) for k in SCAN_SUMMARY_COUNTS}
    summary["unresolved"] = len(meta.get("unresolved") or [])
    summary["nothing_answered"] = bool(nothing_answered(meta))
    summary["silent_ok"] = bool(silent_ok)
    summary["export_failed"] = False
    return summary


def build_report(command: str, results, started_utc: str, finished_utc: str, exit_code: int, status: str,
                 summary: dict) -> dict:
    if command not in REPORT_COMMANDS:
        raise ValueError(f"no report for the command {command!r}")
    keys = SHODAN_RESULT_KEYS if command == "shodan" else SCAN_RESULT_KEYS
    return {"schema": REPORT_SCHEMA, "schema_version": REPORT_SCHEMA_VERSION,
            "tool": {"name": "danfoss-shield", "version": VERSION},
            "command": command, "started_utc": started_utc, "finished_utc": finished_utc,
            "exit_code": exit_code, "status": status, "summary": summary,
            "results": [{k: r.get(k) for k in keys} for r in results]}


def _clean_tree(value):
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {clean_text(str(k)): _clean_tree(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean_tree(v) for v in value]
    return value


def report_json(doc: dict) -> str:
    return json.dumps(_clean_tree(doc), indent=2, ensure_ascii=True, allow_nan=False) + "\n"


STATUS_ERROR = "error"
ERROR_KINDS = ("interrupted", "refused", "failed", "os_error", "unexpected")


def error_report(command, started_utc: str, exit_code: int, error_kind: str) -> dict:
    return {"schema": REPORT_SCHEMA, "schema_version": REPORT_SCHEMA_VERSION,
            "tool": {"name": "danfoss-shield", "version": VERSION},
            "command": command if command in REPORT_COMMANDS else None,
            "started_utc": started_utc, "finished_utc": utc_now(),
            "exit_code": exit_code, "status": STATUS_ERROR, "summary": None, "results": None,
            "error_kind": error_kind if error_kind in ERROR_KINDS else "unexpected"}


def _stdout_to_devnull():
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


_WINDOWS = os.name == "nt"


def _reader_gone(e: OSError) -> bool:
    if isinstance(e, BrokenPipeError):
        return True
    if not _WINDOWS or e.errno != errno.EINVAL:
        return False
    try:
        return stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode)
    except (OSError, ValueError, AttributeError):
        return False


def emit_json(doc: dict) -> bool:
    text = report_json(doc)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
        return True
    except OSError as e:
        written = _reader_gone(e)
    except (ValueError, AttributeError):
        written = False
    _stdout_to_devnull()
    return written


def _safe_write_text(path: Path, text: str, dir_fd=None):
    if dir_fd is None:
        tmp, target, at, ren = str(path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")), str(path), {}, {}
    else:
        tmp, target = f".{path.name}.{secrets.token_hex(6)}.tmp", path.name
        at, ren = {"dir_fd": dir_fd}, {"src_dir_fd": dir_fd, "dst_dir_fd": dir_fd}
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, **at)
    try:
        try:
            fh = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with fh:
            fh.write(text.encode("utf-8"))
        os.replace(tmp, target, **ren)
    except BaseException:
        try:
            os.unlink(tmp, **at)
        except OSError:
            pass
        raise


def _check_dir_stat(st, where: str, last: bool, me: int):
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{where} is not a folder")
    if last:
        if st.st_uid != me or st.st_mode & 0o022:
            raise ValueError(f"{where} must be a folder owned by you that only you can write")
    elif st.st_uid not in (0, me) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
        raise ValueError(f"{where} (above the output folder) is owned or writable by another user")


def open_private_dir(folder) -> int:
    me = os.geteuid()
    parts = [p for p in os.path.abspath(str(folder)).split("/") if p]
    fd = os.open("/", os.O_RDONLY | O_DIRECTORY)
    where = "/"
    try:
        _check_dir_stat(os.fstat(fd), where, not parts, me)
        for i, name in enumerate(parts):
            where = os.path.join(where, name)
            try:
                nfd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"{where} is a link or not a folder; give the real output folder") from None
                raise
            os.close(fd)
            fd = nfd
            _check_dir_stat(os.fstat(fd), where, i == len(parts) - 1, me)
        return fd
    except BaseException:
        os.close(fd)
        raise


def refuse_special_output(name: str, shown: str, dir_fd=None):
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False) if dir_fd is not None else os.lstat(name)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{shown} already exists and is not a regular file (a link, device or other special file); "
                         "give a new file name")


def check_output_path(output_path: str):
    path = Path(output_path)
    if path.is_dir():
        raise ValueError(f"{output_path} is a folder; give a file name (.json, .csv or .txt)")
    refuse_special_output(str(path), output_path)
    if is_root():
        try:
            os.close(open_private_dir(path.parent))
        except FileNotFoundError:
            raise OSError(f"cannot write the report: the folder {path.parent} does not exist") from None
        except PermissionError:
            raise OSError(f"cannot write the report: no permission for the folder {path.parent}") from None


def root_only_path(p) -> Path:
    real = Path(os.path.realpath(p))
    for q in (real, *real.parents):
        st = os.stat(q)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError(f"{q} is not owned by root or others can write it")
    return real


def check_root_dir(path: Path):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise OSError(f"{path} is not a root-owned folder")


def backup_existing_rules(backend: str):
    d = data_dir()
    d.mkdir(parents=True, exist_ok=True)
    date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = d / f"backup-{backend}-{date_str}.rules"
    try:
        if backend == "nftables":
            res = _proc(["nft", "list", "ruleset"], stdout=subprocess.PIPE, text=True, check=True)
            _safe_write_text(backup_file, res.stdout)
        elif backend == "iptables":
            out = []
            for tool in ("iptables-save", "ip6tables-save"):
                try:
                    out.append(_proc([tool], stdout=subprocess.PIPE, text=True, check=True).stdout)
                except FileNotFoundError:
                    pass
            if not out:
                raise RuntimeError("iptables-save not found")
            _safe_write_text(backup_file, "\n".join(out))
        logger.info(f"Firewall rules backed up to {backup_file}")
    except Exception as e:
        raise RuntimeError(f"Backup failed ({e}); nothing was changed. Fix the cause or re-run with --no-backup.")


def save_applied_rules(backend: str) -> "list[str]":
    try:
        if backend == "nftables":
            res = _proc(["nft", "list", "table"] + NFT_TABLE, stdout=subprocess.PIPE, text=True, check=True)
            out = data_dir() / "danfoss_shield.nft"
            _safe_write_text(out, res.stdout)
            hint = f"add 'include \"{out}\"' to /etc/nftables.conf and enable nftables.service"
        else:
            dump = []
            for tool in ("iptables-save", "ip6tables-save"):
                try:
                    dump.append(_proc([tool], stdout=subprocess.PIPE, text=True, check=True).stdout)
                except FileNotFoundError:
                    pass
            out = data_dir() / "danfoss_shield.iptables"
            _safe_write_text(out, "\n".join(dump))
            hint = "use your distro's persistence (e.g. netfilter-persistent save)"
        file_log(f"rules are live but not persistent; saved to {out}")
        return [f"saved to {out}", f"to persist, {hint}"]
    except Exception as e:
        file_log(f"rules are live but not persistent; saving them failed: {e}")
        return [f"saving them failed: {e}"]


def nft_rule_args(ip: str, wan: str) -> "list[str]":
    fam = "ip6" if ":" in ip else "ip"
    return ["iifname", f'"{wan}"', fam, "daddr", ip, "ct", "state", "new", "counter", "drop", "comment", RULE_TAG]


def ipt_rule_args(ip: str, wan: str) -> "list[str]":
    return ["-i", wan, "-d", ip, "-m", "conntrack", "--ctstate", "NEW",
            "-m", "comment", "--comment", RULE_TAG, "-j", "DROP"]


def nft_table_state() -> str:
    try:
        res = _proc(["nft", "list", "tables"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError:
        return "error"
    if res.returncode != 0:
        return "error"
    wanted = "table " + " ".join(NFT_TABLE)
    return "present" if any(line.strip() == wanted for line in res.stdout.splitlines()) else "absent"


RULE_PRESENT = "present"
RULE_NOT_PRESENT = "not_present"
RULE_NOT_CHECKED = "not_checked"
_NO_UPLINK_TYPES = ("unreachable", "blackhole", "prohibit", "throw")
_UNTRACK_TARGETS = ("CT", "NOTRACK")
_REDIRECT_STMTS = ("fwd", "dup")
_REDIRECT_TARGETS = ("TEE",)
_XT_TYPES = ("match", "target", "watcher")
_NOT_READ = ("absent", "not_loaded")
_LEGACY_NOTICE = "-legacy tables present"
_IPT_CANON = ("-A", "FORWARD", "-d", None, "-i", None, "-m", "conntrack", "--ctstate", "NEW", "-m", "comment",
              "--comment", RULE_TAG, "-j", "DROP")


def _ip(text):
    if not isinstance(text, str):
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _normal(text: str) -> str:
    ip = _ip(text)
    return text if ip is None else str(ip)


def _nodes(tree):
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _listing(value, unread: str) -> list:
    if value == unread:
        return []
    if value in _NOT_READ:
        raise ValueError("a listing marker in the wrong place")
    if isinstance(value, str):
        return value.splitlines()
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return [line for v in value for line in v.splitlines()]
    raise TypeError("an -S listing must be text or a list of lines")


def _split(line: str) -> "list | None":
    line = line.strip()
    if not line or (line.startswith("# Warning: ") and _LEGACY_NOTICE in line):
        return []
    if line.startswith("#"):
        return None
    try:
        return shlex.split(line)
    except ValueError:
        return None


def uplink_devices(defaults, wan_cfg) -> "set | None":
    found = set()
    for route in defaults:
        if route.get("type") in _NO_UPLINK_TYPES:
            continue
        devs = ([route["dev"]] if "dev" in route else []) + [hop.get("dev") for hop in route.get("nexthops", [])]
        if not devs or not all(isinstance(d, str) and d for d in devs):
            return None
        found.update(devs)
    if wan_cfg:
        found.add(wan_cfg)
    return found or None


def route_devices(route) -> "tuple[str | None, list]":
    if not isinstance(route, list) or not route or not all(isinstance(r, dict) for r in route):
        return "tool_failed", []
    types = {r.get("type", "unicast") for r in route}
    if "local" in types:
        return "local_address", []
    devs = [r.get("dev") for r in route]
    if types != {"unicast"} or not all(isinstance(d, str) and d for d in devs):
        return "tool_failed", []
    return None, devs


def _nft_items(doc):
    for item in doc["nftables"]:
        if not isinstance(item, dict):
            raise ValueError("an nft listing item must be an object")
        for kind in ("table", "chain", "rule"):
            if kind in item:
                obj = item[kind]
                if not isinstance(obj, dict) or not isinstance(obj.get("family"), str):
                    raise ValueError("an nft table, chain or rule without a family")
                yield kind, obj


def _xt(node) -> "tuple[str, str] | None":
    xt = node["xt"]
    if isinstance(xt, dict) and xt.get("type") in _XT_TYPES and isinstance(xt.get("name"), str) and xt["name"]:
        return xt["type"], xt["name"]
    return None


def _untracks(rule, table) -> bool:
    for node in _nodes(rule):
        if isinstance(node, dict) and "notrack" in node:
            return True
        if isinstance(node, dict) and "xt" in node:
            xt = _xt(node)
            if (xt is None and table == "raw") or (xt is not None and xt[0] == "target" and xt[1] in _UNTRACK_TARGETS):
                return True
    return False


def _redirects(rule) -> bool:
    for node in _nodes(rule):
        if isinstance(node, dict) and any(key in node for key in _REDIRECT_STMTS):
            return True
        if isinstance(node, dict) and "xt" in node and _xt(node) in [("target", t) for t in _REDIRECT_TARGETS]:
            return True
    return False


def nft_reachable_rules(items, v6: bool) -> list:
    chains, rules = {}, []
    for kind, obj in items:
        if kind == "chain":
            chains[(obj.get("family"), obj.get("table"), obj.get("name"))] = obj
        elif kind == "rule":
            rules.append(((obj.get("family"), obj.get("table"), obj.get("chain")), obj))
    jumped = {(key[0], key[1], node[verb].get("target")) for key, rule in rules for node in _nodes(rule)
              if isinstance(node, dict) for verb in ("jump", "goto") if isinstance(node.get(verb), dict)}
    exempt = {key for key, chain in chains.items() if chain.get("hook") == "output"} - jumped
    other = "ip" if v6 else "ip6"
    return [(key, rule) for key, rule in rules if key[0] != other and key not in exempt]


def nft_untracked(reach) -> bool:
    return any(_untracks(rule, key[1]) for key, rule in reach)


def nft_redirected(reach) -> bool:
    return any(_redirects(rule) for _, rule in reach)


def ipt_untracked(lines) -> bool:
    for line in lines:
        args = _split(line)
        if args is None or args[:1] not in (["-P"], ["-N"], ["-A"], []):
            return True
        if args[:1] == ["-A"] and args[1:2] != ["OUTPUT"] and any(t == "-j" and v in _UNTRACK_TARGETS
                                                                 for t, v in zip(args, args[1:])):
            return True
    return False


def nft_rule_expr(ip: str, wan: str, v6: bool) -> list:
    return [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": wan}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6" if v6 else "ip", "field": "daddr"}},
                       "right": ip}},
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
            {"counter": None}, {"drop": None}]


def _no_counter_values(e):
    return {"counter": None} if isinstance(e, dict) and list(e) == ["counter"] and isinstance(e["counter"], dict) else e


def _nft_pair(rule) -> "tuple[str, str] | None":
    expr = rule.get("expr")
    try:
        wan, addr = expr[0]["match"]["right"], expr[1]["match"]["right"]
    except (TypeError, KeyError, IndexError):
        return None
    ip = _ip(addr)
    if ip is None or not isinstance(wan, str) or rule.get("chain") != NFT_CHAIN or rule.get("comment") != RULE_TAG:
        return None
    if [_no_counter_values(e) for e in expr] != nft_rule_expr(addr, wan, ip.version == 6):
        return None
    return str(ip), wan


def nft_table_rules(items) -> "tuple[str | None, set, list]":
    family, name = NFT_TABLE
    tables, chains, rules = [], [], []
    for kind, obj in items:
        if obj.get("family") != family or obj.get("name" if kind == "table" else "table") != name:
            continue
        if kind == "table":
            tables.append(obj)
        elif kind == "chain" and obj.get("name") == NFT_CHAIN:
            chains.append(obj)
        elif kind == "rule":
            rules.append(obj)
    if not tables:
        return None, set(), []
    if any(t.get("flags") for t in tables):
        return "chain_not_hooked", set(), []
    hooked = len(chains) == 1 and (chains[0].get("type"), chains[0].get("hook")) == ("filter", "forward")
    if not hooked and (chains or any(r.get("chain") == NFT_CHAIN for r in rules)):
        return "chain_not_hooked", set(), []
    pairs, odd = set(), []
    for rule in rules:
        pair = _nft_pair(rule)
        if pair is None:
            odd.append({_normal(s) for s in _nodes(rule) if isinstance(s, str)})
        else:
            pairs.add(pair)
    return None, pairs, odd


def ipt_table_stopped(items, v6: bool) -> bool:
    family = "ip6" if v6 else "ip"
    for kind, obj in items:
        if obj.get("family") != family:
            continue
        if kind == "table" and obj.get("name") == "filter" and obj.get("flags"):
            return True
        if (kind == "chain" and obj.get("table") == "filter" and obj.get("name") == "FORWARD"
                and (obj.get("type"), obj.get("hook")) != ("filter", "forward")):
            return True
    return False


def _ipt_pair(args, v6: bool) -> "tuple[str, str] | None":
    if len(args) != len(_IPT_CANON) or any(c is not None and t != c for t, c in zip(args, _IPT_CANON)):
        return None
    addr, _, plen = args[3].partition("/")
    ip = _ip(addr)
    if ip is None or ip.version != (6 if v6 else 4) or plen != str(ip.max_prefixlen):
        return None
    return str(ip), args[5]


def ipt_forward_rules(lines, v6: bool, stopped: bool = False) -> "tuple[str | None, set]":
    pairs, tagged, policy, regular, other_seen, not_first, foreign = set(), False, False, False, False, False, False
    for line in lines:
        args = _split(line)
        if args == [] or (args and args[0] in ("-P", "-N", "-A") and len(args) > 1 and args[1] != "FORWARD"):
            continue
        if args and args[:2] == ["-P", "FORWARD"]:
            policy = True
        elif args and args[:2] == ["-N", "FORWARD"]:
            regular = True
        elif args is None or args[:2] != ["-A", "FORWARD"] or not any(t == "--comment" and v == RULE_TAG
                                                                     for t, v in zip(args, args[1:])):
            other_seen = True
        else:
            tagged = True
            not_first = not_first or other_seen
            pair = _ipt_pair(args, v6)
            foreign = foreign or pair is None
            if pair is not None:
                pairs.add(pair)
    if tagged and (stopped or regular or not policy):
        return "chain_not_hooked", set()
    return ("not_first" if not_first else "foreign_rule" if foreign else None), pairs


def _addresses_in(strings) -> set:
    found = set()
    for text in strings:
        ip = _ip(text.partition("/")[0]) if isinstance(text, str) else None
        if ip is not None:
            found.add(str(ip))
    return found


def nft_present(items) -> "tuple[str, set, set, int]":
    family, name = NFT_TABLE
    found_tables, forward_chains, table_rules = [], [], []
    for kind, obj in items:
        if obj.get("family") == family and obj.get("name" if kind == "table" else "table") == name:
            if kind == "table":
                found_tables.append(obj)
            elif kind == "rule":
                table_rules.append(obj)
            elif obj.get("name") == NFT_CHAIN:
                forward_chains.append(obj)
    if not found_tables:
        return "absent", set(), set(), 0
    pairs, odd_addresses, odd_other = set(), set(), 0
    for rule in table_rules:
        pair = _nft_pair(rule)
        if pair:
            pairs.add(pair)
        else:
            named = _addresses_in(_nodes(rule))
            named |= {n for n in _nodes(rule) if isinstance(n, str) and n.startswith("@")}
            odd_addresses |= named
            odd_other += 0 if named else 1
    if any(t.get("flags") for t in found_tables):
        return "dormant", pairs, odd_addresses, odd_other
    on_hook = [c for c in forward_chains if c.get("type") == "filter" and c.get("hook") == "forward"]
    return ("ok" if len(forward_chains) == 1 and on_hook else "unhooked"), pairs, odd_addresses, odd_other


def _ipt_tagged(args) -> bool:
    return any(token == "--comment" and value == RULE_TAG for token, value in zip(args, args[1:]))


def ipt_present(lines, v6: bool, stopped: bool = False) -> "tuple[str, set, set, int]":
    pairs, odd_addresses, odd_other = set(), set(), 0
    seen_tagged = seen_policy = seen_regular = seen_other = before_ours = False
    for line in lines:
        args = _split(line)
        if args is not None and (not args or args[0] in ("-P", "-N", "-A") and args[1:2] not in ([], ["FORWARD"])):
            continue
        if args is not None and args[:2] == ["-P", "FORWARD"]:
            seen_policy = True
        elif args is not None and args[:2] == ["-N", "FORWARD"]:
            seen_regular = True
        elif args is not None and args[:2] == ["-A", "FORWARD"] and _ipt_tagged(args):
            seen_tagged = True
            before_ours = before_ours or seen_other
            pair = _ipt_pair(args, v6)
            if pair:
                pairs.add(pair)
            else:
                named = _addresses_in(args)
                odd_addresses |= named
                odd_other += 0 if named else 1
        else:
            seen_other = True
    if stopped or seen_regular or (seen_tagged and not seen_policy):
        state = "unhooked"
    elif before_ours:
        state = "not_first"
    else:
        state = "ok" if seen_tagged else "absent"
    return state, pairs, odd_addresses, odd_other


def verify_rules(snap: dict, addresses, wan_cfg) -> "dict[str, tuple[str, str]]":
    try:
        addrs = [addresses] if isinstance(addresses, str) else list(addresses)
        try:
            return _verify_rules(snap, addrs, wan_cfg)
        except Exception:
            return dict.fromkeys(addrs, (RULE_NOT_CHECKED, "tool_failed"))
    except Exception:
        return {}


def _family_state(items, v6: bool, defaults, raw, legacy, ipt, wan_cfg) -> tuple:
    reach = [] if items is None else nft_reachable_rules(items, v6)
    untracked = (nft_untracked(reach) or ipt_untracked(_listing(raw, "absent"))
                 or ipt_untracked(_listing(legacy, "not_loaded")))
    stopped = items is not None and ipt_table_stopped(items, v6)
    return (uplink_devices(defaults, wan_cfg), untracked, nft_redirected(reach),
            ipt_forward_rules(_listing(ipt, "absent"), v6, stopped))


def _verify_rules(snap, addrs, wan_cfg) -> dict:
    nft = snap.get("nft_json")
    if nft == "absent" and snap.get("nf_tables") is not False:
        nft = None
    ipt, raw = snap.get("ipt") or {}, snap.get("raw") or {}
    defaults, routes, forwarding = snap.get("defaults") or {}, snap.get("route_get") or {}, snap.get("forwarding") or {}
    items = None if nft is None or nft == "absent" else list(_nft_items(nft))
    nft_state = (None, set(), []) if items is None else nft_table_rules(items)
    families, out = {}, {}
    failed = (RULE_NOT_CHECKED, "tool_failed")
    for a in addrs:
        ip = _ip(a)
        if ip is None:
            out[a] = failed
            continue
        f = 6 if ip.version == 6 else 4
        legacy = raw.get(f"legacy{f}")
        reads = [nft, ipt.get(f), raw.get(f), legacy, defaults.get(f), routes.get(a)]
        fwd = forwarding.get(f)
        if not isinstance(fwd, bool) or any(v is None for v in reads):
            out[a] = failed
            continue
        if not fwd:
            out[a] = (RULE_NOT_PRESENT, "forwarding_off")
            continue
        if f not in families:
            families[f] = _family_state(items, f == 6, defaults[f], raw[f], legacy, ipt[f], wan_cfg)
        uplinks, untracked, redirected, (i_reason, i_pairs) = families[f]
        if uplinks is None:
            out[a] = (RULE_NOT_CHECKED, "wan_unknown")
            continue
        r_reason, devs = route_devices(routes[a])
        if r_reason is not None:
            out[a] = (RULE_NOT_PRESENT, r_reason) if r_reason == "local_address" else failed
            continue
        if any(d in uplinks for d in devs):
            out[a] = (RULE_NOT_PRESENT, "route_via_wan")
            continue
        if untracked:
            out[a] = (RULE_NOT_PRESENT, "untracked_traffic")
            continue
        if redirected:
            out[a] = (RULE_NOT_PRESENT, "redirected_traffic")
            continue
        name = str(ip)
        n_reason, n_pairs, odd = nft_state
        if n_reason is None and odd:
            n_reason = "not_canonical" if any(name in names for names in odd) else "foreign_rule"
        uncovered = [w for w in sorted(uplinks) if not (n_reason is None and (name, w) in n_pairs)
                     and not (i_reason is None and (name, w) in i_pairs)]
        out[a] = (RULE_NOT_PRESENT, n_reason or i_reason or "missing") if uncovered else (RULE_PRESENT, "")
    return out


RULE_DEADLINE = 60.0
RULE_READ_CAP = 64 * 1024 * 1024
KERNEL_CONFIG_CAP = 4 * 1024 * 1024
KERNEL_CONFIGS = ("/proc/config.gz", "/boot/config-{release}")
PROC_MODULES = "/proc/modules"
LEGACY_NAMES = {4: "/proc/net/ip_tables_names", 6: "/proc/net/ip6_tables_names"}
_IPT_TOOLS = {4: ("iptables", "iptables-legacy"), 6: ("ip6tables", "ip6tables-legacy")}


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _exited(pid: int) -> bool:
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def read_command(cmd: "list[str]", deadline_at: float, cap: int = RULE_READ_CAP):
    if deadline_at - time.monotonic() <= 0:
        return None
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env={"PATH": SAFE_PATH, "LC_ALL": "C"}, close_fds=True, start_new_session=True)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return None
    buf, done = bytearray(), False
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline_at:
                if not sel.select(max(deadline_at - time.monotonic(), 0)):
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    done = True
                    break
                if len(buf) + len(chunk) > cap:
                    break
                buf.extend(chunk)
        while done and not _exited(proc.pid) and time.monotonic() < deadline_at:
            time.sleep(0.005)
        done = done and _exited(proc.pid)
    finally:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.stdout.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            done = False
    if not done or proc.returncode != 0:
        return None
    try:
        return buf.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _json_of(text, want: str):
    if not isinstance(text, str) or text == "absent":
        return None
    if want == "routes" and not text.strip():
        return []
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if want == "nft":
        return doc if isinstance(doc, dict) and isinstance(doc.get("nftables"), list) else None
    return doc if isinstance(doc, list) and all(isinstance(r, dict) for r in doc) else None


def kernel_config(key: str, configs=KERNEL_CONFIGS) -> "str | None":
    release = os.uname().release if hasattr(os, "uname") else ""
    for pattern in configs:
        if "{release}" in pattern and (not release or "/" in release or release in (".", "..")):
            continue
        path = pattern.format(release=release)
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="ascii", errors="replace") as fh:
                text = fh.read(KERNEL_CONFIG_CAP)
        except Exception:
            continue
        for line in text.splitlines():
            if line.strip() == f"# {key} is not set":
                return "n"
            if line.startswith(key + "="):
                value = line[len(key) + 1:].strip()
                return value if value in ("y", "m") else None
        return None
    return None


def nf_tables_in_use(configs=KERNEL_CONFIGS, modules=PROC_MODULES) -> "bool | None":
    setting = kernel_config("CONFIG_NF_TABLES", configs)
    if setting == "n":
        return False
    if setting != "m":
        return None
    try:
        with open(modules, encoding="ascii", errors="replace") as fh:
            loaded = any(line.split(" ", 1)[0] == "nf_tables" for line in fh)
    except OSError:
        return None
    return None if loaded else False


def legacy_tables(f: int, names=None) -> "set | None":
    try:
        return set(Path((names or LEGACY_NAMES)[f]).read_text(encoding="ascii").split())
    except FileNotFoundError:
        return set()
    except (OSError, UnicodeDecodeError):
        return None


def _read_iptables(f: int, get) -> tuple:
    tool, legacy_tool = _IPT_TOOLS[f]
    version, names = get([tool, "-V"]), legacy_tables(f)
    if version in (None, "absent"):
        ipt = raw = version
    elif "(nf_tables)" in version:
        ipt, raw = get([tool] + IPT_WAIT + ["-S", "FORWARD"]), get([tool] + IPT_WAIT + ["-t", "raw", "-S"])
    elif names is None:
        return None, None, None
    else:
        ipt = get([tool] + IPT_WAIT + ["-S", "FORWARD"]) if "filter" in names else ""
        raw = get([tool] + IPT_WAIT + ["-t", "raw", "-S"]) if "raw" in names else ""
        return ipt, raw, "not_loaded"
    if names is None:
        return ipt, raw, None
    if "raw" not in names:
        return ipt, raw, "not_loaded"
    legacy = get([legacy_tool] + IPT_WAIT + ["-t", "raw", "-S"])
    return ipt, raw, None if legacy == "absent" else legacy


def read_rule_snapshot(addrs, deadline_at: float, run=None, clock=time.monotonic) -> dict:
    run = run or read_command

    def get(cmd):
        now = clock()
        if now >= deadline_at:
            return None
        return run(cmd, min(deadline_at, now + CMD_TIMEOUT))

    ips = {a: ip for a in addrs for ip in [_ip(a)] if ip is not None}
    nft = get(["nft", "-j", "-t", "list", "ruleset"])
    snap = {"nft_json": "absent" if nft == "absent" else _json_of(nft, "nft"),
            "forwarding": {}, "ipt": {}, "raw": {}, "defaults": {}, "route_get": {}}
    if nft == "absent":
        snap["nf_tables"] = nf_tables_in_use()
    for f in sorted({ip.version for ip in ips.values()}):
        snap["forwarding"][f] = host_forwards(f == 6)
        snap["ipt"][f], snap["raw"][f], snap["raw"][f"legacy{f}"] = _read_iptables(f, get)
        snap["defaults"][f] = _json_of(get(["ip", f"-{f}", "-j", "route", "show", "table", "all", "default"]), "routes")
    for a, ip in ips.items():
        if ip.version == 6 and (ip.ipv4_mapped is not None or ip.scope_id):
            continue
        snap["route_get"][a] = _json_of(get(["ip", "-j", "route", "get", str(ip)]), "routes")
    return snap


def rule_backend(snap: dict) -> str:
    nft = snap.get("nft_json") != "absent"
    ipt = any(v != "absent" for v in (snap.get("ipt") or {}).values())
    return "both" if nft and ipt else "nftables" if nft else "iptables" if ipt else "none"


def snapshot_notes(snap: dict, addrs, late: bool) -> list:
    notes = ["the rule check stopped at its deadline; reads after it were skipped"] if late else []
    if snap.get("nft_json") is None:
        notes.append("nft could not list the ruleset as JSON (nft -j list ruleset)")
    elif snap.get("nft_json") == "absent" and snap.get("nf_tables") is not False:
        notes.append("nft is not installed, and the kernel's nf_tables ruleset may be in use (iptables-nft uses it); "
                     "install nftables so the rule check can read it")
    for f in sorted(snap.get("forwarding") or {}):
        tool = _IPT_TOOLS[f][0]
        for missing, what in ((snap["forwarding"][f] is None, "the forwarding switch"),
                              (snap["ipt"].get(f) is None, f"{tool} -S FORWARD"),
                              (snap["raw"].get(f) is None, f"{tool} -t raw -S"),
                              (snap["raw"].get(f"legacy{f}") is None, "the loaded legacy raw table"),
                              (snap["defaults"].get(f) is None, "the default routes")):
            if missing:
                notes.append(f"could not read {what} (IPv{f})")
    unrouted = sum(1 for a in dict.fromkeys(addrs) if _ip(a) is not None and snap["route_get"].get(a) is None)
    if unrouted:
        notes.append(f"could not read the route of {plural(unrouted, 'address', 'addresses')}")
    return notes


def check_rules(addresses, wan_cfg, deadline_s: float = RULE_DEADLINE, run=None,
                clock=time.monotonic) -> "tuple[dict, str | None, list]":
    try:
        addrs = list(dict.fromkeys([addresses] if isinstance(addresses, str) else addresses))
    except Exception:
        return {}, None, []
    if not addrs:
        return {}, None, []
    gate = ("not_linux" if not _is_linux() else "not_root" if not is_root()
            else "too_many" if len(addrs) > MAX_FIX_HOSTS else None)
    if gate is not None:
        return dict.fromkeys(addrs, (RULE_NOT_CHECKED, gate)), None, []
    failed = (RULE_NOT_CHECKED, "tool_failed")
    try:
        deadline_at = clock() + deadline_s
        snap = read_rule_snapshot(addrs, deadline_at, run, clock)
        backend = rule_backend(snap)
        if backend == "none":
            return dict.fromkeys(addrs, (RULE_NOT_CHECKED, "no_backend")), backend, ["neither nft nor iptables is installed"]
        got = verify_rules(snap, addrs, wan_cfg)
        return {a: got.get(a, failed) for a in addrs}, backend, snapshot_notes(snap, addrs, clock() >= deadline_at)
    except Exception:
        return dict.fromkeys(addrs, failed), None, ["the rule check failed"]


RULE_REASON_TEXT = {
    "missing": "not every uplink has a drop rule for it",
    "not_canonical": "a rule for it in our table is not our drop rule",
    "chain_not_hooked": "our table or chain is not active (no forward hook, or the table is stopped)",
    "foreign_rule": "our table or tagged block holds a rule that is not ours",
    "not_first": "another iptables rule comes before our tagged rules",
    "untracked_traffic": "notrack can switch off connection tracking for forwarded traffic",
    "redirected_traffic": "a rule can send forwarded traffic past the forward hook",
    "forwarding_off": "this host does not forward, so the rule cannot apply here",
    "route_via_wan": "its route leaves through an uplink",
    "local_address": "the address belongs to this host",
    "tool_failed": "a firewall or route read failed",
    "wan_unknown": "the uplinks could not be told",
    "not_linux": "the rule check runs on Linux only",
    "not_root": "the rule check needs root on the gateway",
    "no_backend": "neither nft nor iptables is installed",
    "too_many": f"more than {MAX_FIX_HOSTS} addresses",
    "rule_check_off": "rule check off (--no-rule-check)",
}
RULE_LIST_MAX = 10


def apply_rule_check(results, rule_on: bool, wan_cfg) -> dict:
    controllers = [r for r in results if r.get("controller")]
    states, backend, checked = {}, None, None
    if controllers and rule_on:
        states, backend, notes = check_rules([r["ip"] for r in controllers], wan_cfg)
        checked = utc_now()
        for note in notes:
            logger.warning(f"warning: rule check: {note}")
    missing = (RULE_NOT_CHECKED, "tool_failed" if rule_on else "rule_check_off")
    for r in results:
        if r.get("controller"):
            rule, reason = states.get(r["ip"], missing)
            r["rule"], r["rule_reason"] = rule, reason or None
        else:
            r["rule"] = r["rule_reason"] = None
    count = {state: sum(1 for r in controllers if r["rule"] == state)
             for state in (RULE_PRESENT, RULE_NOT_PRESENT, RULE_NOT_CHECKED)}
    return {"rule_check": "on" if rule_on else "off", "rule_backend": backend, "rule_checked_utc": checked,
            "rule_present": count[RULE_PRESENT], "rule_not_present": count[RULE_NOT_PRESENT],
            "rule_not_checked": count[RULE_NOT_CHECKED], "ipv6_unchecked": bool(controllers)}


DRY_COMMANDS: "list[str]" = []


def _run(cmd: "list[str]", dry_run: bool, quiet_fail: bool = False, stdin_text: "str | None" = None) -> bool:
    if dry_run:
        DRY_COMMANDS.append(shlex.join(cmd))
        logger.debug(f"[DRY-RUN] {shlex.join(cmd)}")
        return True
    fed = {} if stdin_text is None else {"input": stdin_text}
    try:
        res = _proc(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **fed)
    except TimeoutError:
        logger.error(f"error: command did not finish in {CMD_TIMEOUT:.0f} s and was stopped: {' '.join(cmd)}. "
                     f"Its effect is unknown: check with `fix --rollback --dry-run`.")
        return False
    except OSError as e:
        if not quiet_fail:
            logger.error(f"error: command could not be started: {' '.join(cmd)}: {type(e).__name__}")
        return False
    if res.returncode != 0 and not quiet_fail:
        detail = res.stderr.strip() if stdin_text is None else f"exit code {res.returncode}"
        logger.error(f"error: command failed: {' '.join(cmd)}: {detail}")
    return res.returncode == 0


def remove_iptables_tagged(chains, dry_run, list_errors: bool = True) -> "tuple[int, int]":
    removed = failed = 0
    for tool in ("iptables", "ip6tables"):
        if tool == "ip6tables" and not ipv6_enabled():
            logger.debug("IPv6 is not enabled on this host; skipping ip6tables")
            continue
        for chain in chains:
            try:
                res = _proc([tool, "-S", chain] + IPT_WAIT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, check=True)
            except FileNotFoundError:
                logger.debug(f"{tool} not installed; skipping {chain}")
                continue
            except (OSError, subprocess.CalledProcessError) as e:
                detail = (getattr(e, "stderr", "") or "").strip() or type(e).__name__
                if not list_errors:
                    logger.warning(f"warning: could not list {tool} chain {chain} ({detail}); its old "
                                   f"danfoss-shield rules, if any, stay.")
                    continue
                logger.error(f"error: could not list {tool} chain {chain} ({detail}); "
                             f"cannot confirm its danfoss-shield rules are gone.")
                failed += 1
                continue
            for line in res.stdout.splitlines():
                if RULE_TAG not in line or not line.startswith("-A "):
                    continue
                try:
                    args = shlex.split(line)
                except ValueError:
                    continue
                if "--comment" not in args or args.index("--comment") + 1 >= len(args) \
                        or args[args.index("--comment") + 1] != RULE_TAG:
                    continue
                args[0] = "-D"
                if _run([tool] + args + IPT_WAIT, dry_run):
                    removed += 1
                else:
                    failed += 1
    return removed, failed


def remove_legacy_input_rules(backend: str, dry_run: bool) -> "list[str]":
    failed = []
    if backend == "nftables":
        try:
            exists = _proc(["nft", "list", "chain"] + NFT_TABLE + ["input"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        except OSError:
            exists = False
        if exists:
            logger.info(("Would remove" if dry_run else "Removing") + " ineffective rules from the nftables 'input' chain.")
            for verb in ("flush", "delete"):
                cmd = ["nft", verb, "chain"] + NFT_TABLE + ["input"]
                if not _run(cmd, dry_run):
                    failed.append(f"removing the old INPUT rules failed ({' '.join(cmd)}); no rule was added")
                    break
    elif backend == "iptables":
        n, bad = remove_iptables_tagged(["INPUT"], dry_run, list_errors=False)
        if n:
            logger.info(f"{'Would remove' if dry_run else 'Removed'} {plural(n, 'ineffective INPUT rule')}.")
        if bad:
            failed.append(f"removing the old INPUT rules failed ({plural(bad, 'iptables -D command')} failed); "
                          f"no rule was added")
    return failed


def rollback_all(dry_run: bool) -> dict:
    summary = {"removed": 0, "failed": 0}
    if not dry_run and not is_root():
        raise NeedsRoot("fix --rollback needs root on the gateway (run it with sudo).")
    have_nft = detect_firewall_backend("auto") == "nftables" or _tool_present("nft")
    have_ipt = _tool_present("iptables")
    summary["backends"] = int(have_nft) + int(have_ipt)
    summary["nft"], summary["ipt"] = have_nft, have_ipt

    if have_nft:
        if dry_run:
            _run(["nft", "delete", "table"] + NFT_TABLE, True)
        else:
            state = nft_table_state()
            if state == "present":
                if _run(["nft", "delete", "table"] + NFT_TABLE, dry_run):
                    logger.info("Removed nftables table inet danfoss_shield")
                    summary["removed"] += 1
                else:
                    summary["failed"] += 1
            elif state == "absent":
                logger.info("No nftables table inet danfoss_shield present.")
            else:
                logger.error("error: could not list nftables tables; cannot confirm the danfoss_shield table is gone.")
                summary["failed"] += 1
    if have_ipt:
        r, f = remove_iptables_tagged(["FORWARD", "INPUT"], dry_run)
        summary["removed"] += r
        summary["failed"] += f
    if not have_nft and not have_ipt:
        logger.warning("warning: neither nft nor iptables found; nothing could be rolled back.")
    saved = [str(p) for p in (data_dir() / "danfoss_shield.nft", data_dir() / "danfoss_shield.iptables") if p.exists()]
    summary["saved_files"] = saved
    if saved:
        logger.warning(f"warning: rollback removes live rules only. Saved rule files remain: {', '.join(saved)}. "
                       f"If you added them to boot persistence, remove that yourself or the rules return at reboot.")
    return summary


def _tool_present(tool: str) -> bool:
    try:
        return _proc([tool, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except FileNotFoundError:
        return False


@contextlib.contextmanager
def firewall_lock(dry_run: bool):
    if dry_run or not is_root():
        yield
        return
    try:
        import fcntl
    except ImportError:
        yield
        return
    lock_path = data_dir() / "fix.lock"
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | O_NOFOLLOW, 0o600)
    except OSError as e:
        logger.warning(f"warning: could not create the run lock {lock_path} ({e}); continuing without it. "
                       f"Make sure no other fix or rollback is running.")
        yield
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError("Another danfoss-shield fix or rollback is running on this host; "
                               "wait for it to finish and run this again.") from None
        yield
    finally:
        os.close(fd)


_NFT_ADD_CHAIN = ["nft", "add", "chain"] + NFT_TABLE + [NFT_CHAIN, "{", "type", "filter", "hook", "forward",
                                                         "priority", "0", ";", "}"]
_REPAIR_WHY = {
    "dormant": "our nftables table was stopped (it had a flag such as dormant)",
    "unhooked": "our nftables chain forward was missing or not on the forward hook",
    "not_first": "another rule came before our tagged rules in FORWARD",
}
_ODD_WHY = "our table or tagged block held a rule that was not ours"
_WAY_OUT = "fix --rollback, then fix with every controller address"
_READBACK_WHY = {
    "dormant": "read back, but our nftables table is stopped",
    "unhooked": "read back, but our chain is not active",
    "not_first": "read back, but another rule comes before our tagged rules",
}


def _readback_why(state: str) -> str:
    return _READBACK_WHY.get(state, "read back, but our table or tagged block holds a rule that is not ours")


def _pair_order(pair):
    ip = ipaddress.ip_address(pair[0])
    return ip.version, int(ip), pair[1]


def _name_order(name):
    try:
        return (0,) + _pair_order((name, ""))
    except ValueError:
        return (1, 0, 0, name)


def _some(addresses) -> str:
    addresses = list(addresses)
    more = len(addresses) - 5
    return ", ".join(addresses[:5]) + (f" and {more} more" if more > 0 else "")


def _rewritable(pair) -> bool:
    ip, wan = pair
    return (_ip(ip) is not None and _normal(ip) == ip and isinstance(wan, str) and bool(WAN_NAME_RE.fullmatch(wan))
            and wan not in (".", ".."))


def nft_rebuild_script(pairs) -> str:
    table = " ".join(NFT_TABLE)
    lines = [f"add table {table}", f"delete table {table}", f"add table {table}",
             f"add chain {table} {NFT_CHAIN} {{ type filter hook forward priority 0 ; }}"]
    for pair in pairs:
        if not _rewritable(pair):
            raise ValueError("a rule for the rebuild is not a plain address and interface name")
        lines.append(f"add rule {table} {NFT_CHAIN} " + " ".join(nft_rule_args(*pair)))
    return "\n".join(lines) + "\n"


def fix_reading(snap: dict, backend: str, families) -> "tuple[dict | None, str]":
    try:
        nft = snap.get("nft_json")
        if nft is None:
            return None, "nft could not list the ruleset as JSON"
        if backend == "nftables":
            if nft == "absent":
                return None, "nft is not installed"
            return {"nft": nft_present(list(_nft_items(nft)))}, ""
        items = None if nft == "absent" else list(_nft_items(nft))
        reading = {}
        for f in families:
            listing = (snap.get("ipt") or {}).get(f)
            tool = _IPT_TOOLS[f][0]
            if listing is None or listing == "absent":
                return None, f"{tool} -S FORWARD " + ("failed" if listing is None else "found no tool")
            stopped = items is not None and ipt_table_stopped(items, f == 6)
            reading[f] = ipt_present(_listing(listing, "absent"), f == 6, stopped)
        return reading, ""
    except Exception:
        return None, "a rule listing could not be read"


def apply_firewall_rules(ips, wan, backend, dry_run, force, backup, routed=False) -> dict:
    summary = {"added": 0, "existing": 0, "failed": 0, "repaired": False, "refused": None,
               "failed_steps": [], "warnings": [], "per_target": {}, "persist": None}
    if backend not in ("nftables", "iptables"):
        raise ValueError("No supported firewall backend found (need nft or iptables).")
    if not dry_run and not is_root():
        raise NeedsRoot("fix needs root on the gateway (run it with sudo).")

    validate_wan_interface(wan)
    ips = list(dict.fromkeys(normalise_fix_target(ip) for ip in ips))

    non_local = [ip for ip in ips if not is_local_address(ip)]
    if non_local and not routed:
        sample = ", ".join(non_local[:5]) + (" ..." if len(non_local) > 5 else "")
        raise ValueError(
            f"fix targets must be the controller's INTERNAL address. These look public: {sample}. "
            f"On a gateway, DNAT rewrites a port-forwarded address before FORWARD, so the rule would "
            f"never match. Pass the LAN address (or use `fix --all <lan>/24`). If the controller really has "
            f"a routed public address with no port-forward, pass --routed."
        )
    if non_local and routed:
        logger.warning(f"warning: {plural(len(non_local), 'routed public target')} accepted because of --routed. "
                       f"All other safety checks stay on.")

    own, own_known = host_addresses()
    mine = [ip for ip in ips if ipaddress.ip_address(ip) in own]
    if mine:
        raise ValueError(f"fix target {', '.join(mine)} is an address of this host itself. These rules sit in the "
                         f"forwarding path and never see traffic for the host, so nothing would be blocked. "
                         f"Pass the controller's own address.")

    gateways, gateways_known = default_gateways()
    if not own_known:
        logger.warning("warning: this host's own addresses could not be read, so the check that a target is "
                       "not the gateway itself could not run.")
    if not gateways_known:
        logger.warning("warning: the default routes could not be read, so the gateway check could not run fully. "
                       "Check the targets yourself.")
    hit = [ip for ip in ips if ipaddress.ip_address(ip) in gateways]
    if hit:
        if not force:
            raise ValueError(f"{', '.join(hit)} {'is a default gateway' if len(hit) == 1 else 'are default gateways'} "
                             f"of this host; refusing to block {'it' if len(hit) == 1 else 'them'}. "
                             f"Add --force only if you mean it.")
        logger.warning(f"warning: blocking {', '.join(hit)} although "
                       f"{'it is a default gateway' if len(hit) == 1 else 'they are default gateways'} (--force).")

    if dry_run:
        for v6 in (False, True):
            if any((":" in ip) == v6 for ip in ips) and host_forwards(v6) is False:
                fam = "IPv6" if v6 else "IPv4"
                summary["warnings"].append(f"{fam} forwarding is off on this host, so these rules cannot apply here: "
                                           f"they act only on the router or gateway the controllers' traffic passes through.")

    if not dry_run and backup:
        backup_existing_rules(backend)

    def unit_of(ip):
        return "nft" if backend == "nftables" else ipaddress.ip_address(ip).version

    def add_cmd(ip):
        if backend == "nftables":
            return ["nft", "add", "rule"] + NFT_TABLE + [NFT_CHAIN] + nft_rule_args(ip, wan)
        return [_IPT_TOOLS[unit_of(ip)][0], "-I", "FORWARD"] + ipt_rule_args(ip, wan) + IPT_WAIT

    summary["failed_steps"] = remove_legacy_input_rules(backend, dry_run)
    if summary["failed_steps"]:
        summary["failed"] = len(ips)
        summary["per_target"] = {ip: ("failed", "an earlier step failed") for ip in ips}
        return summary

    if dry_run:
        if backend == "nftables":
            _run(["nft", "add", "table"] + NFT_TABLE, True)
            _run(_NFT_ADD_CHAIN, True)
        for ip in ips:
            _run(add_cmd(ip), True)
        summary["added"] = len(ips)
        summary["per_target"] = {ip: ("would_add", "") for ip in ips}
        return summary

    families = sorted({ipaddress.ip_address(ip).version for ip in ips})
    snap = read_rule_snapshot(ips, time.monotonic() + RULE_DEADLINE)
    reading, why = fix_reading(snap, backend, families)
    if reading is None:
        summary.update(failed=len(ips), refused=f"could not read the current rules ({why}); no forward rule was changed")
        return summary

    plan = {}
    for unit, (state, pairs, odd_addresses, odd_other) in reading.items():
        mine = {(ip, wan) for ip in ips if unit_of(ip) == unit}
        if backend == "iptables" and state == "unhooked":
            tool = _IPT_TOOLS[unit][0]
            summary.update(failed=len(ips), refused=(
                f"the {tool} FORWARD chain is not active (its filter table is stopped, or FORWARD is not the built-in "
                f"chain), so a rule there would never run; no forward rule was changed. Check the iptables setup, or use "
                f"--backend nftables"))
            return summary
        whys = [_REPAIR_WHY[state]] if state in _REPAIR_WHY else []
        if odd_addresses or odd_other:
            whys.append(_ODD_WHY)
        repair = force or bool(whys)
        if repair and odd_addresses:
            summary.update(failed=len(ips), refused=(
                f"a rule for {_some(sorted(odd_addresses, key=_name_order))} in our table or "
                f"tagged block is not our drop rule; no forward rule was changed. Way out: {_WAY_OUT}"))
            return summary
        if repair and not all(_rewritable(p) for p in pairs):
            odd_names = sorted({ip for ip, w in pairs if not _rewritable((ip, w))}, key=lambda a: _pair_order((a, "")))
            summary.update(failed=len(ips), refused=(
                f"a rule for {_some(odd_names)} names an interface fix cannot write back; no forward rule was changed. "
                f"Way out: {_WAY_OUT}"))
            return summary
        plan[unit] = (state, pairs, odd_other, mine, repair, "; ".join(whys) or "--force")

    mine_all = {(ip, wan) for ip in ips}
    outcome = {}
    failed_why = {}
    kept = {}
    wrote = False

    def fail(ip, reason):
        failed_why.setdefault(reason, []).append(ip)

    for unit, (state, pairs, odd_other, mine, repair, why_text) in plan.items():
        targets = [ip for ip in ips if unit_of(ip) == unit]
        if repair:
            full = sorted(pairs | mine, key=_pair_order)
            if backend == "nftables":
                if not _run(["nft", "-f", "-"], False, stdin_text=nft_rebuild_script(full)):
                    summary["failed_steps"].append("the rebuild of our nftables table failed or timed out "
                                                   "(nft -f -); run fix again")
                    for ip in targets:
                        fail(ip, "not added (the rebuild failed)")
                    continue
                if odd_other:
                    summary["warnings"].append(f"the rebuild removed {plural(odd_other, 'rule')} in our table that "
                                               f"named no address and {'was' if odd_other == 1 else 'were'} not ours")
            else:
                tool = _IPT_TOOLS[unit][0]
                for line in _listing(snap["ipt"][unit], "absent"):
                    args = _split(line)
                    if args and args[:2] == ["-A", "FORWARD"] and _ipt_tagged(args):
                        cmd = [tool, "-D"] + args[1:] + IPT_WAIT
                        if not _run(cmd, False):
                            summary["failed_steps"].append(f"removing an old tagged rule failed ({' '.join(cmd)}); "
                                                           f"the rules were inserted anyway. Way out: {_WAY_OUT}")
                for pair in reversed(full):
                    if _run([tool, "-I", "FORWARD"] + ipt_rule_args(*pair) + IPT_WAIT, False):
                        wrote = True
                    elif pair in mine:
                        fail(pair[0], "inserting the rule failed")
                    else:
                        summary["failed_steps"].append(f"re-inserting the kept rule for {pair[0]} failed")
                summary["warnings"].append("the rules were absent for a moment during the repair (iptables has no "
                                           "transaction)")
                if odd_other:
                    summary["warnings"].append(f"the repair removed {plural(odd_other, 'tagged rule')} that named no "
                                               f"address and {'was' if odd_other == 1 else 'were'} not ours")
            wrote = summary["repaired"] = True
            summary["warnings"].append(f"our rules were rebuilt ({why_text}): {plural(len(full), 'rule')}, "
                                       f"{len(pairs - mine)} kept from earlier runs")
            kept[unit] = pairs - mine
            not_inserted = {ip for bad in failed_why.values() for ip in bad}
            for ip in targets:
                if ip not in not_inserted:
                    outcome[ip] = "added"
            continue
        to_add = [ip for ip in targets if (ip, wan) not in pairs]
        for ip in targets:
            if (ip, wan) in pairs:
                outcome[ip] = "existing"
        if backend == "nftables" and to_add:
            for cmd, what in ((["nft", "add", "table"] + NFT_TABLE, "table"), (_NFT_ADD_CHAIN, "chain")):
                if not _run(cmd, False):
                    summary["failed_steps"].append(f"adding our nftables {what} failed ({' '.join(cmd)}); no rule "
                                                   f"was added")
                    for ip in to_add:
                        fail(ip, "not added (the table or chain could not be added)")
                    to_add = []
                    break
        for ip in to_add:
            if _run(add_cmd(ip), False):
                outcome[ip] = "added"
                wrote = True
            else:
                fail(ip, "adding the rule failed")

    expected = {}
    for ip in outcome:
        expected.setdefault(unit_of(ip), set()).add((ip, wan))
    for unit, pairs in kept.items():
        expected.setdefault(unit, set()).update(pairs)
    if expected:
        back = read_rule_snapshot(ips, time.monotonic() + RULE_DEADLINE)
        reading2, why2 = fix_reading(back, backend, sorted(u for u in expected if u != "nft") or families)
        for unit, pairs in expected.items():
            if reading2 is None:
                lost, reason = set(pairs), f"could not read back ({why2})"
            else:
                state2, pairs2, odd_a2, odd_o2 = reading2[unit]
                lost, reason = {p for p in pairs if p not in pairs2}, "not found when read back"
                if state2 not in ("ok", "absent") or odd_a2 or odd_o2:
                    lost, reason = set(pairs), _readback_why(state2)
            for pair in sorted(lost, key=_pair_order):
                if pair in mine_all and pair[0] in outcome:
                    del outcome[pair[0]]
                    fail(pair[0], reason)
                else:
                    summary["failed_steps"].append(f"{pair[0]} (a rule kept from an earlier run): {reason}")
        good = sorted(outcome, key=lambda a: _pair_order((a, "")))
        if good and reading2 is not None:
            got = verify_rules(back, good, wan)
            unverified = {ip: got.get(ip, (RULE_NOT_CHECKED, "tool_failed"))[1] for ip in good
                          if got.get(ip, (RULE_NOT_CHECKED, "tool_failed"))[0] != RULE_PRESENT}
            summary["unverified"] = unverified
            reasons = dict.fromkeys(unverified.values())
            for reason in reasons:
                summary["warnings"].append(f"{RULE_REASON_TEXT.get(reason, reason)}; scan will report unverified "
                                           f"until that changes")
            for note in snapshot_notes(back, good, False):
                summary["warnings"].append(f"rule check: {note}")

    for reason, bad in failed_why.items():
        summary["failed_steps"].append(f"{reason}: {_some(sorted(bad, key=lambda a: _pair_order((a, ''))))}")
    summary["added"] = sum(1 for how in outcome.values() if how == "added")
    summary["existing"] = sum(1 for how in outcome.values() if how == "existing")
    summary["failed"] = len(ips) - summary["added"] - summary["existing"]
    why_of = {ip: reason for reason, bad in failed_why.items() for ip in bad}
    checked = summary.get("unverified") or {}
    summary["per_target"] = {ip: (outcome[ip], checked.get(ip, "")) if ip in outcome
                             else ("failed", why_of.get(ip, "not read back")) for ip in ips}
    if wrote:
        summary["persist"] = save_applied_rules(backend)
    return summary


def _shodan_search(api_key: str, query: str) -> "dict | None":
    url = f"https://api.shodan.io/shodan/host/search?key={urllib.parse.quote(api_key)}&query={urllib.parse.quote(query)}"
    logger.info("Querying Shodan API...")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"danfoss-shield/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read(SHODAN_MAX_BYTES + 1)
        if len(raw) > SHODAN_MAX_BYTES:
            logger.error(f"error: Shodan API answer is larger than {SHODAN_MAX_BYTES // (1024 * 1024)} MB; refusing to parse it.")
            return None
        data = json.loads(raw.decode("utf-8"))
    except Exception as e:
        logger.error(f"error: Shodan API query failed: {type(e).__name__}")
        return None
    if not isinstance(data, dict) or data.get("error") or not isinstance(data.get("matches"), list):
        logger.error("error: Shodan API did not return a valid result set (treating as failure).")
        return None
    return data


def _shodan_matches(data: dict) -> "list[dict]":
    results = []
    for m in data["matches"]:
        if not isinstance(m, dict):
            continue
        banner = m.get("data", "")
        banner_bytes = banner.encode('latin1', errors='replace') if isinstance(banner, str) else b""
        ctype = identify_controller(banner_bytes)[0] or "Unknown"
        port = m.get("port")
        results.append({"ip": clean_text(str(m.get("ip_str", "")), 64),
                        "port": port if isinstance(port, int) and not isinstance(port, bool) else None,
                        "controller": ctype,
                        "org": clean_text(str(m.get("org") or "Unknown"))})
    return results


def shodan_scope_net(net_text: str, authorized: bool):
    try:
        net = ipaddress.ip_network(str(net_text).strip(), strict=False)
    except ValueError:
        raise ValueError(f"--net {net_text!r} is not a valid network. Give your own public range in CIDR form, "
                         f"such as a /28 or /29.")
    if net.num_addresses > MAX_SCAN_HOSTS:
        raise ValueError(f"--net {net} has {net.num_addresses} addresses, over the cap of {MAX_SCAN_HOSTS}. Narrow the range.")
    if (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast
            or net.is_reserved or net.is_unspecified):
        raise ValueError(f"--net {net} is not a public range. Shodan only indexes public addresses; "
                         f"pass the public range you own, or use `scan` for an internal network.")
    if not authorized:
        raise ValueError(f"--net {net} is a public range. Looking up systems you do not own or administer is not "
                         f"what this tool is for. If the range is yours, re-run with --authorized.")
    return net


def _net_query(net) -> str:
    return f"net:{net} port:{','.join(str(p) for p in PORTS)}"


def shodan_scope_query(net_text: str, authorized: bool) -> str:
    return _net_query(shodan_scope_net(net_text, authorized))


def shodan_lookup(api_key: str, net_text: str, authorized: bool) -> "tuple[list[dict] | None, bool, bool, int]":
    net = shodan_scope_net(net_text, authorized)
    data = _shodan_search(api_key, _net_query(net))
    if data is None:
        return None, False, False, 0
    results = []
    outside = 0
    for r in _shodan_matches(data):
        try:
            inside = ipaddress.ip_address(r["ip"]) in net
        except ValueError:
            inside = False
        if inside:
            results.append(r)
        else:
            outside += 1
    total = data.get("total")
    truncated = isinstance(total, int) and not isinstance(total, bool) and total > len(data["matches"])
    return results, True, truncated, outside


def _exec_start(subnet: str, scans_dir: Path, python=None, script=None) -> "list[str]":
    out = scans_dir / "scan-latest.json"
    return [str(python or sys.executable), str(script or os.path.abspath(sys.argv[0])), "--quiet", "scan", subnet,
            "--silent-ok", "--output", str(out)]


def systemd_exec_line(argv: "list[str]") -> str:
    return " ".join(shlex.quote(a) for a in argv).replace("%", "%%").replace("$", "$$")


SYSTEM_UNIT_DIR = Path("/etc/systemd/system")


def unit_dir(root: bool) -> Path:
    return SYSTEM_UNIT_DIR if root else Path.home() / ".config" / "systemd" / "user"


def install_systemd_timer(scan_subnet: str):
    try:
        if any(ch in scan_subnet for ch in "%") or any(ch.isspace() or not ch.isprintable() for ch in scan_subnet):
            raise ValueError("zone, whitespace or control character")
        scan_subnet = str(ipaddress.ip_network(scan_subnet, strict=False))
    except ValueError:
        logger.error(f"error: config subnet '{clean_text(scan_subnet)}' is not a valid network; refusing to write the unit.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")

    root = is_root()
    if not (_is_linux() and root):
        where = "as root" if _is_linux() else "on Linux (it is a systemd unit), as root"
        logger.error(f"error: the timer must be installed {where} on the gateway: its scan checks the drop rule, "
                     f"which needs root there, so any other install would fail whenever a controller is found. "
                     f"Run it as root on the gateway, for example: sudo python3 danfoss_shield.py --install-timer. "
                     f"A user timer from an older version keeps running; remove it as that user: "
                     f"systemctl --user disable --now danfoss-shield.timer. The timer was not installed.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")
    v6 = ipaddress.ip_network(scan_subnet).version == 6
    forwards = host_forwards(v6)
    if forwards is not True:
        fam = "IPv6" if v6 else "IPv4"
        state = "is off" if forwards is False else "could not be read"
        logger.warning(f"warning: {fam} forwarding {state} on this host, so the rule check cannot report a rule "
                       f"present here and the timer's scan fails (exit 4) whenever it finds a controller. Install the "
                       f"timer on the gateway that forwards the controllers' traffic.")
    target_dir = unit_dir(root)
    scans_dir = data_dir() / "scans"
    try:
        python = root_only_path(sys.executable)
        script = root_only_path(os.path.abspath(sys.argv[0]))
    except (ValueError, OSError) as e:
        logger.error(f"error: {e}. The timer would run it as root every 6 hours, so it was not installed. Put the "
                     f"tool in a root-owned folder only root can write (for example /usr/local/lib/danfoss-shield) "
                     f"and use the system Python.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")
    try:
        check_root_dir(target_dir)
        scans_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        logger.error(f"error: could not create the unit or scan directory ({e}); the timer was not installed.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")

    argv = _exec_start(scan_subnet, scans_dir, python, script)

    ok, err = _parse_check(argv[2:])
    if not ok:
        logger.error(f"error: generated scan command does not parse ({err}); not writing the timer.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")

    exec_start = systemd_exec_line(argv)
    service_content = ("[Unit]\n"
                       "Description=danfoss-shield periodic refrigeration controller scan\n"
                       "After=network.target\n\n"
                       "[Service]\n"
                       "Type=oneshot\n"
                       f"ExecStart={exec_start}\n")
    timer_content = ("[Unit]\n"
                     "Description=Run danfoss-shield every 6 hours\n\n"
                     "[Timer]\n"
                     "Persistent=true\n"
                     "OnBootSec=5min\n"
                     "OnUnitActiveSec=6h\n\n"
                     "[Install]\n"
                     "WantedBy=timers.target\n")
    try:
        _safe_write_text(target_dir / "danfoss-shield.service", service_content)
        _safe_write_text(target_dir / "danfoss-shield.timer", timer_content)
    except OSError as e:
        logger.error(f"error: could not write the systemd units to {target_dir} ({e}); the timer was not installed.")
        finish(EXIT_ERROR, "setup failed; the timer was not installed")
    logger.info(f"Installed systemd units to {target_dir}")
    logger.info("    systemctl daemon-reload && systemctl enable --now danfoss-shield.timer")
    logger.info("Note: the timer's scan exits 4 and the unit fails whenever a found controller has no verified drop "
                "rule (for example after a reboot or a firewall reload removed it). A user timer from an older version "
                "keeps running: remove it as that user with systemctl --user disable --now danfoss-shield.timer.")


def install_suricata_rules() -> bool:
    rule_dir = Path("/etc/suricata/rules")
    if not is_root():
        logger.warning("warning: not running as root; writing Suricata rules to the data directory instead of /etc/suricata/rules.")
        rule_dir = data_dir() / "rules"
    rule_file = rule_dir / SURICATA_RULE_FILE
    rule_content = ('# danfoss-shield detection rules: requests to the controller auth endpoints (plain HTTP only)\n'
                    'alert tcp any any -> any [80,443,8080,8443,3080,3443] (msg:"DANFOSS-SHIELD Danfoss StoreView auth endpoint request"; content:"/xml.cgi?action=getauth"; fast_pattern; sid:9900001; rev:2;)\n'
                    'alert tcp any any -> any [80,443,8080,8443,3080,3443] (msg:"DANFOSS-SHIELD Dixell XWEB command endpoint request"; content:"/cgi-bin/dixell.cgi"; fast_pattern; sid:9900002; rev:2;)\n')
    try:
        rule_dir.mkdir(parents=True, exist_ok=True)
        _safe_write_text(rule_file, rule_content)
    except OSError as e:
        logger.error(f"error: failed to write Suricata rules to {rule_file}: {e}")
        return False
    logger.info(f"Suricata detection rules written to {rule_file}")
    if is_root():
        try:
            rc = _proc(["systemctl", "reload", "suricata"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        except OSError as e:
            logger.warning(f"warning: could not ask Suricata to reload ({type(e).__name__}).")
        else:
            if rc == 0:
                logger.info("Asked Suricata to reload (systemctl reload suricata).")
            else:
                logger.warning(f"warning: systemctl reload suricata returned {rc}.")
    logger.warning(f"warning: the rules are written but NOT confirmed loaded. Suricata only loads files listed under "
                   f"rule-files in suricata.yaml: add '{rule_file.name}' there and check with `suricata -T`. "
                   f"They match plain HTTP only (not TLS traffic) and also alert on this tool's own scans.")
    return True


def remove_suricata_rules() -> bool:
    ok = True
    for path in [Path("/etc/suricata/rules") / SURICATA_RULE_FILE, data_dir() / "rules" / SURICATA_RULE_FILE]:
        try:
            if path.exists():
                path.unlink()
                logger.info(f"Removed Suricata rule file: {path}")
        except OSError as e:
            logger.error(f"error: could not remove Suricata rule file {path}: {e}")
            ok = False
    return ok


def csv_safe(value):
    if not isinstance(value, str):
        return value
    if value and value[0] in ('=', '+', '-', '@', '\t', '\r', '\n'):
        return "'" + value
    return value


def export_results(results, output_path: str, report: "dict | None" = None):
    path = Path(output_path)
    if path.suffix == ".json":
        if report is None:
            raise ValueError("a .json export needs the report document")
        text = report_json(report)
    elif path.suffix == ".csv":
        keys = list(dict.fromkeys(k for r in results for k in r)) or ["ip", "port", "controller", "auth", "timestamp"]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=keys)
        writer.writeheader()
        for r in results:
            writer.writerow({k: csv_safe(r.get(k)) for k in keys})
        text = buf.getvalue()
    else:
        lines = [f"{csv_safe(r['ip'])}:{r.get('port')} | {csv_safe(r.get('controller', 'Unknown'))} | auth: {csv_safe(r.get('auth', '?'))}"
                 + (f" | rule: {csv_safe(r['rule'])}" + (f" ({csv_safe(r['rule_reason'])})" if r.get("rule_reason") else "")
                    if r.get("rule") else "") for r in results]
        text = "\n".join(lines)
    if is_root():
        dfd = open_private_dir(path.parent)
        try:
            refuse_special_output(path.name, output_path, dir_fd=dfd)
            _safe_write_text(path, text, dir_fd=dfd)
        finally:
            os.close(dfd)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        refuse_special_output(str(path), output_path)
        _safe_write_text(path, text)
    logger.info(f"Results exported to {output_path}")


class ShieldParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, wrap_text(f"error: {message}") + "\n")


PARSER_KW = {"color": False} if sys.version_info >= (3, 14) else {}


def build_parser(cfg) -> argparse.ArgumentParser:
    parser = ShieldParser(**PARSER_KW,
        description=(f"danfoss-shield {VERSION}\n"
                     "Find Danfoss StoreView and Dixell/Copeland XWEB refrigeration controllers\n"
                     "on networks you own, and block new WAN connections to them on your gateway."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
        epilog=("examples:\n"
                "  python3 danfoss_shield.py scan 192.168.1.0/24\n"
                "  sudo python3 danfoss_shield.py fix --all 192.168.1.0/24 --wan eth0 --dry-run\n"
                "  sudo python3 danfoss_shield.py fix --rollback\n"
                "\n"
                "exit codes:\n"
                "  0  nothing open as far as it could tell; every controller found has a\n"
                "     drop rule verified present (not with --no-rule-check; not a safety\n"
                "     statement)\n"
                "  1  error, refusal, unfinished scan, unknown auth state or failed rule\n"
                "  2  open auth endpoint found (scan, check)\n"
                "  3  root missing where needed, or Python older than 3.9\n"
                "  4  a controller's drop rule is not verified present (scan, check); fix:\n"
                "     a rule is in place but does not pass the rule check yet\n"
                "  An open endpoint (2) outranks 4, and 4 outranks 1.\n"
                "\n"
                "Run fix on the gateway, against the controller's internal address.\n"
                "Only scan networks you own or are authorized to test."))
    parser.add_argument("--version", action="version", version=f"danfoss-shield {VERSION}",
                        help="Show the version and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show debug messages")
    parser.add_argument("-q", "--quiet", action="store_true", help="Show only warnings, errors and the summary")
    parser.add_argument("--no-color", action="store_true", help="Turn off colored output")
    parser.add_argument("--backend", choices=["auto", "nftables", "iptables"], default="auto",
                        help="Firewall backend for fix (default: auto)")
    setup = parser.add_argument_group("setup (each runs alone, without a command)")
    setup.add_argument("--install-timer", action="store_true",
                       help="Install a systemd timer that scans the configured subnet every 6 hours (needs root on "
                            "Linux)")
    setup.add_argument("--install-suricata", action="store_true",
                       help="Write Suricata rules that alert on requests to the controllers' auth endpoints")
    setup.add_argument("--remove-suricata", action="store_true", help="Remove those Suricata rules")

    sub = parser.add_subparsers(dest="cmd", title="commands")

    subnet = str(cfg["subnet"]).replace("%", "%%")
    output_help = "Write the report to FILE: .json or .csv by the extension, plain text otherwise"
    authorized_help = "Confirm you own or are authorized to test the public addresses given"
    silent_help = "Do not fail the run for addresses that never answered (a run where none answered still fails)"
    json_help = "Print the report as JSON on stdout; messages and the summary go to stderr"
    no_rule_check_help = ("Do not check this host's firewall for a drop rule per found controller; exit 0 then does "
                          "not mean a rule is present")
    timeout_type = bounded_number(float, TIMEOUT_RANGE)
    timeout_help = "Seconds to wait on each connection (default %(default)s)"

    p_scan = sub.add_parser("scan", help="Scan a range you own for controllers", allow_abbrev=False)
    p_scan.add_argument("targets", nargs="*", default=[cfg["subnet"]],
                        help=f"Addresses, CIDR ranges or host names (default: the configured subnet, {subnet})")
    p_scan.add_argument("-w", "--workers", type=bounded_number(int, WORKERS_RANGE), default=int(cfg["workers"]),
                        metavar="N", help="Hosts probed in parallel, 1-256 (default %(default)s)")
    p_scan.add_argument("--timeout", type=timeout_type, default=float(cfg["timeout"]), metavar="SECONDS",
                        help=timeout_help)
    p_scan.add_argument("--rate-limit", type=bounded_number(float, RATE_RANGE), default=float(cfg["rate_limit"]),
                        metavar="N", help="Requests per second across all workers, 0 = no limit (default %(default)s)")
    p_scan.add_argument("--authorized", action="store_true", help=authorized_help)
    p_scan.add_argument("--silent-ok", action="store_true", help=silent_help)
    p_scan.add_argument("--no-rule-check", action="store_true", help=no_rule_check_help)
    p_scan.add_argument("-o", "--output", metavar="FILE", help=output_help)
    p_scan.add_argument("--json", action="store_true", help=json_help)

    p_check = sub.add_parser("check", help="Check addresses or host names you own", allow_abbrev=False)
    p_check.add_argument("targets", nargs="+", help="Addresses or host names")
    p_check.add_argument("--timeout", type=timeout_type, default=float(cfg["timeout"]), metavar="SECONDS",
                         help=timeout_help)
    p_check.add_argument("--authorized", action="store_true", help=authorized_help)
    p_check.add_argument("--silent-ok", action="store_true", help=silent_help)
    p_check.add_argument("--no-rule-check", action="store_true", help=no_rule_check_help)
    p_check.add_argument("-o", "--output", metavar="FILE", help=output_help)
    p_check.add_argument("--json", action="store_true", help=json_help)

    p_fix = sub.add_parser("fix", help="Block new WAN connections to controllers (run it on the gateway)",
                           allow_abbrev=False)
    p_fix.add_argument("targets", nargs="*", help="Controllers' internal addresses, or the range to scan with --all")
    g_tgt = p_fix.add_argument_group("targets")
    g_tgt.add_argument("--all", action="store_true", help="Scan the targets and block every controller found")
    g_tgt.add_argument("--silent-ok", action="store_true", help="With --all: d" + silent_help[1:])
    g_tgt.add_argument("--authorized", action="store_true", help=authorized_help)
    g_tgt.add_argument("--routed", action="store_true",
                       help="Accept a controller's routed public address (no port-forward in front of it); "
                            "needs --authorized")
    g_what = p_fix.add_argument_group("what to block")
    g_what.add_argument("--wan", default=None, metavar="IFACE",
                        help="WAN interface (default: the config value; auto-detected only when exactly one "
                             "default-route interface exists)")
    g_safe = p_fix.add_argument_group("before it changes anything")
    g_safe.add_argument("--dry-run", action="store_true", help="Print the rules without applying them")
    g_safe.add_argument("--backup", action="store_true", default=True,
                        help="Back up the current rules before applying (default)")
    g_safe.add_argument("--no-backup", action="store_false", dest="backup", help="Skip the backup")
    g_undo = p_fix.add_argument_group("repair and undo")
    g_undo.add_argument("--force", action="store_true",
                        help="Rebuild our rules as one set (never a duplicate), and allow a target that is a default "
                             "gateway of this host")
    g_undo.add_argument("--rollback", action="store_true", help="Remove all live danfoss-shield rules (both backends)")

    p_shod = sub.add_parser("shodan", help="Look up your own public range in Shodan (no probing, no blocking)",
                            allow_abbrev=False)
    p_shod.add_argument("--api-key", default=os.environ.get("SHODAN_API_KEY"), metavar="KEY",
                        help="Shodan API key (prefer the SHODAN_API_KEY environment variable; a flag also lands "
                             "in shell history)")
    p_shod.add_argument("--net", required=True, metavar="CIDR",
                        help="Your own public range in CIDR form; the lookup is limited to it")
    p_shod.add_argument("--authorized", action="store_true", help="Confirm you own or administer the range in --net")
    p_shod.add_argument("-o", "--output", metavar="FILE", help=output_help)
    for p in (parser, p_scan, p_check, p_fix, p_shod):
        p._optionals.title = "options"
        p._positionals.title = "arguments"
        for action in p._actions:
            if isinstance(action, argparse._HelpAction):
                action.help = "Show this help and exit"
    return p_scan, p_check, p_fix, p_shod, parser


_PARSE_CHECK_PARSER = None
_stdout_report = None


def _parse_check(args) -> "tuple[bool, str]":
    global _PARSE_CHECK_PARSER
    if _PARSE_CHECK_PARSER is None:
        _PARSE_CHECK_PARSER = build_parser(load_config())[-1]
    try:
        import io, contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            _PARSE_CHECK_PARSER.parse_args(args)
        return True, ""
    except SystemExit:
        return False, err.getvalue().strip()


def _report_error(message: str):
    if logger.handlers:
        logger.error(message)
    else:
        sys.stderr.write(message + "\n")


def _run_dispatch(args, cfg, parser) -> int:
    try:
        _dispatch(args, cfg, parser)
    except SystemExit as e:
        if e.code is None:
            return EXIT_OK
        return e.code if isinstance(e.code, int) else EXIT_ERROR
    return EXIT_OK


def main():
    global _stdout_report
    check_dependencies()
    cfg = load_config()
    _, _, _, _, parser = build_parser(cfg)
    raw = sys.argv[1:]
    if "--json" in raw and any(flag in raw for flag in ("--install-timer", "--install-suricata", "--remove-suricata")):
        parser.error("--json cannot be combined with --install-timer, --install-suricata or --remove-suricata")
    args = parser.parse_args()
    json_mode = bool(getattr(args, "json", False))
    if json_mode and (args.install_timer or args.install_suricata or args.remove_suricata):
        parser.error("--json cannot be combined with --install-timer, --install-suricata or --remove-suricata")
    _stdout_report = None
    started = utc_now()
    code, error_kind = EXIT_ERROR, "unexpected"
    err_words = None
    lost_doc = False
    _FINAL.update(code=None, words=None)
    try:
        code, error_kind = _run_dispatch(args, cfg, parser), None
    except KeyboardInterrupt:
        stop_scan.set()
        message = "error: interrupted."
        if getattr(args, "cmd", None) == "fix" and not getattr(args, "dry_run", False):
            message += (" If rules were being applied or removed, the firewall may be in a partial state: "
                        "run `fix --rollback --dry-run` to list what a rollback would remove and `fix --rollback` to remove it.")
        _report_error(message)
        code, error_kind, err_words = EXIT_ERROR, "interrupted", "interrupted"
    except NeedsRoot as e:
        _report_error(f"error: {e}")
        code, error_kind, err_words = EXIT_MISSING_DEPS, None, "root missing where needed"
    except ValueError as e:
        _report_error(f"error: {e}")
        code, error_kind, err_words = EXIT_ERROR, "refused", "refused"
    except RuntimeError as e:
        _report_error(f"error: {e}")
        code, error_kind, err_words = EXIT_ERROR, "failed", "error"
    except OSError as e:
        _report_error(f"error: {e}")
        code, error_kind, err_words = EXIT_ERROR, "os_error", "error"
    finally:
        if json_mode and code != EXIT_MISSING_DEPS:
            if _stdout_report is not None and error_kind is None:
                written = emit_json(_stdout_report)
            else:
                if code == EXIT_OK:
                    code = EXIT_ERROR
                written = emit_json(error_report(getattr(args, "cmd", None), started, code, error_kind or "unexpected"))
            if not written:
                _report_error("error: could not write the JSON document to stdout.")
                code = max(code, EXIT_ERROR)
                lost_doc = True
    err_words = final_words(code, err_words, lost_doc)
    if err_words:
        try:
            out = sys.stderr if json_mode else sys.stdout
            out.write("\n" + exit_line(code, err_words) + "\n")
            out.flush()
        except (OSError, ValueError):
            pass
    sys.exit(code)


AUTH_RANK = {AUTH_OPEN: 0, AUTH_UNKNOWN: 1, AUTH_CLOSED: 2}
RULE_RANK = {RULE_NOT_PRESENT: 0, RULE_NOT_CHECKED: 1, RULE_PRESENT: 2}
AUTH_LEGEND = {AUTH_OPEN: "answered without a login (likely vulnerable)",
               AUTH_UNKNOWN: "the auth state could not be told; treat it as unknown"}
NEXT_ROOT_REASONS = ("not_root", "not_linux")


_FINAL = {"code": None, "words": None}


def finish(code: int, words: str) -> None:
    _FINAL.update(code=code, words=words)
    sys.exit(code)


def final_words(code: int, err_words: "str | None", lost_doc: bool) -> "str | None":
    base = err_words or (_FINAL["words"] if _FINAL["code"] == code else None)
    if lost_doc:
        return (base + "; " if base else "") + "the JSON document could not be written"
    if base is None and _FINAL["code"] is not None:
        return "error"
    return base


def run_header(cmd_text: str) -> str:
    if len(cmd_text) > 52:
        cmd_text = cmd_text[:49] + "..."
    return paint(f"-- danfoss-shield {VERSION} -- {cmd_text} --", "bold")


def _auth_cell(auth: str) -> str:
    if auth == AUTH_OPEN:
        return chip("OPEN", "chip_red")
    if auth == AUTH_UNKNOWN:
        return chip("UNKNOWN", "chip_magenta")
    return "closed"


def _rule_cell(r: dict, rule_on: bool) -> str:
    if not rule_on:
        return paint("off", "dim")
    if r.get("rule") == RULE_PRESENT:
        return "present"
    if r.get("rule") == RULE_NOT_PRESENT:
        return chip("NOT PRESENT", "chip_yellow") + " " + str(r.get("rule_reason") or "")
    return chip("NOT CHECKED", "chip_magenta") + " " + str(r.get("rule_reason") or "")


def ledger_order(results):
    return sorted(results, key=lambda r: (AUTH_RANK.get(r["auth"], 1), RULE_RANK.get(r.get("rule"), 1),
                                          _name_order(r["ip"]), r.get("port", 0)))


def scan_ledger_lines(results, meta, rule_on: bool, silent_ok: bool) -> "list[str]":
    out = []
    rows = ledger_order(results)
    if rows:
        cells = [[hostport(r["ip"], r["port"]), r["controller"], _auth_cell(r["auth"]), _rule_cell(r, rule_on)]
                 for r in rows[:TABLE_ROW_MAX]]
        out.append("")
        out.extend(table_lines(["ADDRESS", "CONTROLLER", "AUTH", "DROP RULE"], cells))
        if len(rows) > TABLE_ROW_MAX:
            out.append(f"... and {len(rows) - TABLE_ROW_MAX} more (the report file lists all: -o FILE)")
        keys = [(_auth_cell(a), text) for a, text in AUTH_LEGEND.items() if any(r["auth"] == a for r in rows)]
        reasons = dict.fromkeys(r["rule_reason"] for r in rows if rule_on and r.get("rule") != RULE_PRESENT
                                and r.get("rule_reason"))
        keys += [(paint(reason, "yellow"), RULE_REASON_TEXT.get(reason, reason)) for reason in reasons]
        if keys:
            width = max(visible_len(k) for k, _ in keys)
            out.append("")
            for k, text in keys:
                plain = "  " + ANSI_ESCAPE.sub("", k).ljust(width) + "  "
                lines = textwrap.wrap(plain + text, width=term_width(), subsequent_indent=" " * len(plain),
                                      break_long_words=False, break_on_hyphens=False)
                lines[0] = "  " + k + " " * (width - visible_len(k)) + "  " + lines[0][len(plain):]
                out.extend(lines)
    found_text = plural(len(results), "controller") + " found" if results else "no controller found"
    out.append("")
    out.append(f"{plural(meta['total'], 'address', 'addresses')} scanned, {found_text}")
    if meta["unresolved"]:
        out.append(f"  {plural(len(meta['unresolved']), 'target')} did not resolve: "
                   f"{', '.join(meta['unresolved'][:5])}")
    seen = []
    if meta.get("silent"):
        note = "not counted as a failure because of --silent-ok" if silent_ok and not nothing_answered(meta) \
            else "state unknown"
        seen.append(f"{plural(meta['silent'], 'address', 'addresses')} never answered on any port ({note})")
    if meta.get("probe_errors"):
        seen.append(f"{plural(meta['probe_errors'], 'address', 'addresses')} could not be probed (state unknown)")
    if meta.get("all_refused"):
        seen.append(f"{plural(meta['all_refused'], 'address', 'addresses')} refused every probed port (a filtered "
                    f"controller looks the same)")
    if seen:
        out.append(label_wrap("NOT SEEN", "chip_magenta", " " + "; ".join(seen)))
    if nothing_answered(meta):
        out.append(label_wrap("warning:", "yellow", " no address answered at all: wrong range, or no network? "
                              "This counts as incomplete even with --silent-ok."))
    if results and rule_on:
        if any(r.get("rule") in (RULE_PRESENT, RULE_NOT_PRESENT) for r in results):
            out.append(label_wrap("note:", "dim", " only the addresses found were checked; other IPv4 or IPv6 "
                                 "addresses of these controllers were not"))
        else:
            out.append(label_wrap("note:", "dim", " the rule check covers only the addresses found; other IPv4 or "
                                 "IPv6 addresses of these controllers are not checked"))
    return out


def scan_exit_words(status: str, results, rule_on: bool, also=()) -> str:
    found = [r for r in results if r.get("controller")]
    tail = "; also: " + ", ".join(also) if also else ""
    if status == STATUS_VULNERABLE:
        if rule_on and found and all(r.get("rule") == RULE_PRESENT for r in found):
            return "open auth endpoint; verified drop rules cover new WAN connections only" + tail
        return "open auth endpoint found" + tail
    if status == STATUS_UNVERIFIED:
        return "a controller's drop rule is not verified present" + tail
    if status == STATUS_INCOMPLETE:
        return "result unknown: " + (", ".join(also) if also else "scan unfinished or auth unknown")
    if status == STATUS_RULE_CHECK_OFF:
        return "nothing open seen; rule check off, so no drop rule was checked"
    if found:
        return "nothing open seen; each controller found has a verified drop rule"
    return "no controller found in the addresses that answered"


def scan_next_lines(status: str, results, wan_cfg) -> "list[str]":
    iface = wan_cfg or "IFACE"
    out = []

    def preview(rows):
        local = [r for r in rows if is_local_address(r["ip"])]
        if local:
            addrs = " ".join(dict.fromkeys(r["ip"] for r in local[:5]))
            out.append(("on the gateway, as root, preview the block:",
                        f"sudo python3 danfoss_shield.py fix {addrs} --wan {iface} --dry-run"))
        if len(local) < len(rows):
            out.append(("for a public address, block the controller on its gateway by its internal address (a "
                        "port-forward rewrites the public one before the rule sees it)", ""))
    if status == STATUS_VULNERABLE:
        unblocked = [r for r in ledger_order(results) if r["auth"] == AUTH_OPEN and r.get("rule") != RULE_PRESENT]
        if unblocked:
            preview(unblocked)
        out.append(("patch the controller; the block only buys time", ""))
    elif status == STATUS_UNVERIFIED:
        lacking = [r for r in ledger_order(results) if r.get("controller") and r.get("rule") != RULE_PRESENT]
        if any(r.get("rule_reason") in NEXT_ROOT_REASONS for r in lacking):
            out.append(("run the scan as root on the Linux gateway to check the drop rule", ""))
        missing = [r for r in lacking if r.get("rule") == RULE_NOT_PRESENT]
        if missing:
            preview(missing)
    lines = []
    for words, command in out:
        lines.append(paint("next:", "bold") + " " + words)
        if command:
            lines.append("  " + command)
    return lines


FIX_STATE_TEXT = {"would_add": "would be added", "added": "added and read back", "existing": "already in place"}


def fix_ledger_lines(ips, summary, dry_run: bool) -> "list[str]":
    per = summary.get("per_target") or {}
    rows = []
    for ip in sorted(ips, key=_name_order):
        bad = True
        if summary.get("refused"):
            cell = chip("REFUSED", "chip_red")
        else:
            state, why = per.get(ip, ("failed", "not read back"))
            if state == "failed":
                cell = chip("FAILED", "chip_red") + (" " + why if why else "")
            else:
                text = FIX_STATE_TEXT[state]
                cell = paint(text, "cyan") if state in ("would_add", "added") else text
                if why:
                    cell += "  " + chip("NOT VERIFIED", "chip_magenta") + " " + why
                bad = bool(why)
        rows.append((not bad, [ip, cell]))
    rows = [cells for _, cells in sorted(rows, key=lambda r: r[0])]
    out = [""] + table_lines(["TARGET", "DROP RULE"], rows[:TABLE_ROW_MAX])
    if len(rows) > TABLE_ROW_MAX:
        hidden = len(rows) - TABLE_ROW_MAX
        out.append(f"... and {hidden} more" + (f" ({summary['failed']} failed in all)" if summary["failed"] else ""))
    v6 = sum(1 for ip in ips if ":" in ip)
    out.append("")
    out.append(wrap_text(f"{plural(len(ips), 'target')} (IPv4 {len(ips) - v6}, IPv6 {v6}): {summary['added']} "
                         f"{'would be added' if dry_run else 'added and read back'}, {summary['existing']} already in "
                         f"place, {summary['failed']} failed" + (" (refused)" if summary.get("refused") else "")
                         + (f", {len(summary['unverified'])} not verified by the rule check"
                            if summary.get("unverified") else "")))
    return out


def fix_exit_words(dry_run: bool, failed, fix_partial: bool, refused, unverified=0) -> str:
    if refused:
        return "refused, no forward rule was changed"
    if unverified and not dry_run:
        also = [words for hit, words in ((failed, "a rule failed"), (fix_partial, "sweep unfinished")) if hit]
        return "rules in place and read back; the rule check does not pass yet" + ("; also: " + ", ".join(also) if also else "")
    if failed:
        return "a rule failed or was not read back; treat the result as unknown"
    if fix_partial:
        return "the sweep did not finish; some controllers may be left unblocked"
    if dry_run:
        return "dry run, nothing was changed"
    return "every target has its drop rule, read back"


def _dispatch(args, cfg, parser):
    global _stdout_report
    human = sys.stderr if getattr(args, "json", False) else sys.stdout
    setup_logging(args.verbose, args.quiet, args.no_color, stream=human)

    if args.install_timer:
        install_systemd_timer(cfg["subnet"])
        finish(EXIT_OK, "setup finished")
    if args.install_suricata or args.remove_suricata:
        ok = install_suricata_rules() if args.install_suricata else remove_suricata_rules()
        finish(EXIT_OK if ok else EXIT_ERROR, "setup finished" if ok else "setup failed")
    if not args.cmd:
        parser.print_help()
        sys.exit(EXIT_OK)
    if not args.quiet:
        what = args.cmd
        if args.cmd == "fix" and args.rollback:
            what = "fix --rollback"
        elif getattr(args, "targets", None):
            what += " " + " ".join(args.targets)
        elif args.cmd == "shodan":
            what += f" {args.net}"
        print(run_header(what), file=human)

    if args.cmd in ("scan", "check"):
        if args.output:
            check_output_path(args.output)
        rule_on = not args.no_rule_check
        if not rule_on:
            logger.warning("warning: rule check off (--no-rule-check): exit 0 does not mean a drop rule is present.")
        started = utc_now()
        if args.cmd == "scan":
            results, meta = scan_targets(args.targets, args.workers, args.timeout, args.rate_limit,
                                         MAX_SCAN_HOSTS, args.authorized)
        else:
            results, meta = scan_targets(args.targets, 10, args.timeout, 10.0, MAX_SCAN_HOSTS, args.authorized)
        finished = utc_now()
        rule_summary = apply_rule_check(results, rule_on, cfg.get("wan"))

        open_count = sum(1 for r in results if r["auth"] == AUTH_OPEN)
        unknown_count = sum(1 for r in results if r["auth"] == AUTH_UNKNOWN)
        closed_count = sum(1 for r in results if r["auth"] == AUTH_CLOSED)
        found = sum(1 for r in results if r.get("controller"))
        not_present = rule_summary["rule_not_present"] + rule_summary["rule_not_checked"]

        found_text = plural(len(results), "controller") + " found" if results else "no controller found"
        for line in scan_ledger_lines(results, meta, rule_on, args.silent_ok):
            print(line, file=human)

        rule_kw = {"rule_check": rule_on, "found": found, "not_present": not_present}
        file_code, file_status = scan_exit_code(meta, args.silent_ok, open_count, unknown_count, False, **rule_kw)
        summary = dict(scan_summary(meta, args.silent_ok), **rule_summary,
                       incomplete=bool(unknown_count or scan_incomplete(meta, args.silent_ok)))
        report = build_report(args.cmd, results, started, finished, file_code, file_status, summary)
        export_failed = False
        if args.output:
            try:
                export_results(results, args.output, report)
            except (ValueError, OSError) as e:
                _report_error(f"error: could not write {args.output}: {e}")
                export_failed = True

        code, status = scan_exit_code(meta, args.silent_ok, open_count, unknown_count, export_failed, **rule_kw)
        file_log(f"summary: {plural(meta['total'], 'address', 'addresses')} scanned, {found_text}; auth open "
                 f"{open_count}, unknown {unknown_count}, closed {closed_count}; drop rule present "
                 f"{rule_summary['rule_present']}, not present {rule_summary['rule_not_present']}, not checked "
                 f"{rule_summary['rule_not_checked']}; exit {code} ({status})")
        if getattr(args, "json", False):
            _stdout_report = report if not export_failed else dict(
                report, exit_code=code, status=status,
                summary=dict(report["summary"], export_failed=True, incomplete=True))
        for line in scan_next_lines(status, results, cfg.get("wan")):
            print(line, file=human)
        also = [words for hit, words in ((scan_incomplete(meta, args.silent_ok), "scan unfinished"),
                                         (unknown_count, "auth unknown"), (export_failed, "report not written")) if hit]
        finish(code, scan_exit_words(status, results, rule_on, also))

    elif args.cmd == "fix":
        backend = detect_firewall_backend(args.backend)

        if args.rollback:
            DRY_COMMANDS.clear()
            with firewall_lock(args.dry_run):
                summary = rollback_all(args.dry_run)
            if args.dry_run:
                parts = ["Dry run: nothing was removed."]
                if summary.get("nft"):
                    parts.append("The nftables table was not read; a real run deletes it if it is there.")
                if summary.get("ipt"):
                    parts.append("The iptables rules could not all be listed, so the commands below may be short."
                                 if summary["failed"] else
                                 f"iptables rules listed: {plural(summary['removed'], 'tagged rule')} would be removed.")
                print("\n" + wrap_text(" ".join(parts)))
                if DRY_COMMANDS:
                    print("\ncommands (copy as is):")
                    for c in DRY_COMMANDS:
                        print(f"  {c}")
            else:
                print(f"\nRolled back: removed {summary['removed']}, failed {summary['failed']}")
                if not summary["removed"] and not summary["failed"]:
                    print("Nothing was removed: no live danfoss-shield rules were found.")
            rb_code = EXIT_ERROR if (summary["failed"] or summary.get("backends", 0) == 0) else EXIT_OK
            if not rb_code:
                words = "dry run, nothing was removed" if args.dry_run else "rollback finished"
            elif not summary["failed"]:
                words = "no firewall tool was found"
            else:
                words = "could not list the rules; nothing was removed" if args.dry_run else \
                    "the rollback failed for some rules"
            finish(rb_code, words)

        ips_to_block = []
        fix_partial = False
        if args.all:
            scan_list = args.targets if args.targets else [cfg["subnet"]]
            scan_res, meta = scan_targets(scan_list, 30, 3.0, 20.0, MAX_FIX_HOSTS, args.authorized)
            for r in scan_res:
                if r["controller"]:
                    ips_to_block.append(r["ip"])
                    logger.info(f"Will block {r['ip']} ({r['controller']} on port {r['port']})")
                    logger.debug(f"{hostport(r['ip'], r['port'])} fingerprint matched {r.get('match', '')!r}")
            if meta.get("silent"):
                note = "counted as incomplete"
                if args.silent_ok and not nothing_answered(meta):
                    note = "ignored for the exit code because of --silent-ok"
                logger.warning(f"warning: {plural(meta['silent'], 'address', 'addresses')} never answered on any "
                               f"port ({note}).")
            if meta.get("all_refused"):
                logger.info(REFUSED_NOTE.format(n=meta["all_refused"]))
            if nothing_answered(meta):
                logger.warning("warning: no address answered at all - wrong range, or no network? "
                               "This counts as incomplete even with --silent-ok.")
            if scan_incomplete(meta, args.silent_ok):
                fix_partial = True
                parts = [x for x in (
                    f"{plural(meta['probe_errors'], 'address', 'addresses')} could not be probed" if meta['probe_errors'] else "",
                    f"{plural(len(meta['unresolved']), 'target')} did not resolve" if meta['unresolved'] else "",
                    f"{plural(meta.get('silent', 0), 'address', 'addresses')} never answered" if meta.get('silent') else "") if x]
                logger.warning(f"warning: the sweep did not finish ({'; '.join(parts) or 'incomplete'}), "
                               f"so some controllers may be left unblocked.")
        elif args.targets:
            unresolved = []
            for t in args.targets:
                ips, ok = resolve_target(t, MAX_FIX_HOSTS)
                if not ok:
                    unresolved.append(t)
                ips_to_block.extend(ips)
            if unresolved:
                fix_partial = True
                logger.warning(f"warning: {plural(len(unresolved), 'target')} did not resolve and "
                               f"{'was' if len(unresolved) == 1 else 'were'} NOT blocked: "
                               f"{', '.join(unresolved[:5])}")
            require_authorized(ips_to_block, args.authorized)
        else:
            logger.error("error: specify targets, use --all with targets, or use --rollback")
            finish(EXIT_ERROR, "no targets given")

        ips_to_block = list(dict.fromkeys(ips_to_block))
        mapped = [ip for ip in ips_to_block if is_ipv4_mapped(ip)]
        if mapped:
            raise ValueError(f"fix targets in IPv4-mapped IPv6 form are refused ({', '.join(mapped[:5])}): "
                             f"a rule for that form would not match the controller's traffic. "
                             f"Pass the plain IPv4 address.")
        if not ips_to_block:
            if fix_partial:
                logger.error("error: nothing was blocked, and the scan or name lookup did not complete: "
                             "controllers may still be exposed.")
                finish(EXIT_ERROR, "nothing was blocked; the scan or name lookup did not finish")
            logger.info("No target addresses to block.")
            finish(EXIT_OK, "nothing to block")

        wan = resolve_wan(args.wan, cfg.get("wan"))
        logger.info(f"Backend: {backend}, WAN interface: {wan}")
        if args.dry_run:
            logger.info("Dry run: nothing is changed; the forward rules are not read (a real run reads them first).")
        DRY_COMMANDS.clear()
        with firewall_lock(args.dry_run):
            summary = apply_firewall_rules(ips_to_block, wan, backend, args.dry_run, args.force, args.backup,
                                           routed=args.routed)
        for line in fix_ledger_lines(ips_to_block, summary, args.dry_run):
            print(line)
        if summary.get("persist"):
            print(chip("NOT PERSISTENT", "chip_yellow") + " a reboot or a firewall reload or restart can remove the rules")
            for line in summary["persist"]:
                print(wrap_text("  " + line, indent="    "))
        if summary["refused"]:
            text, _, way = summary["refused"].partition(" Way out: ")
            logger.error("error: " + text)
            if way:
                logger.error("  way out: " + way)
        for line in summary["failed_steps"]:
            logger.error("error: " + line)
        for line in summary["warnings"]:
            logger.warning("warning: " + line)
        if args.dry_run:
            print(label_wrap("note:", "dim", " a repair, if one is needed, is decided on the real run"))
        if summary["added"] or summary["existing"]:
            print(label_wrap("note:", "dim", " only NEW inbound connections arriving on the WAN interface "
                            "are dropped; sessions that are already open, and connections a controller opens "
                            "outward, are not cut"))
        if args.all:
            print(label_wrap("note:", "dim", " a sweep of an IPv4 range does not find IPv6 addresses the "
                            "same controllers may have"))
        if args.dry_run and DRY_COMMANDS:
            print("\ncommands (copy as is):")
            for c in DRY_COMMANDS:
                print(f"  {c}")
        failed = summary["failed"] or summary["refused"] or summary["failed_steps"]
        unverified = len(summary.get("unverified") or {})
        if summary["refused"]:
            fix_code = EXIT_ERROR
        elif unverified and not args.dry_run:
            fix_code = EXIT_UNVERIFIED
        else:
            fix_code = EXIT_ERROR if (failed or fix_partial) else EXIT_OK
        file_log(f"summary: {plural(len(ips_to_block), 'target')}: {'would add' if args.dry_run else 'added'} "
                 f"{summary['added']}, already in place {summary['existing']}, failed {summary['failed']}; exit {fix_code}")
        if fix_code == EXIT_OK and not summary["warnings"] and not unverified:
            if args.dry_run:
                print(paint("next:", "bold") + " the same command without --dry-run")
            else:
                print(paint("next:", "bold") + " check the rule:")
                print("  sudo python3 danfoss_shield.py check " + " ".join(sorted(ips_to_block, key=_name_order)[:5]))
        finish(fix_code, fix_exit_words(args.dry_run, summary["failed"] or summary["failed_steps"], fix_partial,
                                        summary["refused"], unverified))

    elif args.cmd == "shodan":
        if not args.api_key:
            logger.error("error: a Shodan API key is required (--api-key or the SHODAN_API_KEY environment variable).")
            finish(EXIT_ERROR, "no Shodan API key")
        if args.output:
            check_output_path(args.output)
        started = utc_now()
        results, ok, truncated, outside = shodan_lookup(args.api_key, args.net, args.authorized)
        finished = utc_now()
        if not ok:
            finish(EXIT_ERROR, "the Shodan lookup failed")
        code, status = shodan_exit_code(truncated, outside)
        logger.info(f"Found {plural(len(results), 'matching host')} on Shodan within {args.net} "
                    f"(lookup only; nothing was probed).")
        for r in results:
            print(f"  {r['ip']}:{r['port']} ({r['controller']}) [{r['org']}]")
        if args.output:
            export_results(results, args.output,
                           build_report("shodan", results, started, finished, code, status,
                                        {"matches": len(results), "outside": outside, "truncated": bool(truncated)}))
        if outside:
            logger.error(f"error: Shodan returned {plural(outside, 'result')} outside {args.net}. They were discarded "
                         f"and are "
                         f"not shown or saved; treat this lookup as unreliable.")
        if truncated:
            logger.error("error: Shodan reported more matches than this result page holds; the list above is incomplete.")
        finish(code, "lookup finished; nothing was probed" if code == EXIT_OK else
               "lookup cut short or results discarded; treat it as unreliable")



if __name__ == "__main__":
    main()

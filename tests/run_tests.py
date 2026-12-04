import importlib.util, io, json, os, socket, subprocess, sys, tempfile, threading, types, contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "danfoss_shield.py"
TEMP_DIRS = []
_real_mkdtemp = tempfile.mkdtemp
def _tracked_mkdtemp(*args, **kwargs):
    made = _real_mkdtemp(*args, **kwargs)
    TEMP_DIRS.append(made)
    return made
tempfile.mkdtemp = _tracked_mkdtemp
TMP = Path(tempfile.mkdtemp(prefix="ds_test_"))
os.environ["NO_COLOR"] = "1"
REAL_RUN = subprocess.run

import gc, warnings
LEAKS = []
_orig_showwarning = warnings.showwarning
def _record_leaks(message, category, filename, lineno, file=None, line=None):
    if issubclass(category, ResourceWarning):
        LEAKS.append(f"{Path(filename).name}:{lineno}: {message}")
    else:
        _orig_showwarning(message, category, filename, lineno, file, line)
warnings.showwarning = _record_leaks
warnings.simplefilter("always", ResourceWarning)

spec = importlib.util.spec_from_file_location("ds", SRC)
ds = importlib.util.module_from_spec(spec); spec.loader.exec_module(ds)

ds.data_dir = lambda: TMP / "data"
ds.config_dir = lambda: TMP / "cfg"
ds.config_file = lambda: TMP / "cfg" / "config"
ds.log_file = lambda: TMP / "data" / "danfoss-shield.log"
ds.is_root = lambda: False

ORIG = {name: getattr(ds, name) for name in (
    "validate_wan_interface", "_run", "default_gateways", "host_forwards", "apply_firewall_rules",
    "scan_targets", "resolve_target", "resolve_wan", "auto_detect_wan_interface", "detect_firewall_backend",
    "rollback_all", "_safe_write_text", "_connect", "PROBE_DEADLINE_MIN", "PORTS", "SSL_PORTS", "ipv6_enabled")}
ds.ipv6_enabled = lambda: True

results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  :: {detail}" if detail and not cond else ""))

def skip(name):
    results.append((name, None, "SKIP"))
    print(f"  SKIP  {name}")

def make_server(banner: bool, auth_code: int):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200); self.end_headers()
                self.wfile.write(b"<html>Danfoss StoreView AK-SM</html>" if banner else b"<html>nginx default</html>")
            else:
                self.send_response(auth_code)
                if auth_code in (301, 302): self.send_header("Location", "/login")
                self.end_headers(); self.wfile.write(b"x")
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def make_reset_server():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(16)
    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]

def _flat(s):
    return " ".join(s.split())


def run_main(argv, patches=None):
    old_argv = sys.argv
    saved = {}
    out = io.StringIO()
    code = 0
    try:
        for k, v in (patches or {}).items():
            saved[k] = getattr(ds, k); setattr(ds, k, v)
        sys.argv = ["danfoss_shield.py"] + list(argv)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                ds.main()
            except SystemExit as e:
                code = 0 if e.code is None else e.code
    finally:
        sys.argv = old_argv
        for k, v in saved.items():
            setattr(ds, k, v)
    return code, out.getvalue()

print("Key redaction")
check("redact_argv masks --api-key VALUE", ds.redact_argv(["x","shodan","--api-key","SECRET123"]).find("SECRET123") == -1
      and "***" in ds.redact_argv(["x","shodan","--api-key","SECRET123"]))
check("redact_argv masks --api-key=VALUE", "SECRET9" not in ds.redact_argv(["--api-key=SECRET9"]))
old_argv = sys.argv
sys.argv = ["danfoss_shield.py","shodan","--api-key","TOPSECRETKEY"]
ds.setup_logging(verbose=True, quiet=False, no_color=True)
for h in list(ds.logger.handlers):
    h.flush()
logtext = ds.log_file().read_text(encoding="utf-8") if ds.log_file().exists() else ""
check("log file does not contain the key", "TOPSECRETKEY" not in logtext, f"log={logtext[-200:]}")
check("log file recorded a redacted audit line", "***" in logtext)
sys.argv = old_argv

print("CIDR cap")
try:
    ds.resolve_target("10.0.0.0/8", ds.MAX_SCAN_HOSTS); check("refuse /8", False, "no raise")
except ValueError: check("refuse /8", True)
try:
    ds.resolve_target("2001:db8::/64", ds.MAX_SCAN_HOSTS); check("refuse IPv6 /64", False, "no raise")
except ValueError: check("refuse IPv6 /64", True)
ips, ok = ds.resolve_target("192.168.1.0/30", ds.MAX_SCAN_HOSTS)
check("accept small /30", ok and len(ips) == 2, f"ips={ips}")

print("Honest scan states")
s_open, p_open = make_server(True, 200)
s_unk, p_unk = make_server(True, 302)
s_clo, p_clo = make_server(True, 403)
s_non, p_non = make_server(False, 404)
orig_ports = ds.PORTS
ds.PORTS = [p_open]; check("200 -> open", ds.scan_host("127.0.0.1",2.0,0)["auth"] == ds.AUTH_OPEN)
ds.PORTS = [p_unk]; check("302 -> unknown", ds.scan_host("127.0.0.1",2.0,0)["auth"] == ds.AUTH_UNKNOWN)
ds.PORTS = [p_clo]; check("403 -> closed", ds.scan_host("127.0.0.1",2.0,0)["auth"] == ds.AUTH_CLOSED)
ds.PORTS = [p_non]; check("no banner -> None", ds.scan_host("127.0.0.1",2.0,0) is None)
deadp = free_port()
ds.PORTS = [deadp, p_open]
r = ds.scan_host("127.0.0.1", 2.0, 0)
check("controller on 2nd port still found", r is not None and r["auth"] == ds.AUTH_OPEN)
s_err, p_err = make_reset_server()
ds.PORTS = [p_err]
r = ds.scan_host("127.0.0.1", 1.0, 0)
check("all-ports-error -> probe_error unknown", r is not None and r.get("probe_error") and r["auth"] == ds.AUTH_UNKNOWN)
ds.PORTS = orig_ports

env = dict(os.environ, NO_COLOR="1", USERPROFILE=str(TMP), HOME=str(TMP))
rc_err, _o = run_main(["scan","127.0.0.1","--rate-limit","0","--timeout","1","-w","4"], {"PORTS": [p_err]})
check("scan of a host whose port errors exits 1", rc_err == 1, f"rc={rc_err}")

print("Rollback both backends")
def fake_run_factory(state):
    def fake_run(cmd, **kw):
        c = cmd if isinstance(cmd, list) else [cmd]
        joined = " ".join(c)
        rc = 0; out = ""
        if c[0] in ("nft","iptables","ip6tables") and "--version" in c:
            rc = 0 if ((c[0]=="nft" and state["nft"]) or (c[0] in ("iptables","ip6tables") and state["ipt"])) else 1
        elif c[:3] == ["nft","list","tables"]:
            out = "table inet danfoss_shield\n" if state["nft_table"] else "table ip filter\n"
        elif c[:3] == ["nft","list","table"]:
            rc = 0 if state["nft_table"] else 1
        elif c[:3] == ["nft","delete","table"]:
            rc = 0 if state["nft_delete_ok"] else 1
            if rc == 0: state["nft_table"] = False
        elif c[0] in ("iptables","ip6tables") and c[1] == "-S":
            chain = c[2]
            if c[0]=="iptables" and chain=="FORWARD" and state["ipt_fwd_rule"]:
                out = '-A FORWARD -i eth0 -d 192.168.1.5 -m comment --comment danfoss_shield -j DROP\n'
            else:
                out = ""
        elif c[0] in ("iptables","ip6tables") and c[1] == "-D":
            rc = 0 if state["ipt_delete_ok"] else 1
        state["log"].append(joined)
        return subprocess.CompletedProcess(c, rc, out, "")
    return fake_run

ds.is_root = lambda: True
st = {"nft":True,"ipt":True,"nft_table":False,"nft_delete_ok":True,"ipt_fwd_rule":True,
      "ipt_delete_ok":True,"log":[]}
ds.subprocess.run = fake_run_factory(st)
summ = ds.rollback_all(dry_run=False)
removed_ipt = any(x.startswith("iptables -D FORWARD") for x in st["log"])
check("cross-backend: iptables rule removed even though nft exists", removed_ipt and summ["removed"] >= 1, f"log={st['log']}")
check("cross-backend: no false failure", summ["failed"] == 0, f"summ={summ}")

st2 = {"nft":True,"ipt":False,"nft_table":True,"nft_delete_ok":False,"ipt_fwd_rule":False,
       "ipt_delete_ok":True,"log":[]}
ds.subprocess.run = fake_run_factory(st2)
summ2 = ds.rollback_all(dry_run=False)
check("nft delete failure counted as failed", summ2["failed"] >= 1, f"summ2={summ2}")
import subprocess as _sp; ds.subprocess.run = REAL_RUN
ds.is_root = lambda: False

print("Systemd scan command")
argv = ds._exec_start("192.168.1.0/24", TMP/"scans")
ok_new, err_new = ds._parse_check(argv[2:])
check("generated command (--quiet before scan) parses", ok_new, err_new)
ok_old, _ = ds._parse_check(["scan","192.168.1.0/24","--quiet","--output","x.json"])
check("old order (scan ... --quiet) is rejected", not ok_old)

print("Systemd config validation")
sdhome = TMP / "sdhome"
sdhome.mkdir(parents=True, exist_ok=True)
os.environ["USERPROFILE"] = str(sdhome); os.environ["HOME"] = str(sdhome)
@contextlib.contextmanager
def _as_root_on_linux(unit_folder, forwards=lambda v6: True):
    names = ("is_root", "_is_linux", "unit_dir", "root_only_path", "check_root_dir", "host_forwards")
    saved = {n: getattr(ds, n) for n in names}
    ds.is_root, ds._is_linux = (lambda: True), (lambda: True)
    ds.unit_dir = lambda root: unit_folder
    ds.root_only_path = lambda p: p
    ds.check_root_dir = lambda d: Path(d).mkdir(parents=True, exist_ok=True)
    ds.host_forwards = forwards
    try:
        yield
    finally:
        for n, v in saved.items():
            setattr(ds, n, v)
try:
    ds.install_systemd_timer("1.2.3.0/24\n[Service]\nExecStart=/evil")
    check("malicious multiline subnet refused", False, "no SystemExit")
except SystemExit as e:
    check("malicious multiline subnet refused", (e.code or 0) != 0, f"code={e.code}")
try:
    with _as_root_on_linux(sdhome / "units"):
        ds.install_systemd_timer("192.168.1.0/24"); wrote = True
except SystemExit as e:
    wrote = False; print("   unexpected SystemExit", e.code)
svc = list(sdhome.rglob("danfoss-shield.service"))
unit_txt = svc[0].read_text() if svc else ""
check("valid subnet writes a service unit", wrote and bool(svc))
check("ExecStart has --quiet before scan", "--quiet scan" in unit_txt.replace("  ", " "), unit_txt[:200])

print("CSV sanitisation")
out_csv = TMP/"out.csv"
ds.export_results([{"ip":"1.2.3.4","port":80,"controller":"=cmd|' /C calc'!A1","auth":"open","org":"+SUM(1)"}], str(out_csv))
csv_txt = out_csv.read_text()
check("leading = neutralised", "'=cmd" in csv_txt, csv_txt)
check("leading + neutralised", "'+SUM" in csv_txt, csv_txt)

print("Fix target guards")
try:
    ds.require_authorized(["8.8.8.8"], False); check("require_authorized refuses public w/o flag", False)
except ValueError: check("require_authorized refuses public w/o flag", True)
ds.require_authorized(["192.168.1.9"], False); check("require_authorized allows private", True)
ds.default_gateways = lambda: ([], True)
ds.host_forwards = lambda v6: True
ds.validate_wan_interface = lambda w: None
try:
    ds.apply_firewall_rules(["8.8.8.8"], "eth0", "nftables", dry_run=True, force=False, backup=False)
    check("apply refuses public fix target", False)
except ValueError as e:
    check("apply refuses public fix target", "INTERNAL" in str(e))
cap = {"cmds":[]}
def cap_run(cmd, dry_run, quiet_fail=False):
    cap["cmds"].append(" ".join(cmd)); return True
ds._run = cap_run
summ = ds.apply_firewall_rules(["192.168.1.50"], "eth0", "nftables", dry_run=True, force=False, backup=False)
check("private target builds FORWARD rule", any("forward" in c and "192.168.1.50" in c for c in cap["cmds"]) and summ["added"]==1,
      f"cmds={cap['cmds']}")

print("File permissions")
if os.name == "posix":
    mode = oct(os.stat(ds.data_dir()).st_mode & 0o777)
    check("data dir is 0700", mode == "0o700", mode)
    lm = oct(os.stat(ds.log_file()).st_mode & 0o777)
    check("log file is 0600", lm == "0o600", lm)
else:
    skip("perms are POSIX-only")


print("--api abbreviation")
check("redact masks --api VALUE (abbrev)", "SX1" not in ds.redact_argv(["shodan","--api","SX1"]) and "***" in ds.redact_argv(["shodan","--api","SX1"]))
check("redact masks --api=VALUE (abbrev)", "SX2" not in ds.redact_argv(["--api=SX2"]))
check("redact masks --api-k VALUE (abbrev)", "SX3" not in ds.redact_argv(["--api-k","SX3"]))
_abbr_parser = ds.build_parser(ds.load_config())[-1]
_abbr_rej = _abbr_eq_rej = False
try:
    with contextlib.redirect_stderr(io.StringIO()):
        _abbr_parser.parse_args(["shodan", "--api", "LEAKME"])
except SystemExit:
    _abbr_rej = True
try:
    with contextlib.redirect_stderr(io.StringIO()):
        _abbr_parser.parse_args(["shodan", "--api=LEAKME"])
except SystemExit:
    _abbr_eq_rej = True
check("`shodan --api X` rejected by parser (allow_abbrev=False)", _abbr_rej)
check("`shodan --api=X` rejected by parser", _abbr_eq_rej)
_ns = _abbr_parser.parse_args(["shodan", "--api-key", "REALKEY", "--net", "8.8.8.0/28"])
check("`shodan --api-key X` still accepted", _ns.api_key == "REALKEY")

print("Closed+errored -> unknown")
ds.PORTS = [p_clo, p_err]
r = ds.scan_host("127.0.0.1", 1.0, 0)
check("closed finding + errored port -> unknown", r is not None and r["auth"] == ds.AUTH_UNKNOWN and r.get("partial_probe"), f"r={r}")
ds.PORTS = [p_open, p_err]
r = ds.scan_host("127.0.0.1", 1.0, 0)
check("open finding NOT downgraded by errored port", r is not None and r["auth"] == ds.AUTH_OPEN)
ds.PORTS = orig_ports

print("Fingerprints")
check("generic Emerson/Copeland dropped", b"Emerson" not in ds.DIXELL_FINGERPRINTS and b"Copeland" not in ds.DIXELL_FINGERPRINTS and b"Dixell" in ds.DIXELL_FINGERPRINTS)

print("200 html heuristic")
def _html_auth_server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<html>Danfoss StoreView</html>")
            else:
                self.send_response(200); self.end_headers(); self.wfile.write(b"<!DOCTYPE html><html>login</html>")
        def log_message(self,*a): pass
    srv = HTTPServer(("127.0.0.1",0),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
    return srv.server_address[1]
p_html = _html_auth_server()
check("200 html page -> unknown (no false open)", ds.check_auth_endpoint("127.0.0.1", p_html, "Danfoss StoreView", 2.0, 0) == ds.AUTH_UNKNOWN)
def _body_auth_server(auth_body):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(b"<html>Danfoss StoreView</html>" if self.path == "/" else auth_body)
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]
p_empty = _body_auth_server(b"")
check("200 with an empty body -> unknown (no false open)",
      ds.check_auth_endpoint("127.0.0.1", p_empty, "Danfoss StoreView", 2.0, 0) == ds.AUTH_UNKNOWN)
check("200 with a whitespace-only body -> unknown",
      ds.check_auth_endpoint("127.0.0.1", _body_auth_server(b" \r\n\t "), "Danfoss StoreView", 2.0, 0) == ds.AUTH_UNKNOWN)
check("200 with a data body is still open",
      ds.check_auth_endpoint("127.0.0.1", _body_auth_server(b"  <?xml version=\"1.0\"?><auth/>"), "Danfoss StoreView", 2.0, 0) == ds.AUTH_OPEN)
_saved_ports = ds.PORTS; ds.PORTS = [p_empty]
_r_empty = ds.scan_host("127.0.0.1", 2.0, 0)
ds.PORTS = _saved_ports
check("a controller whose auth endpoint answers an empty 200 is reported unknown, not open",
      _r_empty is not None and _r_empty["controller"] == "Danfoss StoreView" and _r_empty["auth"] == ds.AUTH_UNKNOWN, f"{_r_empty}")

print(">4KB fingerprint")
def _big_banner_server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(b"<html>" + b" "*5000 + b"Danfoss StoreView</html>")
        def log_message(self,*a): pass
    srv = HTTPServer(("127.0.0.1",0),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
    return srv.server_address[1]
p_big = _big_banner_server()
_body, _ctype, _err = ds.http_probe("127.0.0.1", p_big, 2.0, 0)
check("controller identified past 4 KB", _ctype == "Danfoss StoreView" and not _err, f"ctype={_ctype}")

print("Txt sanitisation")
out_txt = TMP/"out.txt"
ds.export_results([{"ip":"=HYPERLINK(1)","port":80,"controller":"Danfoss","auth":"open"}], str(out_txt))
check("txt sink neutralises leading =", "'=HYPERLINK" in out_txt.read_text())

print("Rollback guards")
try:
    ds.rollback_all(dry_run=False); check("rollback without root raises", False)
except PermissionError: check("rollback without root raises", True)
ds.is_root = lambda: True
def _no_tools_run(cmd, **kw):
    c = cmd if isinstance(cmd, list) else [cmd]
    if c and c[-1] == "--version": return subprocess.CompletedProcess(c, 1, "", "")
    return subprocess.CompletedProcess(c, 0, "", "")
ds.subprocess.run = _no_tools_run
summ_nb = ds.rollback_all(dry_run=False)
check("no backend -> backends count 0", summ_nb.get("backends", -1) == 0, f"summ={summ_nb}")
ds.subprocess.run = REAL_RUN
ds.is_root = lambda: False

print("Ip6tables-save in snapshot")
_saved = []
def _cap_save_run(cmd, **kw):
    c = cmd if isinstance(cmd, list) else [cmd]
    _saved.append(c[0]); return subprocess.CompletedProcess(c, 0, "rules\n", "")
ds.subprocess.run = _cap_save_run
ds.save_applied_rules("iptables")
ds.subprocess.run = REAL_RUN
check("save_applied_rules runs ip6tables-save too", "ip6tables-save" in _saved and "iptables-save" in _saved, f"calls={_saved}")

print("Shodan error-json")
class _FakeResp:
    def __init__(self, data): self._d = data.encode()
    def read(self, n=-1): return self._d
    def __enter__(self): return self
    def __exit__(self, *a): return False
_orig_urlopen = ds.urllib.request.urlopen
ds.urllib.request.urlopen = lambda req, timeout=10: _FakeResp('{"error":"bad key"}')
def _search(key, query):
    data = ds._shodan_search(key, query)
    return (None, False) if data is None else (ds._shodan_matches(data), True)
_r_l3, _ok_l3 = _search("KEY", "q")
check("shodan error-JSON -> failure (not empty-ok)", _r_l3 is None and _ok_l3 is False, f"ok={_ok_l3}")
ds.urllib.request.urlopen = lambda req, timeout=10: _FakeResp('{"matches": [], "total": 0}')
_r_ok, _ok_ok = _search("KEY", "q")
check("shodan 0-matches -> empty but OK", _r_ok == [] and _ok_ok is True, f"r={_r_ok} ok={_ok_ok}")
ds.urllib.request.urlopen = _orig_urlopen

print("Logging degrades when data dir is uncreatable")
_od, _olf = ds.data_dir, ds.log_file
_afile = TMP / "afile"; _afile.write_text("x")
ds.data_dir = lambda: _afile / "data"
ds.log_file = lambda: _afile / "data" / "danfoss-shield.log"
_crashed = False
try:
    _lg = ds.setup_logging(verbose=False, quiet=False, no_color=True)
except Exception:
    _crashed = True; _lg = None
check("setup_logging survives an uncreatable data dir (no crash)", _crashed is False)
check("falls back to console-only (no FileHandler)",
      _lg is not None
      and any(isinstance(h, ds.logging.StreamHandler) and not isinstance(h, ds.logging.FileHandler) for h in _lg.handlers)
      and not any(isinstance(h, ds.logging.FileHandler) for h in _lg.handlers))
ds.data_dir, ds.log_file = _od, _olf
ds.setup_logging(verbose=False, quiet=False, no_color=True)

for _name, _val in ORIG.items():
    setattr(ds, _name, _val)

print("Connections are closed on error")
class _FakeConn:
    sock = None
    def __init__(self): self.closed = False
    def connect(self): pass
    def request(self, *a, **k): pass
    def getresponse(self): raise OSError("boom")
    def close(self): self.closed = True
_fc = _FakeConn()
ds._connect = lambda h, p, t: _fc
_b, _c, _e = ds.http_probe("192.0.2.1", 80, 1.0, 0)
check("http_probe closes the connection when getresponse raises", _fc.closed and _e is True and _b is None)
_fc2 = _FakeConn()
ds._connect = lambda h, p, t: _fc2
check("check_auth_endpoint closes the connection when getresponse raises",
      ds.check_auth_endpoint("192.0.2.1", 80, "Danfoss StoreView", 1.0, 0) == ds.AUTH_UNKNOWN and _fc2.closed)
ds._connect = ORIG["_connect"]

print("Rate limiter sleeps outside the lock, on a monotonic clock")
class _FakeTime:
    def __init__(self): self.now = 100.0; self.sleeps = []
    def monotonic(self): return self.now
    def time(self): raise AssertionError("wall clock must not be used by the rate limiter")
    def sleep(self, s): raise AssertionError("the rate limiter must wait on the stop event, not sleep")
_ft = _FakeTime()
class _FakeStop:
    def wait(self, s): _ft.sleeps.append((round(s, 6), ds.rate_limit_lock.locked())); _ft.now += s; return False
    def is_set(self): return False
    def set(self): pass
    def clear(self): pass
_real_time, _real_stop = ds.time, ds.stop_scan
ds.time = _ft
ds.stop_scan = _FakeStop()
ds.next_request_slot = 0.0
try:
    ds.enforce_rate_limit(10.0); ds.enforce_rate_limit(10.0); ds.enforce_rate_limit(10.0)
    ds.enforce_rate_limit(0)
finally:
    ds.time = _real_time
    ds.stop_scan = _real_stop
    ds.next_request_slot = 0.0
check("rate limiter: first call free, next two wait one interval each",
      [s for s, _l in _ft.sleeps] == [0.1, 0.1], f"sleeps={_ft.sleeps}")
check("rate limiter: lock is not held while sleeping", all(not locked for _s, locked in _ft.sleeps), f"sleeps={_ft.sleeps}")

print("WAN interface name validation")
_real_listdir = os.listdir
def _fake_listdir(path="."):
    if str(path) == "/sys/class/net":
        return ["lo", "eth0", "eth0.10", "odd;name", "a" * 16]
    return _real_listdir(path)
os.listdir = _fake_listdir
try:
    _bad = ["../x", "/etc", "eth0;flush ruleset", "eth0 ", "eth0\n", "", ".", "..", "a" * 16, "wlan0", "eth0/../lo", None]
    _raised = []
    for _w in _bad:
        try:
            ds.validate_wan_interface(_w); _raised.append(False)
        except ValueError:
            _raised.append(True)
    check("validate_wan_interface refuses traversal, separators, unknown and oversize names", all(_raised),
          f"accepted={[w for w, r in zip(_bad, _raised) if not r]}")
    _ok_names = True
    try:
        ds.validate_wan_interface("eth0"); ds.validate_wan_interface("eth0.10")
    except ValueError:
        _ok_names = False
    check("validate_wan_interface accepts a listed interface", _ok_names)
    _odd = []
    for _w in ("odd;name", "a" * 16):
        try:
            ds.validate_wan_interface(_w); _odd.append(False)
        except ValueError:
            _odd.append(True)
    check("an existing interface with an unsafe or oversize name is still refused", all(_odd), f"refused={_odd}")
finally:
    os.listdir = _real_listdir

print("IPv4-mapped addresses")
check("mapped public address is not local", ds.is_local_address("::ffff:8.8.8.8") is False)
check("mapped private address is local", ds.is_local_address("::ffff:192.168.1.5") is True)
try:
    ds.require_authorized(["::ffff:8.8.8.8"], False); check("require_authorized refuses a mapped public address", False)
except ValueError:
    check("require_authorized refuses a mapped public address", True)
_applied = []
def _fix_summary(added, existing=0, failed=0, **over):
    return dict({"added": added, "existing": existing, "failed": failed, "repaired": False, "refused": None,
                 "failed_steps": [], "warnings": []}, **over)
def _rec_apply(ips, wan, backend, dry_run, force, backup, routed=False):
    _applied.append(list(ips)); return _fix_summary(len(ips))
_fixp = {"apply_firewall_rules": _rec_apply, "resolve_wan": lambda e, c: "eth0", "detect_firewall_backend": lambda p: "nftables"}
_rc, _out = run_main(["fix", "::ffff:192.168.1.5", "--dry-run"], _fixp)
check("fix refuses an IPv4-mapped target (exit 1, nothing applied)", _rc == 1 and not _applied and "IPv4-mapped" in _out, f"rc={_rc}")

print("CSV leading line feed")
check("csv_safe neutralises a leading line feed", ds.csv_safe("\n=cmd").startswith("'"))

print("Usage errors exit 1, not 2")
_rc, _o = run_main(["scan", "--bogus-flag"])
check("unknown flag exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["nosuchcommand"])
check("unknown subcommand exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["fix"], _fixp)
check("fix with no targets exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["--version"])
check("--version exits 0", _rc == 0, f"rc={_rc}")
_sub = subprocess.run([sys.executable, "-I", str(SRC), "scan", "--bogus-flag"], capture_output=True, text=True, env=env)
check("real process: usage error exits 1", _sub.returncode == 1, f"rc={_sub.returncode}")

print("A refused port is a closed port, not a probe error")
_refused = free_port()
_REF_T = 5.0
_b, _c, _e = ds.http_probe("127.0.0.1", _refused, _REF_T, 0)
check("http_probe: refused -> not errored, no body", _b is None and _c == "" and _e is False)
_b, _c, _e = ds.http_probe("127.0.0.1", p_err, 2.0, 0)
check("http_probe: reset connection -> errored", _e is True)
ds.PORTS = [_refused]
check("scan_host: all ports refused -> reported as all_refused (no controller, no error)",
      ds.scan_host("127.0.0.1", _REF_T, 0) == {"ip": "127.0.0.1", "all_refused": True})
ds.PORTS = [p_clo, _refused]
r = ds.scan_host("127.0.0.1", _REF_T, 0)
check("closed finding + refused port stays closed", r is not None and r["auth"] == ds.AUTH_CLOSED and not r.get("partial_probe"), f"r={r}")
ds.PORTS = ORIG["PORTS"]
_rc, _o = run_main(["scan", "127.0.0.1", "--rate-limit", "0", "--timeout", "5", "-w", "2"], {"PORTS": [_refused]})
check("scan of a host with only refused ports exits 0", _rc == 0, f"rc={_rc}")

print("Fix exit codes")
def _scan_stub(found, probe_errors=0, unresolved=()):
    def stub(targets, workers, timeout, rate_limit, max_hosts, authorized=False):
        return list(found), {"unresolved": list(unresolved), "total": 3, "probe_errors": probe_errors}
    return stub
_applied.clear()
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"], dict(_fixp, scan_targets=_scan_stub([], probe_errors=3)))
check("fix --all: scan failed and nothing found -> exit 1, nothing applied", _rc == 1 and not _applied and "nothing was blocked" in _o, f"rc={_rc}")
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"], dict(_fixp, scan_targets=_scan_stub([], unresolved=["nope.invalid"])))
check("fix --all: unresolved name and nothing found -> exit 1", _rc == 1 and not _applied, f"rc={_rc}")
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"], dict(_fixp, scan_targets=_scan_stub([])))
check("fix --all: clean scan, nothing found -> exit 0", _rc == 0 and not _applied, f"rc={_rc}")
_found = [{"ip": "192.168.1.5", "port": 80, "controller": "Danfoss StoreView", "match": "StoreView", "auth": "open"}]
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"], dict(_fixp, scan_targets=_scan_stub(_found)))
check("fix --all: clean scan, controller blocked -> exit 0", _rc == 0 and _applied == [["192.168.1.5"]], f"rc={_rc} applied={_applied}")
check("fix --all names the controller and port, the fingerprint match only with -v",
      "Will block 192.168.1.5 (Danfoss StoreView on port 80)" in _o and "matched 'StoreView'" not in _o, _o[-300:])
check("fix summary discloses that open sessions survive", "already open" in _o and "IPv4 1, IPv6 0" in _o)
check("fix --all summary discloses the IPv4-only sweep", "does not find IPv6" in _o)
_applied.clear()
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"], dict(_fixp, scan_targets=_scan_stub(_found, probe_errors=2)))
check("fix --all: controller blocked but scan partial -> exit 1", _rc == 1 and _applied == [["192.168.1.5"]], f"rc={_rc}")
def _resolve_stub(table):
    def stub(target, max_hosts):
        return table.get(target, ([], False))
    return stub
_applied.clear()
_rc, _o = run_main(["fix", "nope.invalid", "--dry-run"], dict(_fixp, resolve_target=_resolve_stub({})))
check("fix <name>: name does not resolve -> exit 1, nothing applied", _rc == 1 and not _applied, f"rc={_rc}")
_rc, _o = run_main(["fix", "good.lan", "nope.invalid", "--dry-run"],
                   dict(_fixp, resolve_target=_resolve_stub({"good.lan": (["192.168.1.5"], True)})))
check("fix <names>: one resolves, one does not -> the good one applied, exit 1",
      _rc == 1 and _applied == [["192.168.1.5"]] and "NOT blocked" in _o, f"rc={_rc} applied={_applied}")
_applied.clear()
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run"], _fixp)
check("fix <ip>: applied -> exit 0", _rc == 0 and _applied == [["192.168.1.5"]], f"rc={_rc}")

print("Fingerprint match is recorded")
ds.PORTS = [p_open]
r = ds.scan_host("127.0.0.1", 2.0, 0)
check("scan result carries the matched fingerprint", r is not None and r.get("match") == "StoreView", f"r={r}")
ds.PORTS = ORIG["PORTS"]
check("identify_controller names the generic match", ds.identify_controller(b"x System Manager y") == ("Danfoss StoreView", "System Manager"))
check("identify_controller: no match", ds.identify_controller(b"<html>nginx</html>") == ("", ""))

print("WAN auto-detection refuses to guess")
def _route_run(v4, v6, raise_exc=None, rc=0):
    def fake(cmd, **kw):
        if raise_exc is not None:
            raise raise_exc
        if rc and kw.get("check"):
            raise subprocess.CalledProcessError(rc, cmd, "", "boom")
        return subprocess.CompletedProcess(cmd, rc, v6 if "-6" in cmd else v4, "")
    return fake
def _detect(v4, v6, **kw):
    ds.subprocess.run = _route_run(v4, v6, **kw)
    try:
        return ds.auto_detect_wan_interface()
    except ValueError as e:
        return e
    finally:
        ds.subprocess.run = REAL_RUN
check("one default-route interface is used", _detect("default via 192.168.1.1 dev eth0 proto dhcp\n", "") == "eth0")
check("same interface for IPv4 and IPv6 is used", _detect("default via 192.168.1.1 dev eth0\n", "default via fe80::1 dev eth0 metric 1024\n") == "eth0")
check("two IPv4 default routes -> refused", isinstance(_detect("default via 10.0.0.1 dev eth0\ndefault via 10.1.0.1 dev eth1\n", ""), ValueError))
check("IPv6 uplink on another interface -> refused", isinstance(_detect("default via 10.0.0.1 dev eth0\n", "default via fe80::1 dev tun0\n"), ValueError))
check("no default route -> refused (no first-interface or eth0 guess)", isinstance(_detect("", ""), ValueError))
check("ip tool missing -> refused", isinstance(_detect("", "", raise_exc=FileNotFoundError("ip")), ValueError))
check("ip tool failing -> refused", isinstance(_detect("", "", rc=1), ValueError))
def _raise_detect():
    raise ValueError("WAN interface not auto-detected")
_applied.clear()
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run"],
                   {"apply_firewall_rules": _rec_apply, "detect_firewall_backend": lambda p: "nftables",
                    "auto_detect_wan_interface": _raise_detect})
check("fix without --wan and no safe auto-detect -> exit 1, nothing applied", _rc == 1 and not _applied, f"rc={_rc}")
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run", "--wan", "eth7"],
                   {"apply_firewall_rules": _rec_apply, "detect_firewall_backend": lambda p: "nftables",
                    "auto_detect_wan_interface": _raise_detect})
check("explicit --wan skips auto-detection", _rc == 0 and _applied == [["192.168.1.5"]], f"rc={_rc}")
_rc, _o = run_main(["fix", "--rollback", "--dry-run"],
                   {"rollback_all": lambda dry: {"removed": 1, "failed": 0, "backends": 1, "saved_files": []},
                    "auto_detect_wan_interface": _raise_detect})
check("rollback does not need a WAN interface", _rc == 0, f"rc={_rc}")
_rc, _o = run_main(["fix", "192.168.1.5", "--wan", "eth0"],
                   dict(_fixp, apply_firewall_rules=lambda *a, **k: _fix_summary(0, failed=1, refused="a rule for 192.168.1.5 is not ours; no forward rule was changed"),
                        is_root=lambda: True, firewall_lock=lambda dry: contextlib.nullcontext()))
check("a refused fix prints no note about dropped connections",
      _rc == 1 and "only NEW inbound connections" not in _o and "no forward rule was changed" in _o, _o[-300:])
_rc, _o = run_main(["fix", "--all", "192.168.1.0/30", "--dry-run"],
                   dict(_fixp, scan_targets=_scan_stub(
                       [{"ip": "192.168.1.5", "port": 80, "controller": "Danfoss StoreView", "match": "StoreView", "auth": "open"}],
                       probe_errors=2)))
check("the partial-sweep warning is in words",
      "the sweep did not finish (2 addresses could not be probed)" in _o and "probe errors:" not in _o, _o[-400:])
if not hasattr(os, "geteuid"):
    skip("a missing report folder is named in words, as root (POSIX only)")
else:
    _missing = TMP / "no-such-folder" / "report.json"
    _rc, _o = run_main(["scan", "-o", str(_missing), "192.168.1.5"], {"is_root": lambda: True})
    check("a missing report folder is named in words, as root",
          _rc == 1 and "cannot write the report: the folder" in _o and "does not exist" in _o and "Errno" not in _o, _o[-300:])
_logdir = TMP / "gw-log"
_logdir.mkdir(exist_ok=True)
_found1 = [{"ip": "192.168.1.5", "port": 80, "controller": "Danfoss StoreView", "match": "StoreView", "auth": "closed"}]
_rc, _o = run_main(["scan", "--no-rule-check", "192.168.1.5"],
                   {"data_dir": lambda: _logdir, "log_file": lambda: _logdir / "danfoss-shield.log",
                    "scan_targets": lambda *a, **k: (list(_found1), {"unresolved": [], "total": 1, "probe_errors": 0})})
for _h in list(ds.logger.handlers):
    _h.flush()
_logtext = (_logdir / "danfoss-shield.log").read_text(encoding="utf-8") if (_logdir / "danfoss-shield.log").exists() else ""
check("the scan summary and the exit code are written to the log file",
      "summary: 1 address scanned, 1 controller found" in _logtext and ("exit %d" % _rc) in _logtext, _logtext[-300:])
check("the log-file summary does not reach the console", "summary: 1 address scanned" not in _o, _o[-200:])
ds.setup_logging(verbose=False, quiet=False, no_color=True)
_rc, _o = run_main(["fix", "--rollback", "--dry-run"],
                   {"rollback_all": lambda dry: {"removed": 1, "failed": 0, "backends": 1, "saved_files": []},
                    "auto_detect_wan_interface": _raise_detect})
check("a dry-run rollback never says no live rules were found, and claims no read it did not do",
      "no live danfoss-shield rules were found" not in _o and "Dry run: nothing was removed." in _o
      and "Rolled back:" not in _o, _o[-300:])
_rc, _o = run_main(["fix", "--rollback", "--dry-run"],
                   {"rollback_all": lambda dry: {"removed": 0, "failed": 0, "backends": 1, "saved_files": []},
                    "auto_detect_wan_interface": _raise_detect})
check("a dry-run rollback with nothing counted still makes no claim about live rules",
      _rc == 0 and "no live danfoss-shield rules were found" not in _o and "Dry run: nothing was removed." in _o, _o[-300:])
_rc, _o = run_main(["fix", "--rollback", "--dry-run"],
                   {"rollback_all": lambda dry: {"removed": 2, "failed": 0, "backends": 2, "nft": True, "ipt": True,
                                                 "saved_files": []}, "auto_detect_wan_interface": _raise_detect})
check("a dry-run rollback says what it read: the nftables table not read, the iptables rules listed",
      _rc == 0 and "The nftables table was not read; a real run deletes it if it is there." in _flat(_o)
      and "iptables rules listed: 2 tagged rules would be removed." in _flat(_o), _o[-300:])
_rc, _o = run_main(["fix", "--rollback", "--dry-run"],
                   {"rollback_all": lambda dry: {"removed": 0, "failed": 1, "backends": 1, "nft": False, "ipt": True,
                                                 "saved_files": []}, "auto_detect_wan_interface": _raise_detect})
check("a dry-run rollback that could not list the rules says so, and that nothing was removed",
      _rc == 1 and "could not all be listed" in _flat(_o)
      and [l for l in _o.splitlines() if l.strip()][-1] == "[EXIT 1] could not list the rules; nothing was removed", _o[-300:])
import shlex as _shx
_tag_line = "-A FORWARD -d 192.168.1.5/32 -i wan0 -m comment --comment " + _shx.quote(ds.RULE_TAG) + " -j DROP"
def _fake_list(cmd, **kw):
    out = _tag_line + chr(10) if cmd[:3] == ["iptables", "-S", "FORWARD"] else ""
    return subprocess.CompletedProcess(cmd, 0, out, "")
_saved_rb = {n: getattr(ds, n) for n in ("_proc", "_tool_present", "detect_firewall_backend", "ipv6_enabled")}
ds._proc, ds._tool_present = _fake_list, (lambda t: True)
ds.detect_firewall_backend, ds.ipv6_enabled = (lambda p: "nftables"), (lambda: False)
ds.DRY_COMMANDS.clear()
try:
    _rbs = ds.rollback_all(True)
finally:
    for _n_rb, _v_rb in _saved_rb.items():
        setattr(ds, _n_rb, _v_rb)
check("a dry-run rollback lists every command it would run: the nftables delete and each iptables -D, shell-safe",
      "nft delete table inet danfoss_shield" in ds.DRY_COMMANDS
      and any(c.startswith("iptables -D FORWARD ") and _shx.split(c)[_shx.split(c).index("--comment") + 1] == ds.RULE_TAG
              for c in ds.DRY_COMMANDS) and _rbs["removed"] == 1, str(ds.DRY_COMMANDS))
_rc, _o = run_main(["fix", "--rollback"],
                   {"rollback_all": lambda dry: {"removed": 0, "failed": 0, "backends": 1, "saved_files": []},
                    "auto_detect_wan_interface": _raise_detect, "is_root": lambda: True,
                    "firewall_lock": lambda dry: contextlib.nullcontext()})
check("a real rollback that removed nothing says so (it read the rules)", _rc == 0 and "no live danfoss-shield rules were found" in _o, _o[-300:])
print("Groundwork: words for addresses, names and folders")
check("hostport writes IPv6 in brackets and IPv4 plain",
      ds.hostport("fd77::51", 80) == "[fd77::51]:80" and ds.hostport("10.77.0.50", 80) == "10.77.0.50:80")
import socket as _socket
def _gai(*a, **k):
    raise _socket.gaierror(-3, "Temporary failure in name resolution")
_old_gai = ds.socket.getaddrinfo
ds.socket.getaddrinfo = _gai
try:
    _log_buf = io.StringIO()
    _h = ds.logging.StreamHandler(_log_buf)
    ds.logger.addHandler(_h)
    _ips, _ok = ds.resolve_target("no-such-host.invalid", 10)
    ds.logger.removeHandler(_h)
finally:
    ds.socket.getaddrinfo = _old_gai
check("an unresolved name is one warning line in words",
      _ok is False and "warning: no-such-host.invalid did not resolve (temporary failure in name resolution); it was not scanned"
      in _log_buf.getvalue() and "Errno" not in _log_buf.getvalue(), _log_buf.getvalue())

print("Rollback counts what it could not check")
def _rb_run(state):
    def fake(cmd, **kw):
        c = list(cmd)
        out = ""; rc = 0
        if c[-1] == "--version":
            if c[0] == "nft" and not state.get("nft", True): rc = 1
            if c[0] == "iptables" and not state.get("ipt", True): rc = 1
        elif c[:3] == ["nft", "list", "tables"]:
            rc = 1 if state.get("nft_list_fail") else 0
            out = state.get("nft_tables", "")
        elif c[0] in ("iptables", "ip6tables") and c[1] == "-S":
            if c[0] == "ip6tables" and state.get("ip6_missing"):
                raise FileNotFoundError("ip6tables")
            if state.get("ipt_list_fail"):
                rc = 1
        state.setdefault("log", []).append(" ".join(c))
        if rc and kw.get("check"):
            raise subprocess.CalledProcessError(rc, c, out, "permission denied")
        return subprocess.CompletedProcess(c, rc, out, "")
    return fake
ds.is_root = lambda: True
def _rollback(state):
    ds.subprocess.run = _rb_run(state)
    try:
        return ds.rollback_all(dry_run=False)
    finally:
        ds.subprocess.run = REAL_RUN
_s = _rollback({"ipt_list_fail": True})
check("iptables -S failure is counted as failed", _s["failed"] >= 1, f"summ={_s}")
_s = _rollback({"nft_list_fail": True})
check("nft list tables failure is counted as failed", _s["failed"] >= 1, f"summ={_s}")
_s = _rollback({"ip6_missing": True})
check("missing ip6tables is skipped, not a failure", _s["failed"] == 0, f"summ={_s}")
_st = {"nft_tables": "table ip filter\ntable inet danfoss_shield\n"}
_s = _rollback(_st)
check("nft table present -> deleted", _s["removed"] == 1 and any(x.startswith("nft delete table") for x in _st["log"]), f"summ={_s}")
_st = {"nft_tables": "table inet danfoss_shield2\ntable ip danfoss_shield\n"}
_s = _rollback(_st)
check("look-alike nft table names are not deleted", _s["removed"] == 0 and not any(x.startswith("nft delete") for x in _st["log"]), f"log={_st['log']}")
(TMP / "data").mkdir(parents=True, exist_ok=True)
_savedf = TMP / "data" / "danfoss_shield.nft"
_savedf.write_text("table inet danfoss_shield {}\n")
_s = _rollback({})
check("rollback keeps the saved rule file and reports it", _savedf.exists() and str(_savedf) in _s.get("saved_files", []), f"summ={_s}")
_savedf.unlink()
ds.is_root = lambda: False
_rc, _o = run_main(["fix", "--rollback"], {"rollback_all": lambda dry: {"removed": 0, "failed": 1, "backends": 1, "saved_files": []}})
check("rollback with a failed check exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["fix", "--rollback"], {"rollback_all": lambda dry: {"removed": 0, "failed": 0, "backends": 1, "saved_files": []}})
check("rollback that found nothing exits 0 and says so", _rc == 0 and "Nothing was removed" in _o, f"rc={_rc}")

print("Per-probe wall-clock deadline")
def _drip_server(mode):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)
    stop = threading.Event()
    def serve_one(conn):
        try:
            conn.settimeout(1)
            try:
                conn.recv(4096)
            except OSError:
                pass
            if mode == "body":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(400):
                if stop.is_set():
                    break
                conn.sendall(b"x")
                stop.wait(0.1)
        except OSError:
            pass
        finally:
            conn.close()
    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve_one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1], stop
import time as _time
ds.PROBE_DEADLINE_MIN = 1.5
for _mode in ("body", "headers"):
    _srv, _port, _stop = _drip_server(_mode)
    _t0 = _time.monotonic()
    _b, _c, _e = ds.http_probe("127.0.0.1", _port, 0.5, 0)
    _dt = _time.monotonic() - _t0
    check(f"slow-drip {_mode}: probe ends at the deadline and counts as errored",
          _e is True and 1.3 <= _dt <= 4.0, f"errored={_e} elapsed={_dt:.2f}s")
    _hit = False
    try:
        ds._fetch("127.0.0.1", _port, "/", 0.5, 65536)
    except ds.ProbeDeadline:
        _hit = True
    except Exception:
        _hit = False
    check(f"slow-drip {_mode}: _fetch raises ProbeDeadline", _hit)
    _stop.set(); _srv.close()
ds.PROBE_DEADLINE_MIN = ORIG["PROBE_DEADLINE_MIN"]
_b, _c, _e = ds.http_probe("127.0.0.1", p_big, 2.0, 0)
check("a normal server is unaffected by the deadline", _c == "Danfoss StoreView" and not _e)

print("Shodan lookup is limited to your own range")
_want_q = "net:8.8.8.0/28 port:80,443,8080,8443,3080,3443"
check("scope query is built from fixed parts", ds.shodan_scope_query("8.8.8.0/28", True) == _want_q)
def _refuses(net, authorized):
    try:
        ds.shodan_scope_query(net, authorized); return False
    except ValueError:
        return True
check("public range without --authorized is refused", _refuses("8.8.8.0/28", False))
check("private range is refused", _refuses("192.168.1.0/24", True))
check("invalid range is refused", _refuses("not-a-net", True) and _refuses('8.8.8.0/28 OR "x"', True))
check("range over the cap is refused", _refuses("8.0.0.0/8", True))
_urls = []
def _shodan_fake(payload):
    def fake(req, timeout=10):
        _urls.append(req.full_url); return _FakeResp(json.dumps(payload))
    return fake
_one = {"matches": [{"ip_str": "8.8.8.5", "port": 80, "data": "HTTP/1.1 200 OK StoreView", "org": "Mine"}], "total": 1}
ds.urllib.request.urlopen = _shodan_fake(_one)
_res, _ok, _trunc, _outside = ds.shodan_lookup("KEY", "8.8.8.0/28", True)
_sent = ds.urllib.parse.parse_qs(ds.urllib.parse.urlsplit(_urls[-1]).query).get("query", [""])[0]
check("lookup sends exactly the scoped query", _sent == _want_q, f"sent={_sent}")
check("the tool has no unscoped Shodan search: the only query path is the scoped lookup", not hasattr(ds, "query_shodan"))
check("lookup returns the match, complete", _ok and not _trunc and _res and _res[0]["controller"] == "Danfoss StoreView")
_saved_env = os.environ.pop("SHODAN_API_KEY", None)
_rc, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28", "--authorized"])
check("shodan lookup success exits 0", _rc == 0, f"rc={_rc}")
ds.urllib.request.urlopen = _shodan_fake(dict(_one, total=5))
_res, _ok, _trunc, _outside = ds.shodan_lookup("KEY", "8.8.8.0/28", True)
check("more matches than the page holds -> truncated", _ok and _trunc)
_rc, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28", "--authorized"])
check("truncated shodan result exits 1 and says so", _rc == 1 and "incomplete" in _o, f"rc={_rc}")
_n_before = len(_urls)
_rc1, _o = run_main(["shodan", "--api-key", "KEY"])
_rc2, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28"])
_rc3, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28", "--authorized", "--query", "x"])
_rc4, _o = run_main(["shodan", "--net", "8.8.8.0/28", "--authorized"])
check("shodan without --net exits 1", _rc1 == 1, f"rc={_rc1}")
check("shodan without --authorized exits 1", _rc2 == 1, f"rc={_rc2}")
check("shodan --query is gone (exit 1)", _rc3 == 1, f"rc={_rc3}")
check("shodan without an API key exits 1", _rc4 == 1, f"rc={_rc4}")
_n_before_o = len(_urls)
_rc5, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28", "--authorized", "-o", str(TMP)])
check("shodan refuses a bad -o path before the query is sent (exit 1, no request)",
      _rc5 == 1 and len(_urls) == _n_before_o, f"rc={_rc5} requests={len(_urls) - _n_before_o}")
check("refused shodan runs send no request", len(_urls) == _n_before, f"extra={len(_urls) - _n_before}")
ds.urllib.request.urlopen = _orig_urlopen
if _saved_env is not None:
    os.environ["SHODAN_API_KEY"] = _saved_env

print("Suricata rules")
_rules_ok = ds.install_suricata_rules()
_rule_path = TMP / "data" / "rules" / ds.SURICATA_RULE_FILE
_rule_txt = _rule_path.read_text() if _rule_path.exists() else ""
check("install returns True and writes the file", _rules_ok is True and bool(_rule_txt))
check("rule messages use the project's own prefix, no borrowed ET prefix, no CVE id",
      "DANFOSS-SHIELD" in _rule_txt and "ET EXPLOIT" not in _rule_txt and "CVE-" not in _rule_txt, _rule_txt[:200])
def _write_fail(path, text):
    raise OSError("disk full")
_rc, _o = run_main(["--install-suricata"], {"_safe_write_text": _write_fail})
check("failed rule write exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["--install-suricata"])
check("rule install exits 0 and warns the rules are not confirmed loaded", _rc == 0 and "NOT confirmed loaded" in _o, f"rc={_rc}")
_rc, _o = run_main(["--remove-suricata"])
check("rule removal exits 0 and removes the file", _rc == 0 and not _rule_path.exists(), f"rc={_rc}")

print("A missing firewall tool is an error, not a traceback")
def _missing_tool(cmd, **kw):
    raise FileNotFoundError(cmd[0])
ds.subprocess.run = _missing_tool
try:
    _started = ds._run(["nft", "add", "table", "inet", "danfoss_shield"], dry_run=False)
    _legacy_crashed = False
    try:
        ds.remove_legacy_input_rules("nftables", dry_run=True)
    except Exception:
        _legacy_crashed = True
finally:
    ds.subprocess.run = REAL_RUN
check("_run returns False when the tool cannot be started", _started is False)
check("the INPUT-chain cleanup survives a missing nft", _legacy_crashed is False)
def _raise_oserror(ips, wan, backend, dry_run, force, backup, routed=False):
    raise OSError("tool vanished")
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run", "--wan", "eth0"],
                   {"apply_firewall_rules": _raise_oserror, "detect_firewall_backend": lambda p: "nftables"})
check("an OS error during fix exits 1 with a message", _rc == 1 and "tool vanished" in _o, f"rc={_rc}")

print("A slow TLS handshake cannot stall a probe")
def _tls_drip_server():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)
    stop = threading.Event()
    def serve_one(conn):
        try:
            conn.settimeout(2)
            try:
                conn.recv(4096)
            except OSError:
                pass
            conn.sendall(b"\x16\x03\x03\x40\x00")
            for _ in range(600):
                if stop.is_set():
                    break
                conn.sendall(b"\x00")
                stop.wait(0.1)
        except OSError:
            pass
        finally:
            conn.close()
    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve_one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1], stop
_tsrv, _tport, _tstop = _tls_drip_server()
ds.SSL_PORTS = (_tport,)
ds.PROBE_DEADLINE_MIN = 6.0
ds.ssl.create_default_context()
_t0 = _time.monotonic()
_b, _c, _e = ds.http_probe("127.0.0.1", _tport, 0.5, 0)
_dt = _time.monotonic() - _t0
check("slow-drip TLS handshake: the probe ends at the normal timeout (before the deadline) and counts as errored",
      _e is True and _dt < 4.0, f"errored={_e} elapsed={_dt:.2f}s")
_t0 = _time.monotonic()
_raised = None
try:
    ds._fetch("127.0.0.1", _tport, "/", 0.5, 65536)
except Exception as _ex:
    _raised = type(_ex).__name__
_dt2 = _time.monotonic() - _t0
check("slow-drip TLS handshake: _fetch raises a timeout, not the watchdog and not a protocol error",
      _raised in ("TimeoutError", "timeout") and _dt2 < 4.0, f"raised={_raised} elapsed={_dt2:.2f}s")
_tstop.set(); _tsrv.close()
ds.SSL_PORTS = ORIG["SSL_PORTS"]
ds.PROBE_DEADLINE_MIN = ORIG["PROBE_DEADLINE_MIN"]

print("The WAN name is checked inside fix itself")
_ran = []
ds._run = lambda cmd, dry_run, quiet_fail=False: (_ran.append(list(cmd)) or True)
ds.default_gateways = lambda: ([], True)
ds.host_forwards = lambda v6: True
_real_listdir2 = os.listdir
os.listdir = lambda path=".": ["lo", "eth0", "6in4-wan"] if str(path) == "/sys/class/net" else _real_listdir2(path)
try:
    _refused_wan = False
    try:
        ORIG["apply_firewall_rules"](["192.168.1.5"], "eth0;flush ruleset", "nftables", True, False, False)
    except ValueError:
        _refused_wan = True
    check("apply_firewall_rules refuses an unsafe WAN name before any command", _refused_wan and not _ran, f"ran={_ran}")
    _ran.clear()
    _summ = ORIG["apply_firewall_rules"](["192.168.1.5"], "6in4-wan", "nftables", True, False, False)
    _rule = [c for c in _ran if c[:3] == ["nft", "add", "rule"]]
    check("nft rule passes the WAN name quoted", len(_rule) == 1 and '"6in4-wan"' in _rule[0] and _summ["added"] == 1, f"rule={_rule}")
    _ran.clear()
    ORIG["apply_firewall_rules"](["192.168.1.5"], "eth0", "iptables", True, False, False)
    _ipt = [c for c in _ran if c[:1] == ["iptables"] and "-I" in c]
    check("iptables rule passes the WAN name as its own argument, unquoted", len(_ipt) == 1 and _ipt[0][_ipt[0].index("-i") + 1] == "eth0", f"cmd={_ipt}")
finally:
    os.listdir = _real_listdir2
    for _n in ("_run", "default_gateways", "host_forwards"):
        setattr(ds, _n, ORIG[_n])

print("Default route without a named interface")
check("nexthop-group default (no dev) -> refused, even with an IPv6 default on eth0",
      isinstance(_detect("default nhid 10 proto static\n", "default via fe80::1 dev eth0\n"), ValueError))
check("multipath default with nexthop lines on two devices -> refused",
      isinstance(_detect("default proto static\n\tnexthop via 10.0.0.1 dev eth0 weight 1\n\tnexthop via 10.1.0.1 dev eth1 weight 1\n", ""), ValueError))
check("multipath default with nexthop lines on one device is used",
      _detect("default proto static\n\tnexthop via 10.0.0.1 dev eth0 weight 1\n\tnexthop via 10.0.0.2 dev eth0 weight 1\n", "") == "eth0")

check("a no-interface default beside a separate multipath default is still refused",
      isinstance(_detect("default nhid 10 proto static\ndefault proto static\n\tnexthop via 10.0.0.1 dev eth0 weight 1\n\tnexthop via 10.0.0.2 dev eth0 weight 1\n", ""), ValueError))
check("a blank line in the route output does not crash",
      _detect("\ndefault via 192.168.1.1 dev eth0 proto dhcp metric 100\n\n", "default via fe80::1 dev eth0 proto ra metric 100 pref medium\n") == "eth0")

print("IPv6 detection")
_real_exists, _real_isdir = os.path.exists, os.path.isdir
def _proc(exists_if, isdir_net):
    os.path.exists = lambda p: exists_if if str(p) == "/proc/net/if_inet6" else _real_exists(p)
    os.path.isdir = lambda p: isdir_net if str(p) == "/proc/net" else _real_isdir(p)
    try:
        return ORIG["ipv6_enabled"]()
    finally:
        os.path.exists, os.path.isdir = _real_exists, _real_isdir
check("IPv6 file present -> enabled", _proc(True, True) is True)
check("/proc/net present without the IPv6 file -> disabled", _proc(False, True) is False)
check("/proc not mounted -> treated as enabled (ip6tables is still asked)", _proc(False, False) is True)

print("Rollback on a host with IPv6 off")
ds.is_root = lambda: True
_st6 = {"ip6_fail_only": True}
def _rb6(cmd, **kw):
    c = list(cmd)
    _st6.setdefault("log", []).append(" ".join(c))
    if c[0] == "ip6tables" and c[1] == "-S":
        if kw.get("check"):
            raise subprocess.CalledProcessError(3, c, "", "can't initialize ip6tables table")
        return subprocess.CompletedProcess(c, 3, "", "")
    return subprocess.CompletedProcess(c, 0, "", "")
ds.subprocess.run = _rb6
try:
    ds.ipv6_enabled = lambda: False
    _s_off = ds.rollback_all(dry_run=False)
    _asked6_off = any(x.startswith("ip6tables -S") for x in _st6["log"])
    _st6["log"] = []
    ds.ipv6_enabled = lambda: True
    _s_on = ds.rollback_all(dry_run=False)
finally:
    ds.subprocess.run = REAL_RUN
    ds.ipv6_enabled = lambda: True
    ds.is_root = lambda: False
check("IPv6 off: ip6tables is not asked and rollback reports no failure", _s_off["failed"] == 0 and not _asked6_off, f"summ={_s_off}")
check("IPv6 on: an ip6tables listing failure still counts", _s_on["failed"] >= 1, f"summ={_s_on}")

print("Fixture honours its own state")
ds.is_root = lambda: True
_stf = {"nft": False, "ipt": False, "nft_table": False, "nft_delete_ok": True, "ipt_fwd_rule": False, "ipt_delete_ok": True, "log": []}
ds.subprocess.run = fake_run_factory(_stf)
try:
    _sf = ds.rollback_all(dry_run=False)
finally:
    ds.subprocess.run = REAL_RUN
    ds.is_root = lambda: False
check("no nft and no iptables in the fixture -> backends 0", _sf.get("backends") == 0, f"summ={_sf}")

print("Timer install errors exit 1, no traceback")
with _as_root_on_linux(TMP / "units-fail"):
    _rc, _o = run_main(["--install-timer"], {"_safe_write_text": _write_fail})
check("failed unit write exits 1 with a message", _rc == 1 and "timer was not installed" in _o, f"rc={_rc} out={_o[-200:]}")

print("Suricata rule has no unverified classtype")
ds.install_suricata_rules()
_rt = _rule_path.read_text() if _rule_path.exists() else ""
check("rules carry no classtype keyword", bool(_rt) and "classtype" not in _rt, _rt[:200])
check("rules still carry msg, content, sid and rev", all(k in _rt for k in ('msg:"DANFOSS-SHIELD', 'content:"/xml.cgi?action=getauth"', "sid:9900001", "sid:9900002", "rev:2")))
ds.remove_suricata_rules()

import errno as _errno, shutil as _shutil, ssl as _ssl

def _with_apply_env(fn, gateways=((), True), names=("lo", "eth0"), own=((), True)):
    ran = []
    saved = {n: getattr(ds, n) for n in ("_run", "default_gateways", "host_forwards", "host_addresses")}
    ds.host_addresses = lambda: ([ds.ipaddress.ip_address(a) for a in own[0]], own[1])
    real_ld = os.listdir
    ds._run = lambda cmd, dry_run, quiet_fail=False: (ran.append(list(cmd)) or True)
    ds.default_gateways = lambda: ([ds.ipaddress.ip_address(g) for g in gateways[0]], gateways[1])
    ds.host_forwards = lambda v6: True
    os.listdir = lambda path=".": list(names) if str(path) == "/sys/class/net" else real_ld(path)
    try:
        try:
            return fn(), ran
        except Exception as ex:
            return ex, ran
    finally:
        os.listdir = real_ld
        for n, v in saved.items():
            setattr(ds, n, v)
_real_apply = ORIG["apply_firewall_rules"]

print("--routed accepts a routed public address and nothing else")
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.8"], "eth0", "nftables", True, False, False))
check("public target without --routed is refused, and the message names --routed", isinstance(_r, ValueError) and "--routed" in str(_r) and not _ran)
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.8"], "eth0", "nftables", True, False, False, routed=True))
check("public target with routed=True is applied", isinstance(_r, dict) and _r["added"] == 1 and any("8.8.8.8" in c for c in _ran), f"r={_r}")
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.8"], "eth0", "nftables", True, False, False, routed=True), gateways=(("8.8.8.8",), True))
check("--routed does not switch off the gateway check", isinstance(_r, ValueError) and "gateway" in str(_r) and not _ran, f"r={_r}")
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.8"], "eth0;x", "nftables", True, False, False, routed=True))
check("--routed does not switch off WAN validation", isinstance(_r, ValueError) and not _ran)
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.8"], "eth0", "nftables", True, True, False))
check("--force does not let a public target through without --routed",
      isinstance(_r, ValueError) and "--routed" in str(_r) and not _ran, f"r={_r}")
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.1"], "eth0", "nftables", True, True, False),
                           gateways=(("192.168.1.1",), True))
check("--force still allows a default-gateway target", isinstance(_r, dict) and _r["added"] == 1, f"r={_r}")
_seen = {}
def _rec_apply_kw(ips, wan, backend, dry_run, force, backup, routed=False):
    _seen["routed"] = routed; _seen["ips"] = list(ips); return _fix_summary(len(ips))
_rp = {"apply_firewall_rules": _rec_apply_kw, "resolve_wan": lambda e, c: "eth0", "detect_firewall_backend": lambda p: "nftables"}
_rc, _o = run_main(["fix", "8.8.8.8", "--routed", "--dry-run"], _rp)
check("fix --routed on a public address still needs --authorized", _rc == 1 and not _seen, f"rc={_rc}")
_rc, _o = run_main(["fix", "8.8.8.8", "--routed", "--authorized", "--dry-run"], _rp)
check("fix --routed --authorized passes routed through", _rc == 0 and _seen.get("routed") is True and _seen.get("ips") == ["8.8.8.8"], f"rc={_rc} seen={_seen}")

print("Only rules with our exact tag are touched")
def _tag_run(cmd, **kw):
    c = list(cmd)
    out = ""
    if c[0] == "iptables" and c[1] == "-S" and c[2] == "FORWARD":
        out = ("-A FORWARD -i eth0 -d 192.168.1.5 -m comment --comment danfoss_shield -j DROP\n"
               "-A FORWARD -i eth0 -d 192.168.1.6 -m comment --comment danfoss_shield_custom -j DROP\n"
               "-A FORWARD -i eth0 -d 192.168.1.7 -m comment --comment \"my danfoss_shield note\" -j DROP\n")
    elif c[:3] == ["nft", "list", "chain"]:
        out = ('\t\tiifname "eth0" ip daddr 192.168.1.5 ct state new counter packets 0 bytes 0 drop comment "danfoss_shield2"\n'
               '\t\tiifname "eth0" ip daddr 192.168.1.9 ct state new counter packets 0 bytes 0 drop comment "danfoss_shield"\n')
    return subprocess.CompletedProcess(c, 0, out, "")
_deleted = []
ds.subprocess.run = _tag_run
ds._run = lambda cmd, dry_run, quiet_fail=False: (_deleted.append(list(cmd)) or True)
try:
    _removed, _failed = ds.remove_iptables_tagged(["FORWARD"], False)
finally:
    ds.subprocess.run = REAL_RUN
    ds._run = ORIG["_run"]
_del_targets = sorted(c[c.index("-d") + 1] for c in _deleted if c[0] == "iptables")
check("rollback deletes only the rule whose comment is exactly ours", _del_targets == ["192.168.1.5"] and _removed >= 1, f"deleted={_del_targets}")
_look = ds.nft_present(list(ds._nft_items({"nftables": [
    {"table": {"family": "inet", "name": "danfoss_shield"}},
    {"chain": {"family": "inet", "table": "danfoss_shield", "name": "forward", "type": "filter", "hook": "forward"}},
    {"rule": {"family": "inet", "table": "danfoss_shield", "chain": "forward", "comment": "danfoss_shield2", "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.168.1.5"}},
        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"counter": None}, {"drop": None}]}},
    {"rule": {"family": "inet", "table": "danfoss_shield", "chain": "forward", "comment": "danfoss_shield", "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.168.1.9"}},
        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"counter": None}, {"drop": None}]}}]})))
check("a rule tagged with a look-alike comment does not count as ours (nft)",
      _look[1] == {("192.168.1.9", "eth0")} and _look[2] == {"192.168.1.5"}, f"{_look}")
check("iptables delete waits for the xtables lock", all(c[-2:] == ["-w", "5"] for c in _deleted if c[0] == "iptables"), f"{_deleted}")

print("Iptables commands wait for the lock, in a fixed position")
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5", "fd00::5"], "eth0", "iptables", True, False, False))
_ins = [c for c in _ran if "-I" in c]
check("iptables and ip6tables inserts end with -w 5", len(_ins) == 2 and all(c[-2:] == ["-w", "5"] for c in _ins) and {c[0] for c in _ins} == {"iptables", "ip6tables"}, f"{_ins}")
_listed = []
def _list_run(cmd, **kw):
    _listed.append((list(cmd), kw.get("timeout"))); return subprocess.CompletedProcess(list(cmd), 0, "", "")
ds.subprocess.run = _list_run
try:
    ds.remove_iptables_tagged(["FORWARD"], True)
finally:
    ds.subprocess.run = REAL_RUN
check("iptables list calls end with -w 5", bool(_listed) and all(c[-2:] == ["-w", "5"] for c, _t in _listed), f"{[c for c, _t in _listed]}")
check("every external command gets the command timeout", bool(_listed) and all(t == ds.CMD_TIMEOUT for _c, t in _listed))

print("A hung external command is a failure, not a hang")
def _hang_run(cmd, **kw):
    raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 0))
ds.subprocess.run = _hang_run
try:
    _started = ds._run(["nft", "add", "table", "inet", "danfoss_shield"], dry_run=False)
    _state = ds.nft_table_state()
    _gws, _known = ds.default_gateways()
    _det = None
    try:
        ds.auto_detect_wan_interface()
    except ValueError as _ex:
        _det = _ex
    ds.is_root = lambda: True
    try:
        _rb = ds.rollback_all(dry_run=False)
    except Exception as _ex:
        _rb = _ex
finally:
    ds.subprocess.run = REAL_RUN
    ds.is_root = lambda: False
check("_run returns False when the command times out", _started is False)
check("nft_table_state is 'error' when nft hangs", _state == "error")
check("default_gateways reports 'unknown' when ip hangs", _gws == [] and _known is False)
check("auto-detect refuses when ip hangs", isinstance(_det, ValueError))
check("rollback with hanging tools ends as an error or a counted failure, never as success",
      isinstance(_rb, OSError) or (isinstance(_rb, dict) and (_rb["failed"] >= 1 or _rb.get("backends") == 0)), f"rb={_rb}")

print("Gateway self-lockout check")
def _gw_run(v4, v6, fail=False):
    def fake(cmd, **kw):
        if fail:
            raise FileNotFoundError("ip")
        return subprocess.CompletedProcess(list(cmd), 0, v6 if "-6" in cmd else v4, "")
    return fake
ds.subprocess.run = _gw_run("default via 192.168.1.1 dev eth0\ndefault via 192.168.2.1 dev eth1 metric 200\n", "default via fe80::1 dev eth0 proto ra\n")
try:
    _gws, _known = ds.default_gateways()
finally:
    ds.subprocess.run = REAL_RUN
check("all IPv4 and IPv6 default gateways are found", sorted(str(g) for g in _gws) == ["192.168.1.1", "192.168.2.1", "fe80::1"] and _known is True, f"{_gws}")
ds.subprocess.run = _gw_run("", "", fail=True)
try:
    _gws, _known = ds.default_gateways()
finally:
    ds.subprocess.run = REAL_RUN
check("gateways are reported unknown when ip is missing", _gws == [] and _known is False)
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.2.1"], "eth0", "nftables", True, False, False), gateways=(("192.168.1.1", "192.168.2.1"), True))
check("a second default gateway is protected too", isinstance(_r, ValueError) and "gateway" in str(_r) and not _ran)
_r, _ran = _with_apply_env(lambda: _real_apply(["fd00::1"], "eth0", "nftables", True, False, False), gateways=(("fd00:0:0:0::1",), True))
check("an IPv6 gateway written another way is still recognised", isinstance(_r, ValueError) and not _ran)
_gw_log = io.StringIO()
_gw_handler = ds.logging.StreamHandler(_gw_log); ds.logger.addHandler(_gw_handler)
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5"], "eth0", "nftables", True, False, False), gateways=((), False))
ds.logger.removeHandler(_gw_handler)
check("unknown gateways: the run continues but says the check could not run", isinstance(_r, dict) and "could not be read" in _gw_log.getvalue(), _gw_log.getvalue()[:200])

print("Every target is validated before anything changes")
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5", "fe80::1%eth0"], "eth0", "nftables", True, False, False))
check("a zoned link-local target aborts before any command", isinstance(_r, ValueError) and not _ran, f"r={_r} ran={_ran}")
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5", "not-an-ip"], "eth0", "nftables", True, False, False))
check("an invalid address aborts before any command", isinstance(_r, ValueError) and not _ran)
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5", "::ffff:192.168.1.6"], "eth0", "nftables", True, False, False))
check("a mapped address aborts before any command", isinstance(_r, ValueError) and not _ran)
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.001.5" if False else "192.168.1.5", "192.168.1.5"], "eth0", "nftables", True, False, False))
check("duplicate targets become one rule", isinstance(_r, dict) and _r["added"] == 1, f"r={_r}")

print("Exit 3 means needs-root only")
def _raise_perm(ips, wan, backend, dry_run, force, backup, routed=False):
    raise PermissionError("[Errno 13] Permission denied: '/somewhere/backup.rules'")
def _raise_root(ips, wan, backend, dry_run, force, backup, routed=False):
    raise ds.NeedsRoot("Firewall modification requires root privileges (run with sudo).")
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run", "--wan", "eth0"], {"apply_firewall_rules": _raise_perm, "detect_firewall_backend": lambda p: "nftables"})
check("an ordinary permission error exits 1", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["fix", "192.168.1.5", "--dry-run", "--wan", "eth0"], {"apply_firewall_rules": _raise_root, "detect_firewall_backend": lambda p: "nftables"})
check("a needs-root refusal exits 3", _rc == 3, f"rc={_rc}")
def _export_denied(results, path, report=None):
    raise PermissionError("[Errno 13] Permission denied: 'out.json'")
_rc, _o = run_main(["scan", "192.168.1.0/30", "-o", "out.json"], {"scan_targets": _scan_stub([]), "export_results": _export_denied})
check("an unwritable output file exits 1, not 3", _rc == 1, f"rc={_rc}")

print("Text from devices and from Shodan cannot drive the terminal")
check("clean_text replaces control characters", ds.clean_text("ok\x1b[31mred\x07\r\nend") == "ok?[31mred???end")
check("clean_text caps the length and leaves non-strings alone", len(ds.clean_text("x" * 5000)) == ds.TEXT_LIMIT and ds.clean_text(80) == 80)
def _esc_server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/" else 403); self.end_headers()
            self.wfile.write(b"\x1b]0;owned\x07<html>Danfoss StoreView\x1b[2J</html>")
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]
ds.PORTS = [_esc_server()]
r = ds.scan_host("127.0.0.1", 2.0, 0)
ds.PORTS = ORIG["PORTS"]
check("the stored page snippet has no control characters", r is not None and r["body_snippet"] and not any(ord(ch) < 32 or ord(ch) == 127 for ch in r["body_snippet"]), f"r={r}")

print("Shodan results are checked against --net by the tool itself")
_mixed = {"matches": [{"ip_str": "8.8.8.5", "port": 80, "data": "StoreView", "org": "Mine\x1b[31m"},
                      {"ip_str": "9.9.9.9", "port": 80, "data": "StoreView", "org": "Someone else"},
                      {"ip_str": "not-an-ip", "port": "80", "data": 5, "org": None},
                      "garbage"], "total": 4}
ds.urllib.request.urlopen = _shodan_fake(_mixed)
_saved_env2 = os.environ.pop("SHODAN_API_KEY", None)
try:
    _res, _ok, _trunc, _outside = ds.shodan_lookup("KEY", "8.8.8.0/28", True)
    _rc, _o = run_main(["shodan", "--api-key", "KEY", "--net", "8.8.8.0/28", "--authorized"])
    ds.SHODAN_MAX_BYTES, _cap = 10, ds.SHODAN_MAX_BYTES
    try:
        _big_res, _big_ok, _bt, _bo = ds.shodan_lookup("KEY", "8.8.8.0/28", True)
    finally:
        ds.SHODAN_MAX_BYTES = _cap
finally:
    ds.urllib.request.urlopen = _orig_urlopen
    if _saved_env2 is not None:
        os.environ["SHODAN_API_KEY"] = _saved_env2
check("results outside --net are dropped and counted", _ok and [r["ip"] for r in _res] == ["8.8.8.5"] and _outside == 2, f"res={_res} outside={_outside}")
check("an org name with escape codes is cleaned", "\x1b" not in _res[0]["org"])
check("a lookup that returned out-of-range results exits 1 and never prints them", _rc == 1 and "9.9.9.9" not in _o and "outside" in _o, f"rc={_rc}")
check("an oversized Shodan answer is refused", _big_res is None and _big_ok is False)
check("multicast, reserved and unspecified ranges are refused", _refuses("224.0.0.0/24", True) and _refuses("240.0.0.0/24", True) and _refuses("0.0.0.0/32", True))

print("Not being root is reported as exit 3 before anything else can fail")
_blocked = TMP / "blocked-file"
_blocked.write_text("x")
_nr = {"data_dir": lambda: _blocked / "data", "log_file": lambda: _blocked / "data" / "danfoss-shield.log",
       "detect_firewall_backend": lambda p: "nftables", "_tool_present": lambda t: True}
with contextlib.redirect_stderr(io.StringIO()):
    _rc_rb, _o_rb = run_main(["fix", "--rollback"], _nr)
    _rc_ap, _o_ap = run_main(["fix", "192.168.1.5", "--wan", "eth0"], _nr)
check("non-root rollback exits 3 even when the data dir cannot be created", _rc_rb == 3 and "fix --rollback needs root on the gateway" in _o_rb, f"rc={_rc_rb} out={_o_rb[-200:]}")
check("non-root apply exits 3 even when the data dir cannot be created", _rc_ap == 3 and "fix needs root on the gateway" in _o_ap, f"rc={_rc_ap} out={_o_ap[-200:]}")
check("a data folder that cannot be made gives one warning, not a second log-file warning",
      "not using data dir" in _o_ap and "not logging to" not in _o_ap, _o_ap[-300:])
ds.setup_logging(verbose=False, quiet=False, no_color=True)

print("One fix or rollback at a time")
try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None
if _fcntl is None:
    skip("lock is POSIX-only")
else:
    (TMP / "data").mkdir(parents=True, exist_ok=True)
    _lfd = os.open(str(TMP / "data" / "fix.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    _fcntl.flock(_lfd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    _rb_stub = {"rollback_all": lambda dry: {"removed": 1, "failed": 0, "backends": 1, "saved_files": []},
                "is_root": lambda: True}
    _rc_locked, _o_locked = run_main(["fix", "--rollback"], _rb_stub)
    _rc_dry, _o = run_main(["fix", "--rollback", "--dry-run"], _rb_stub)
    _rc_nonroot, _o = run_main(["fix", "--rollback"], dict(_rb_stub, is_root=lambda: False))
    os.close(_lfd)
    _rc_free, _o = run_main(["fix", "--rollback"], _rb_stub)
    check("a non-root run does not touch the lock (the root check answers first)", _rc_nonroot == 0, f"rc={_rc_nonroot}")
    check("a second run is refused while the lock is held", _rc_locked == 1 and "Another danfoss-shield" in _o_locked, f"rc={_rc_locked}")
    check("a dry-run does not need the lock", _rc_dry == 0, f"rc={_rc_dry}")
    check("the lock is free again afterwards", _rc_free == 0, f"rc={_rc_free}")

print("Silent addresses are told apart from errors")
class _NoAnswerConn:
    sock = None
    def __init__(self, exc): self.exc = exc; self.closed = False
    def connect(self): raise self.exc
    def close(self): self.closed = True
def _state_for(exc):
    conn = _NoAnswerConn(exc)
    ds._connect = lambda h, p, t: conn
    try:
        return ds.probe_port("192.0.2.1", 80, 1.0, 0)[2], conn.closed
    finally:
        ds._connect = ORIG["_connect"]
check("a connect timeout is 'silent'", _state_for(TimeoutError("timed out")) == ("silent", True))
check("host unreachable is 'silent'", _state_for(OSError(_errno.EHOSTUNREACH, "No route to host")) == ("silent", True))
check("network unreachable is 'silent'", _state_for(OSError(_errno.ENETUNREACH, "Network is unreachable")) == ("silent", True))
check("a refused connect is 'refused'", _state_for(ConnectionRefusedError("refused")) == ("refused", True))
check("a reset connect is 'error', not silent", _state_for(ConnectionResetError("reset")) == ("error", True))
check("a TLS failure after the TCP connect is 'error', not silent", ds.probe_port("127.0.0.1", p_err, 1.0, 0)[2] == "error")
ds._connect = lambda h, p, t: _NoAnswerConn(TimeoutError("timed out"))
r = ds.scan_host("192.0.2.1", 1.0, 0)
ds._connect = ORIG["_connect"]
check("a host that never answers on any port is marked silent", r is not None and r.get("probe_error") and r.get("silent") is True, f"r={r}")
_mix = {"n": 0}
def _mixed_connect(h, p, t):
    _mix["n"] += 1
    return _NoAnswerConn(TimeoutError("timed out") if _mix["n"] % 2 else ConnectionResetError("reset"))
ds._connect = _mixed_connect
r = ds.scan_host("192.0.2.1", 1.0, 0)
ds._connect = ORIG["_connect"]
check("a host with silent AND errored ports is not marked silent", r is not None and r.get("probe_error") and r.get("silent") is False, f"r={r}")
check("nothing_answered ignores this host's own address", ds.nothing_answered({"total": 9, "silent": 8, "own": 1})
      and not ds.nothing_answered({"total": 9, "silent": 7, "own": 1}) and not ds.nothing_answered({"total": 1, "silent": 0, "own": 1}))
check("scan_self_addresses includes loopback", {"127.0.0.1", "::1"} <= ds.scan_self_addresses())
_orig_ha = ds.scan_self_addresses
ds.scan_self_addresses = lambda: {"192.168.1.2"}
_calls = []
_orig_sh = ds.scan_host
ds.scan_host = lambda ip, t, r: (_calls.append(ip), None if ip == "192.168.1.2" else {"ip": ip, "port": None, "controller": "", "auth": ds.AUTH_UNKNOWN, "timestamp": "", "body_snippet": "", "probe_error": True, "silent": True})[1]
_res, _meta = ds.scan_targets(["192.168.1.0/29"], 4, 1.0, 0, 256)
ds.scan_host = _orig_sh
ds.scan_self_addresses = _orig_ha
check("scan_targets counts this host's own address in meta", _meta.get("own") == 1 and ds.nothing_answered(_meta), f"meta={_meta}")
_sent = []
_orig_fetch = ds._fetch
ds._fetch = lambda *a, **k: (_sent.append(a), (200, b""))[1]
ds.stop_scan.set()
_p = ds.probe_port("192.0.2.1", 80, 1.0, 0)
_a = ds.check_auth_endpoint("192.0.2.1", 80, "Danfoss", 1.0, 0)
ds.stop_scan.clear()
ds._fetch = _orig_fetch
check("no request after a stop during the rate-limit wait", _sent == [] and _p[2] == ds.PORT_ERROR and _a == ds.AUTH_UNKNOWN, f"sent={len(_sent)}")
ds.next_request_slot = 10 ** 9
_orig_sh = ds.scan_host
ds.scan_host = lambda ip, t, r: None
ds.scan_targets(["192.168.1.1"], 1, 1.0, 0, 256)
ds.scan_host = _orig_sh
check("scan_targets resets the rate-limit schedule", ds.next_request_slot < 10 ** 9, f"slot={ds.next_request_slot}")
_c = ds._connect("192.0.2.1", 443, 1.0)
check("TLS probe context is bare: no CA store loaded, no verification", _c._context.verify_mode == ds.ssl.CERT_NONE
      and not _c._context.check_hostname and _c._context.cert_store_stats()["x509_ca"] == 0)
_c.close()
_src_text = Path(SRC).read_text(encoding="utf-8")
check("--silent-ok help names the floor", "a run where none answered still fails" in _src_text)
check("a dry run says what it would add", '"would_add": "would be added"' in _src_text
      and "'would be added' if dry_run else 'added and read back'" in _src_text)
check("plural() names one and many", ds.plural(1, "address", "addresses") == "1 address"
      and ds.plural(2, "address", "addresses") == "2 addresses" and ds.plural(0, "target") == "0 targets")
_hp = ds.build_parser(ds.load_config())
check("every option and argument of every command has help text",
      all(a.help for p in _hp for a in p._actions if not isinstance(a, ds.argparse._SubParsersAction)))
_hb = io.StringIO()
with contextlib.redirect_stdout(_hb):
    try:
        _hp[2].parse_args(["--help"])
    except SystemExit:
        pass
check("fix --help says what --force allows",
      "Rebuild our rules as one set (never a duplicate), and allow a target that is a default gateway of this host"
      in " ".join(_hb.getvalue().split()), _hb.getvalue()[:400])
_cfgp = ds.config_file()
_cfgp.parent.mkdir(parents=True, exist_ok=True)
_cfg_had = _cfgp.read_bytes() if _cfgp.exists() else None
_cfgp.write_text("[danfoss-shield]\nsubnet = 192.168.1.0/24 %%eth0 %%(x)s\n", encoding="ascii")
_hb3 = io.StringIO()
try:
    _hp3 = ds.build_parser(ds.load_config())
    with contextlib.redirect_stdout(_hb3):
        try:
            _hp3[0].parse_args(["--help"])
        except SystemExit:
            pass
    _pct_ok, _pct_why = "%eth0" in _hb3.getvalue() and "%(x)s" in _hb3.getvalue(), _hb3.getvalue()[-300:]
except Exception as _ex:
    _pct_ok, _pct_why = False, f"{type(_ex).__name__}: {_ex}"
finally:
    if _cfg_had is None:
        _cfgp.unlink()
    else:
        _cfgp.write_bytes(_cfg_had)
check("a % in the configured subnet is shown in scan --help and never breaks the parser", _pct_ok, _pct_why)
_orig_gai = ds.socket.getaddrinfo
ds.socket.getaddrinfo = lambda host, port, *a, **k: [(2, 1, 6, "", (f"192.168.5.{i}", 0)) for i in range(1, 6)]
try:
    ds.resolve_target("many.example", 4)
    _capped = False
except ValueError as e:
    _capped = "over the cap" in str(e)
_ips, _ok = ds.resolve_target("many.example", 10)
ds.socket.getaddrinfo = _orig_gai
check("a hostname answer over the host cap is refused", _capped)
check("a hostname answer under the cap resolves", _ok and len(_ips) == 5)
_refused_forms = []
for _t in ("192.168.010.005", "10.1", "3232235777", "0x7f.1", "192.168.1.010", "0x", "010.1.2.3/24"):
    try:
        ds.resolve_target(_t, 1024)
    except ValueError as e:
        _refused_forms.append("plain dotted decimal" in str(e))
check("zero-padded, short and single-number IPv4 targets are refused", _refused_forms == [True] * 7, str(_refused_forms))
try:
    ds.resolve_target("10.1 x", 1024)
    _space = False
except ValueError as e:
    _space = "space" in str(e)
check("a target with a space inside is refused", _space)
check("a leading zero is refused before ipaddress reads it (old Pythons read it as decimal)",
      ds.LEADING_ZERO_RE.search("192.168.010.5") and not ds.LEADING_ZERO_RE.search("192.168.10.0"))
check("the pattern leaves hostnames alone", not ds.NUMERIC_TARGET_RE.fullmatch("cafe.example")
      and not ds.NUMERIC_TARGET_RE.fullmatch("host1") and ds.NUMERIC_TARGET_RE.fullmatch("10.1"))
check("Teredo, 6to4 and NAT64 count as public",
      not any(ds.is_local_address(a) for a in ("2001:0:4136:e378::1", "2002:c000:204::1", "64:ff9b::c000:204",
                                               "64:ff9b:1::1", "192.0.2.10", "100.64.1.1", "198.18.0.1")))
check("RFC 1918, loopback, link-local, ULA and mapped private stay local",
      all(ds.is_local_address(a) for a in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "::1",
                                           "fe80::1%eth0", "fd00::5", "::ffff:192.168.1.7")))
check("norm_ip strips zones and unmaps IPv4-mapped forms",
      ds.norm_ip("fe80::1%eth0") == "fe80::1" and ds.norm_ip("::ffff:192.168.1.2") == "192.168.1.2"
      and ds.norm_ip("not-an-ip") == "not-an-ip")
check("one other host answered: not 'nothing answered' even when our own address was silent",
      not ds.nothing_answered({"total": 255, "silent": 254, "own": 1, "silent_own": 1}))
check("every other address silent: still 'nothing answered'",
      ds.nothing_answered({"total": 255, "silent": 255, "own": 1, "silent_own": 1}))
_orig_sh = ds.scan_host
ds.scan_host = lambda ip, t, r: {"ip": ip, "all_refused": True}
_res, _meta = ds.scan_targets(["192.168.1.0/30"], 2, 1.0, 0, 256)
ds.scan_host = _orig_sh
check("hosts that refused every port are counted", _meta.get("all_refused") == 2 and _res == [], f"meta={_meta}")
check("the note says this is not proof of absence", "not proof of absence" in ds.REFUSED_NOTE)
_c = ds._connect("192.0.2.1", 443, 1.0)
check("TLS probes accept TLS 1.0 and newer", _c._context.minimum_version == ds.ssl.TLSVersion.TLSv1)
_c.close()
_d4 = Path(tempfile.mkdtemp())
_victim = _d4 / "victim.txt"
_victim.write_text("keep me")
_target = _d4 / "out.json"
try:
    os.link(_victim, _target)
    _linked = True
except OSError:
    _linked = False
ds._safe_write_text(_target, "new")
check("an existing (hard-linked) target is replaced, not written through",
      _victim.read_text() == "keep me" and _target.read_text() == "new", f"linked={_linked}")
check("no temp file is left behind", [p.name for p in _d4.iterdir() if p.name.endswith(".tmp")] == [])
_dir_target = _d4 / "a-folder"
_dir_target.mkdir()
try:
    ds._safe_write_text(_dir_target, "x")
    _dir_refused = False
except OSError:
    _dir_refused = True
check("an output path that is a folder fails and leaves no temp file",
      _dir_refused and [p.name for p in _d4.iterdir() if p.name.endswith(".tmp")] == [])
try:
    ds.check_output_path(str(_dir_target))
    _dir_early = False
except ValueError:
    _dir_early = True
check("a folder given as --output is refused before the scan", _dir_early)


import stat


def _special_refused(p):
    try:
        ds.check_output_path(str(p))
        return False
    except ValueError as e:
        return "not a regular file" in str(e)


_regular = _d4 / "old.json"
_regular.write_text("old")
check("an existing regular file at --output is accepted before the scan (the export replaces it)",
      not _special_refused(_regular) and not _special_refused(_d4 / "new.json"))
if hasattr(os, "mkfifo"):
    _fifo = _d4 / "pipe.json"
    os.mkfifo(_fifo)
    _lnk = _d4 / "lnk.json"
    _lnk.symlink_to(_regular)
    check("an existing link or FIFO at --output is refused before the scan, never replaced",
          _special_refused(_fifo) and _special_refused(_lnk))
    check("a device such as /dev/null at --output is refused before the scan", _special_refused(Path("/dev/null")))
    _rep = ds.build_report("scan", [], "t0", "t1", 0, "complete", {})
    try:
        ds.export_results([], str(_fifo), _rep)
        _fifo_export = False
    except ValueError:
        _fifo_export = True
    check("an export onto an existing FIFO is refused and the FIFO stays a FIFO",
          _fifo_export and stat.S_ISFIFO(os.lstat(_fifo).st_mode))
    _orig_root, _orig_opd = ds.is_root, ds.open_private_dir
    ds.is_root = lambda: True
    ds.open_private_dir = lambda folder: os.open(str(folder), os.O_RDONLY)
    try:
        ds.export_results([], str(_lnk), _rep)
        _root_link_export = False
    except ValueError:
        _root_link_export = True
    finally:
        ds.is_root, ds.open_private_dir = _orig_root, _orig_opd
    check("as root, an export onto an existing link is refused inside the walked folder; the link and its target stay",
          _root_link_export and _lnk.is_symlink() and _regular.read_text() == "old")
else:
    skip("an existing link or FIFO at --output is refused before the scan (POSIX)")
    skip("a device such as /dev/null at --output is refused before the scan (POSIX)")
    skip("an export onto an existing FIFO is refused (POSIX)")
    skip("as root, an export onto an existing link is refused inside the walked folder (POSIX)")


def _refuses(folder):
    try:
        os.close(ds.open_private_dir(folder))
        return False
    except ValueError:
        return True


if hasattr(os, "geteuid") and os.geteuid() != 0:
    _base = Path(tempfile.mkdtemp())
    _own = _base / "own"; _own.mkdir(); os.chmod(_own, 0o700)
    _dfd = ds.open_private_dir(_own)
    try:
        ds._safe_write_text(_own / "scan.json", "via fd", dir_fd=_dfd)
    finally:
        os.close(_dfd)
    check("writing through the walked folder works", (_own / "scan.json").read_text() == "via fd"
          and [p.name for p in _own.iterdir() if p.name.endswith(".tmp")] == [])
    _shared = _base / "shared"; _shared.mkdir(); os.chmod(_shared, 0o777)
    check("a folder others can write is refused", _refuses(_shared))
    _link = _base / "link"; _link.symlink_to(_own)
    check("a symlinked output folder is refused (no link anywhere in the path)", _refuses(_link))
    _grp = _base / "grp"; _grp.mkdir(); os.chmod(_grp, 0o775)
    _inner = _grp / "inner"; _inner.mkdir(); os.chmod(_inner, 0o700)
    check("a group-writable folder above the output folder is refused", _refuses(_inner))
    _tmpf = _base / "tool.py"; _tmpf.write_text("x")
    try:
        ds.root_only_path(_tmpf)
        _user_code = False
    except ValueError:
        _user_code = True
    check("code a normal user owns is refused for the root timer", _user_code)
    try:
        ds.check_root_dir(_own)
        _rootdir = False
    except OSError:
        _rootdir = True
    check("a unit folder that root does not own is refused", _rootdir)
else:
    skip("the folder walk and owner checks are POSIX-only")
_called = []
_orig_root, _orig_opd = ds.is_root, ds.open_private_dir
ds.is_root = lambda: True
ds.open_private_dir = lambda folder: (_called.append(str(folder)), (_ for _ in ()).throw(ValueError("refused")))[1]
try:
    ds.export_results([], str(_d4 / "x.json"), ds.build_report("scan", [], "t0", "t1", 0, "complete", {}))
    _root_export = False
except ValueError:
    _root_export = True
ds.is_root, ds.open_private_dir = _orig_root, _orig_opd
check("as root, the export goes through the folder walk", _root_export and _called == [str(_d4)])
_probed = []
def _scan_rec(*a, **k):
    _probed.append(1)
    return [], {"unresolved": [], "total": 1, "probe_errors": 0}
def _opd_refuse(folder):
    raise ValueError("refused")
_rc, _o = run_main(["scan", "192.168.1.0/30", "-o", str(_d4 / "o.json")],
                   {"scan_targets": _scan_rec, "is_root": lambda: True, "open_private_dir": _opd_refuse})
check("a refused output folder stops the run before any probe (exit 1)", _rc == 1 and not _probed, f"rc={_rc}")
def _scan_open(*a, **k):
    return ([{"ip": "192.168.1.5", "port": 80, "controller": "Danfoss", "auth": ds.AUTH_OPEN, "match": "x"}],
            {"unresolved": [], "total": 1, "probe_errors": 0})
def _export_fail(results, path, report=None):
    raise PermissionError("denied")
_rc, _o = run_main(["scan", "192.168.1.0/30", "-o", str(_d4 / "o.json")],
                   {"scan_targets": _scan_open, "export_results": _export_fail})
check("an open endpoint still exits 2 when the export fails", _rc == 2, f"rc={_rc}")
_seen_env = {}
_orig_run, _orig_root = ds.subprocess.run, ds.is_root
ds.subprocess.run = lambda cmd, **kw: (_seen_env.update(kw.get("env") or {}), types.SimpleNamespace(returncode=0))[1]
ds.is_root = lambda: True
ds._proc(["nft", "--version"])
ds.is_root = lambda: False
_seen_user = {}
ds.subprocess.run = lambda cmd, **kw: (_seen_user.update({"env": kw.get("env")}), types.SimpleNamespace(returncode=0))[1]
ds._proc(["nft", "--version"])
ds.subprocess.run, ds.is_root = _orig_run, _orig_root
check("root runs tools with the fixed system PATH and none of the caller's environment",
      _seen_env == {"PATH": ds.SAFE_PATH, "LC_ALL": "C"}, str(sorted(_seen_env)))
check("a normal user keeps their own environment", _seen_user.get("env") is None)
check("root writes timer units to /etc/systemd/system", ds.unit_dir(True) == Path("/etc/systemd/system")
      and ds.unit_dir(False) == Path.home() / ".config" / "systemd" / "user")
_q2 = []
for _bad in ("fe80::%eth0/64", "fe80::/64%eth0", "192.168.1.0/24 ", "192.168.1.0/24\x07"):
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            ds.install_systemd_timer(_bad)
        _q2.append(False)
    except SystemExit:
        _q2.append(True)
check("a subnet with a zone, whitespace or a control character is refused", _q2 == [True] * 4, str(_q2))
def _scan_stub_silent(found, silent, probe_errors=0):
    def stub(targets, workers, timeout, rate_limit, max_hosts, authorized=False):
        return list(found), {"unresolved": [], "total": 9, "probe_errors": probe_errors, "silent": silent}
    return stub
_rc, _o = run_main(["scan", "192.168.1.0/29"], {"scan_targets": _scan_stub_silent([], 5)})
check("silent addresses fail the run by default and are printed", _rc == 1 and "[NOT SEEN] 5 addresses never answered on any port (state unknown)" in _flat(_o), f"rc={_rc}")
_rc, _o = run_main(["scan", "192.168.1.0/29", "--silent-ok"], {"scan_targets": _scan_stub_silent([], 5)})
check("--silent-ok: silent addresses do not fail the run but are still printed", _rc == 0
      and "5 addresses never answered on any port (not counted as a failure because of --silent-ok)" in _flat(_o), f"rc={_rc}")
_rc, _o = run_main(["scan", "192.168.1.0/29", "--silent-ok"], {"scan_targets": _scan_stub_silent([], 5, probe_errors=1)})
check("--silent-ok does not hide real probe errors", _rc == 1, f"rc={_rc}")
_rc, _o = run_main(["check", "192.168.1.5", "--silent-ok"], {"scan_targets": _scan_stub_silent([], 1)})
check("check accepts --silent-ok", _rc == 0, f"rc={_rc}")
_open = [{"ip": "192.168.1.5", "port": 80, "controller": "Danfoss StoreView", "match": "StoreView", "auth": "open"}]
_rc, _o = run_main(["scan", "192.168.1.0/29", "--silent-ok"], {"scan_targets": _scan_stub_silent(_open, 5)})
check("--silent-ok never hides an open controller (exit 2)", _rc == 2, f"rc={_rc}")
_applied.clear()
_rc, _o = run_main(["fix", "--all", "192.168.1.0/29", "--dry-run"], dict(_fixp, scan_targets=_scan_stub_silent(_open, 3)))
check("fix --all: silent addresses make the run partial by default (exit 1, controller still blocked)", _rc == 1 and _applied == [["192.168.1.5"]], f"rc={_rc}")
_applied.clear()
_rc, _o = run_main(["fix", "--all", "192.168.1.0/29", "--dry-run", "--silent-ok"], dict(_fixp, scan_targets=_scan_stub_silent(_open, 3)))
check("fix --all --silent-ok: exit 0 when only silent addresses were incomplete", _rc == 0 and _applied == [["192.168.1.5"]], f"rc={_rc}")
_rc, _o = run_main(["fix", "--all", "192.168.1.0/29", "--dry-run", "--silent-ok"], dict(_fixp, scan_targets=_scan_stub_silent([], 3)))
check("fix --all --silent-ok with nothing found and some silent addresses exits 0", _rc == 0, f"rc={_rc}")

print("Timer command and unit file")
_argv = ds._exec_start("192.168.1.0/24", TMP / "scans")
check("the timer's scan uses --silent-ok and still parses", "--silent-ok" in _argv and ds._parse_check(_argv[2:])[0])
check("systemd specifiers and variables are escaped in ExecStart",
      ds.systemd_exec_line(["/opt/100%/py", "/home/a$b/tool.py", "scan"]) == "/opt/100%%/py '/home/a$$b/tool.py' scan",
      ds.systemd_exec_line(["/opt/100%/py", "/home/a$b/tool.py", "scan"]))

print("CSV keeps every column")
_csv2 = TMP / "union.csv"
ds.export_results([{"ip": "192.168.1.5", "port": 80, "auth": "closed"},
                   {"ip": "192.168.1.6", "port": 80, "auth": "unknown", "partial_probe": [443]}], str(_csv2))
_csv_txt = _csv2.read_text()
check("a column that only a later row has is exported", "partial_probe" in _csv_txt.splitlines()[0] and "[443]" in _csv_txt, _csv_txt)
_empty_csv = TMP / "empty.csv"
ds.export_results([], str(_empty_csv))
check("an empty result set still writes a header", _empty_csv.read_text().startswith("ip,port,controller,auth,timestamp"))

print("Numbers on the command line and in the config are validated")
_stub_ok = {"scan_targets": _scan_stub([])}
for _label, _argv in (("--timeout 0", ["scan", "10.0.0.1", "--timeout", "0"]), ("--timeout abc", ["scan", "10.0.0.1", "--timeout", "abc"]),
                      ("--timeout nan", ["scan", "10.0.0.1", "--timeout", "nan"]), ("--timeout 9999", ["scan", "10.0.0.1", "--timeout", "9999"]),
                      ("--workers 0", ["scan", "10.0.0.1", "--workers", "0"]), ("--workers 999", ["scan", "10.0.0.1", "--workers", "999"]),
                      ("--workers 2.5", ["scan", "10.0.0.1", "--workers", "2.5"]), ("--rate-limit -1", ["scan", "10.0.0.1", "--rate-limit", "-1"]),
                      ("check --timeout -3", ["check", "10.0.0.1", "--timeout", "-3"])):
    _rc, _o = run_main(_argv, _stub_ok)
    check(f"{_label} is refused with exit 1", _rc == 1 and "must be a number between" in _o, f"rc={_rc}")
_rc, _o = run_main(["scan", "10.0.0.1", "--timeout", "0.5", "--workers", "8", "--rate-limit", "0"], _stub_ok)
check("valid numbers are accepted (rate limit 0 = no limit)", _rc == 0, f"rc={_rc} {_o[-200:]}")
(TMP / "cfg").mkdir(parents=True, exist_ok=True)
_cfgf = TMP / "cfg" / "config"
_cfgf.write_text("[danfoss-shield]\ntimeout = abc\nworkers = -5\nrate_limit = 1e9\nsubnet = 10.9.8.0/24\n")
with contextlib.redirect_stderr(io.StringIO()) as _cfg_err:
    _cfg = ds.load_config()
check("junk numbers in the config fall back to defaults, good values are kept",
      _cfg["timeout"] == "3.0" and _cfg["workers"] == "30" and _cfg["rate_limit"] == "20.0" and _cfg["subnet"] == "10.9.8.0/24", f"{_cfg}")
check("each ignored config value is named on stderr", all(k in _cfg_err.getvalue() for k in ("timeout", "workers", "rate_limit")))
_rc, _o = run_main(["scan", "10.0.0.1"], _stub_ok)
check("the tool starts with a junk config instead of crashing", _rc == 0, f"rc={_rc} {_o[-300:]}")
_cfgf.write_text("timeout = 5\nthis file has no section header\n")
with contextlib.redirect_stderr(io.StringIO()) as _cfg_err:
    _cfg = ds.load_config()
check("an unparseable config file is ignored with a message", _cfg == ds.CONFIG_DEFAULTS and "config file ignored" in _cfg_err.getvalue(), f"{_cfg}")
_cfgf.write_text("[danfoss-shield]\ntimeout = 7.5\nworkers = 12\n")
_cfg = ds.load_config()
_ns = ds.build_parser(_cfg)[-1].parse_args(["scan"])
check("valid config numbers reach the parser defaults", _ns.timeout == 7.5 and _ns.workers == 12, f"{_ns}")
_cfgf.unlink()

print("Ctrl+C ends cleanly")
def _interrupt(*a, **k):
    raise KeyboardInterrupt()
_rc, _o = run_main(["scan", "10.0.0.1"], {"scan_targets": _interrupt})
check("interrupting a scan exits 1 with a plain message", _rc == 1 and "interrupted" in _o and "Traceback" not in _o, f"rc={_rc}")
_rc, _o = run_main(["fix", "192.168.1.5", "--wan", "eth0"], {"apply_firewall_rules": _interrupt, "detect_firewall_backend": lambda p: "nftables"})
check("interrupting fix says the firewall may be in a partial state and how to roll back", _rc == 1 and "partial state" in _o and "--rollback" in _o, f"rc={_rc}")
_rc, _o = run_main(["fix", "192.168.1.5", "--wan", "eth0", "--dry-run"], {"apply_firewall_rules": _interrupt, "detect_firewall_backend": lambda p: "nftables"})
check("interrupting a dry-run does not claim a partial state", _rc == 1 and "partial state" not in _o, f"rc={_rc}")
_t0 = _time.monotonic()
_rc, _o = run_main(["scan", "127.0.0.1", "10.255.255.1", "--timeout", "0.3", "--rate-limit", "0", "-w", "2"], {"scan_host": _interrupt})
check("an interrupt raised inside a worker stops the scan with exit 1", _rc == 1 and "interrupted" in _o and _time.monotonic() - _t0 < 10, f"rc={_rc}")
check("the stop flag is cleared for the next scan", (ds.scan_targets(["127.0.0.1"], 1, 2.0, 0, 16) or True) and not ds.stop_scan.is_set())

print("Small boundaries")
_raised_empty = False
try:
    ds.resolve_target("   ", 16)
except ValueError:
    _raised_empty = True
check("an empty target is refused instead of scanning this machine", _raised_empty)
_rc, _o = run_main(["scan", ""])
check("scan '' exits 1", _rc == 1, f"rc={_rc}")
_over = False
try:
    ds.resolve_target("10.0.0.0/21", ds.MAX_FIX_HOSTS)
except ValueError:
    _over = True
_ips_cap, _ok_cap = ds.resolve_target("10.0.0.0/22", ds.MAX_FIX_HOSTS)
check("the fix cap of 1024 addresses holds: /21 refused, /22 accepted", _over and _ok_cap and len(_ips_cap) == 1022, f"over={_over} n={len(_ips_cap)}")
_applied.clear()
_rc, _o = run_main(["fix", "10.0.0.0/21", "--dry-run"], _fixp)
check("fix on a range over the cap exits 1 and applies nothing", _rc == 1 and not _applied, f"rc={_rc}")
_big = "x" * (1024 * 1024 + 7)
_wf = TMP / "big.txt"
ds._safe_write_text(_wf, _big)
check("_safe_write_text writes all of a large text", _wf.stat().st_size == len(_big) and _wf.read_text() == _big)
_saved_nc = os.environ.pop("NO_COLOR", None)
try:
    with contextlib.redirect_stdout(io.StringIO()):
        ds.setup_logging(verbose=False, quiet=False, no_color=False)
        _no_tty_colors = ds.colors.disabled
finally:
    os.environ["NO_COLOR"] = _saved_nc if _saved_nc is not None else "1"
check("colour codes are off when the output is not a terminal", _no_tty_colors is True)
ds.setup_logging(verbose=False, quiet=False, no_color=True)

print("A TLS server that answers slowly after the handshake")
_openssl = _shutil.which("openssl")
if not _openssl:
    skip("TLS slow-answer test needs openssl")
else:
    _key, _crt = TMP / "k.pem", TMP / "c.pem"
    _gen = REAL_RUN([_openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(_key), "-out", str(_crt),
                     "-days", "1", "-subj", "/CN=localhost"], capture_output=True, text=True)
    if _gen.returncode != 0 or not _crt.exists():
        skip("TLS slow-answer test: openssl could not make a certificate")
    else:
        _sctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER); _sctx.load_cert_chain(str(_crt), str(_key))
        def _tls_answer_server(mode):
            srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)
            stop = threading.Event()
            def serve_one(raw):
                try:
                    raw.settimeout(5)
                    conn = _sctx.wrap_socket(raw, server_side=True)
                except Exception:
                    raw.close(); return
                try:
                    conn.settimeout(2)
                    try:
                        conn.recv(4096)
                    except OSError:
                        pass
                    if mode == "body":
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                    for _ in range(600):
                        if stop.is_set():
                            break
                        conn.sendall(b"x")
                        stop.wait(0.1)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
            def loop():
                while not stop.is_set():
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        return
                    threading.Thread(target=serve_one, args=(c,), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
            return srv, srv.getsockname()[1], stop
        ds.PROBE_DEADLINE_MIN = 1.5
        for _mode in ("body", "headers"):
            _srv, _port, _stop = _tls_answer_server(_mode)
            ds.SSL_PORTS = (_port,)
            _t0 = _time.monotonic()
            _b, _c, _st = ds.probe_port("127.0.0.1", _port, 0.5, 0)
            _dt = _time.monotonic() - _t0
            check(f"TLS slow-drip {_mode} after the handshake: the watchdog ends the probe at the deadline",
                  _st == "error" and 1.3 <= _dt <= 4.0, f"state={_st} elapsed={_dt:.2f}s")
            _hit = False
            try:
                ds._fetch("127.0.0.1", _port, "/", 0.5, 65536)
            except ds.ProbeDeadline:
                _hit = True
            except Exception as _ex:
                _hit = type(_ex).__name__
            check(f"TLS slow-drip {_mode}: _fetch raises ProbeDeadline", _hit is True, f"got={_hit}")
            _stop.set(); _srv.close()
        ds.SSL_PORTS = ORIG["SSL_PORTS"]
        ds.PROBE_DEADLINE_MIN = ORIG["PROBE_DEADLINE_MIN"]

print("--silent-ok has a floor")
def _scan_stub_total(found, total, silent, probe_errors=0):
    def stub(targets, workers, timeout, rate_limit, max_hosts, authorized=False):
        return list(found), {"unresolved": [], "total": total, "probe_errors": probe_errors, "silent": silent}
    return stub
check("scan_incomplete: all addresses silent is incomplete even with --silent-ok",
      ds.scan_incomplete({"unresolved": [], "total": 254, "probe_errors": 0, "silent": 254}, True) is True)
check("scan_incomplete: some silence with --silent-ok is complete",
      ds.scan_incomplete({"unresolved": [], "total": 254, "probe_errors": 0, "silent": 253}, True) is False)
check("scan_incomplete: an empty target list is not 'nothing answered'",
      ds.scan_incomplete({"unresolved": [], "total": 0, "probe_errors": 0, "silent": 0}, True) is False)
check("nothing_answered: false when there was nothing to scan",
      ds.nothing_answered({"unresolved": ["no-such-host"], "total": 0, "probe_errors": 0, "silent": 0}) is False)
check("nothing_answered: true when every scanned address was silent",
      ds.nothing_answered({"unresolved": [], "total": 6, "probe_errors": 0, "silent": 6}) is True)
_rc, _o = run_main(["scan", "10.9.9.0/29", "--silent-ok"], {"scan_targets": _scan_stub_total([], 6, 6)})
check("scan --silent-ok where nothing answered exits 1 and says so", _rc == 1 and "no address answered at all" in _o, f"rc={_rc}")
_applied.clear()
_rc, _o = run_main(["fix", "--all", "10.9.9.0/29", "--dry-run", "--silent-ok"], dict(_fixp, scan_targets=_scan_stub_total([], 6, 6)))
check("fix --all --silent-ok where nothing answered exits 1", _rc == 1 and not _applied and "no address answered at all" in _o, f"rc={_rc}")
_rc, _o = run_main(["scan", "10.9.9.0/29", "--silent-ok"], {"scan_targets": _scan_stub_total([], 6, 5)})
check("scan --silent-ok where one address answered and had no controller exits 0", _rc == 0, f"rc={_rc}")

print("Ctrl+C is prompt")
_dsrv, _dport, _dstop = _drip_server("body")
_res_box = {}
def _probe_bg():
    _t = _time.monotonic()
    _res_box["state"] = ds.probe_port("127.0.0.1", _dport, 5.0, 0)[2]
    _res_box["dt"] = _time.monotonic() - _t
ds.stop_scan.clear()
_th = threading.Thread(target=_probe_bg, daemon=True); _th.start()
_time.sleep(0.5)
ds.stop_scan.set()
_th.join(5)
ds.stop_scan.clear()
_dstop.set(); _dsrv.close()
check("a probe in flight is abandoned soon after the stop flag is set (deadline would be 15 s)",
      not _th.is_alive() and _res_box.get("state") == "error" and _res_box.get("dt", 99) < 3.0, f"{_res_box}")
ds.next_request_slot = _time.monotonic() + 30
ds.stop_scan.set()
_t0 = _time.monotonic()
ds.enforce_rate_limit(1.0)
_waited = _time.monotonic() - _t0
ds.stop_scan.clear()
ds.next_request_slot = 0.0
check("the rate limiter does not sit out its wait once the stop flag is set", _waited < 1.0, f"waited={_waited:.2f}s")
_rc, _o = run_main(["scan", "10.0.0.1", "--rate-limit", "0.001"], _stub_ok)
check("a non-zero rate limit below 0.1 is refused", _rc == 1 and "or 0 for no limit" in _flat(_o), f"rc={_rc}")
_rc, _o = run_main(["scan", "10.0.0.1", "--rate-limit", "0.1"], _stub_ok)
check("rate limit 0.1 is accepted", _rc == 0, f"rc={_rc}")
check("a config rate below 0.1 is not accepted", ds._in_range(float, "0.05", ds.RATE_RANGE) is False and ds._in_range(float, "0", ds.RATE_RANGE) is True)

print("A timed-out command says its effect is unknown")
_to_log = io.StringIO()
_to_handler = ds.logging.StreamHandler(_to_log); ds.logger.addHandler(_to_handler)
ds.subprocess.run = _hang_run
try:
    _ok_to = ds._run(["iptables", "-I", "FORWARD", "-j", "DROP"], dry_run=False)
finally:
    ds.subprocess.run = REAL_RUN
    ds.logger.removeHandler(_to_handler)
check("the message says the command was stopped and its effect is unknown",
      _ok_to is False and "did not finish" in _to_log.getvalue() and "effect is unknown" in _to_log.getvalue()
      and "could not be started" not in _to_log.getvalue(), _to_log.getvalue()[:200])

print("Gateways and the host's own addresses")
ds.subprocess.run = _gw_run("default via inet6 fe80::1 dev eth0\n", "")
try:
    _gws, _known = ds.default_gateways()
finally:
    ds.subprocess.run = REAL_RUN
check("an IPv6 next hop for an IPv4 route (via inet6 ...) is found", [str(g) for g in _gws] == ["fe80::1"] and _known is True, f"{_gws} {_known}")
ds.subprocess.run = _gw_run("default via something-odd dev eth0\n", "")
try:
    _gws, _known = ds.default_gateways()
finally:
    ds.subprocess.run = REAL_RUN
check("a gateway that cannot be parsed makes the result 'unknown', not silently empty", _gws == [] and _known is False)
def _addr_run(cmd, **kw):
    out = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
           "2: eth0    inet 192.168.1.1/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever\n"
           "2: eth0    inet6 fd00::1/64 scope global \\       valid_lft forever\n"
           "3: wan0    inet 8.8.8.9/29 scope global wan0\\       valid_lft forever\n")
    return subprocess.CompletedProcess(list(cmd), 0, out, "")
ds.subprocess.run = _addr_run
try:
    _own, _own_known = ds.host_addresses()
finally:
    ds.subprocess.run = REAL_RUN
check("the host's own addresses are read", sorted(str(a) for a in _own) == ["127.0.0.1", "192.168.1.1", "8.8.8.9", "fd00::1"] and _own_known, f"{_own}")
ds.subprocess.run = _missing_tool
try:
    _own, _own_known = ds.host_addresses()
finally:
    ds.subprocess.run = REAL_RUN
check("own addresses are 'unknown' when ip is missing", _own == [] and _own_known is False)
_r, _ran = _with_apply_env(lambda: _real_apply(["8.8.8.9"], "eth0", "nftables", True, False, False, routed=True), own=(("8.8.8.9", "192.168.1.1"), True))
check("--routed refuses one of this host's own addresses before any command", isinstance(_r, ValueError) and "this host itself" in str(_r) and not _ran, f"r={_r}")
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.1"], "eth0", "nftables", True, False, False), own=(("192.168.1.1",), True))
check("a private address of this host is refused too", isinstance(_r, ValueError) and not _ran)
_own_log = io.StringIO()
_own_handler = ds.logging.StreamHandler(_own_log); ds.logger.addHandler(_own_handler)
_r, _ran = _with_apply_env(lambda: _real_apply(["192.168.1.5"], "eth0", "nftables", True, False, False), own=((), False))
ds.logger.removeHandler(_own_handler)
check("unknown own addresses: the run continues and says the check could not run", isinstance(_r, dict) and "own addresses could not be read" in _own_log.getvalue())

print("An unwritable data dir must not block rollback")
if _fcntl is None:
    skip("lock fallback is POSIX-only")
else:
    _rb_ok = {"rollback_all": lambda dry: {"removed": 1, "failed": 0, "backends": 1, "saved_files": []},
              "is_root": lambda: True, "data_dir": lambda: _blocked / "data", "log_file": lambda: _blocked / "data" / "danfoss-shield.log"}
    with contextlib.redirect_stderr(io.StringIO()):
        _rc, _o = run_main(["fix", "--rollback"], _rb_ok)
    check("rollback proceeds without the lock when the lock file cannot be created", _rc == 0 and "continuing without it" in _o, f"rc={_rc} out={_o[-200:]}")
    ds.setup_logging(verbose=False, quiet=False, no_color=True)

print("XWEB label and the auth endpoint")
def _code_auth_server(code):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/" else code); self.end_headers(); self.wfile.write(b"x")
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]
_xs = {c: _code_auth_server(c) for c in (401, 403, 404)}
check("XWEB 404 on the auth endpoint -> unknown, never closed",
      ds.check_auth_endpoint("127.0.0.1", _xs[404][1], ds.XWEB_LABEL, 2.0, 0) == ds.AUTH_UNKNOWN)
check("XWEB 401 -> closed", ds.check_auth_endpoint("127.0.0.1", _xs[401][1], ds.XWEB_LABEL, 2.0, 0) == ds.AUTH_CLOSED)
check("XWEB 403 -> closed", ds.check_auth_endpoint("127.0.0.1", _xs[403][1], ds.XWEB_LABEL, 2.0, 0) == ds.AUTH_CLOSED)
check("Danfoss 404 -> closed (unchanged)",
      ds.check_auth_endpoint("127.0.0.1", _xs[404][1], "Danfoss StoreView", 2.0, 0) == ds.AUTH_CLOSED)
for _s, _p in _xs.values():
    _s.shutdown(); _s.server_close()
check("XWEB page is labelled Dixell/Copeland XWEB",
      ds.identify_controller(b"<html>XWEB login</html>") == ("Dixell/Copeland XWEB", "XWEB"))
_sm = ds._shodan_matches({"matches": [
    {"ip_str": "192.0.2.10", "port": 80, "data": "HTTP/1.1 200 OK\r\n\r\nDixell XWEB"},
    {"ip_str": "192.0.2.11", "port": 80, "data": "Danfoss AK-SM 800"},
    {"ip_str": "192.0.2.12", "port": 80, "data": "XW\u0101EB and Dix\u20acell"},
    {"ip_str": "192.0.2.13", "port": 80, "data": "nginx"}]})
check("shodan uses the same labels as a scan",
      [m["controller"] for m in _sm[:2]] == ["Dixell/Copeland XWEB", ds.identify_controller(b"Danfoss AK-SM 800")[0]], f"{_sm}")
check("shodan: characters outside latin-1 never stitch a fingerprint", _sm[2]["controller"] == "Unknown", f"{_sm[2]}")
check("shodan: no fingerprint -> Unknown", _sm[3]["controller"] == "Unknown", f"{_sm[3]}")

print("One source for the scan exit code and status")
_m_ok = {"unresolved": [], "total": 4, "probe_errors": 0, "silent": 0}
_m_err = {"unresolved": [], "total": 4, "probe_errors": 1, "silent": 0}
_m_unres = {"unresolved": ["nohost.invalid"], "total": 4, "probe_errors": 0, "silent": 0}
_m_sil = {"unresolved": [], "total": 4, "probe_errors": 0, "silent": 1}
_rows = [
    ("clean scan", _m_ok, False, 0, 0, False, (0, "complete")),
    ("open endpoint", _m_ok, False, 1, 0, False, (2, "vulnerable")),
    ("open endpoint + export failed stays 2", _m_ok, False, 1, 0, True, (2, "vulnerable")),
    ("open endpoint + probe errors stays 2", _m_err, False, 1, 3, False, (2, "vulnerable")),
    ("unknown auth", _m_ok, False, 0, 1, False, (1, "incomplete")),
    ("export failed", _m_ok, False, 0, 0, True, (1, "incomplete")),
    ("probe errors", _m_err, False, 0, 0, False, (1, "incomplete")),
    ("unresolved target", _m_unres, False, 0, 0, False, (1, "incomplete")),
    ("silent address", _m_sil, False, 0, 0, False, (1, "incomplete")),
    ("silent address with --silent-ok", _m_sil, True, 0, 0, False, (0, "complete")),
]
for _n, _m, _so, _o, _u, _ef, _want in _rows:
    _got = ds.scan_exit_code(_m, _so, _o, _u, _ef)
    check(f"scan_exit_code: {_n} -> {_want}", _got == _want, f"got={_got}")
_rrows = [
    ("found, rule present", _m_ok, 0, 0, False, True, 1, 0, (0, "complete")),
    ("found, rule not present", _m_ok, 0, 0, False, True, 1, 1, (4, "unverified")),
    ("open endpoint outranks an unverified rule", _m_ok, 1, 0, False, True, 1, 1, (2, "vulnerable")),
    ("an unverified rule outranks unknown auth", _m_ok, 0, 1, False, True, 2, 1, (4, "unverified")),
    ("an unverified rule outranks a failed export", _m_ok, 0, 0, True, True, 1, 1, (4, "unverified")),
    ("an unverified rule outranks probe errors", _m_err, 0, 0, False, True, 1, 1, (4, "unverified")),
    ("rule present but unknown auth stays incomplete", _m_ok, 0, 1, False, True, 1, 0, (1, "incomplete")),
    ("rule check off, controller found", _m_ok, 0, 0, False, False, 1, 1, (0, "rule_check_off")),
    ("rule check off never hides an open endpoint", _m_ok, 1, 0, False, False, 1, 1, (2, "vulnerable")),
    ("rule check off never hides incomplete", _m_err, 0, 0, False, False, 1, 1, (1, "incomplete")),
    ("rule check off, nothing found", _m_ok, 0, 0, False, False, 0, 0, (0, "complete")),
    ("rule check on, nothing found", _m_ok, 0, 0, False, True, 0, 0, (0, "complete")),
]
for _n, _m, _o, _u, _ef, _rc, _f, _np, _want in _rrows:
    _got = ds.scan_exit_code(_m, False, _o, _u, _ef, rule_check=_rc, found=_f, not_present=_np)
    check(f"scan_exit_code (rule check): {_n} -> {_want}", _got == _want, f"got={_got}")
_bad = []
for _o in (0, 1):
    for _f in (0, 1, 2):
        for _np in range(_f + 1):
            for _rc in (False, True):
                for _u, _ef, _m in ((0, False, _m_ok), (1, False, _m_ok), (0, True, _m_ok), (0, False, _m_err),
                                    (0, False, _m_unres), (0, False, _m_sil)):
                    if _o > _f:
                        continue
                    _inc = bool(_u or _ef or _m is not _m_ok)
                    _want = ((2, "vulnerable") if _o else (4, "unverified") if _rc and _np else
                             (1, "incomplete") if _inc else (0, "rule_check_off") if _f and not _rc else (0, "complete"))
                    _got = ds.scan_exit_code(_m, False, _o, _u, _ef, rule_check=_rc, found=_f, not_present=_np)
                    if _got != _want:
                        _bad.append((_o, _f, _np, _rc, _u, _ef, _got, _want))
check("scan_exit_code: every combination of open, found, not present, rule check and incomplete follows the table",
      not _bad, f"{_bad[:4]}")
_all_rows = [w for *_x, w in _rows] + [w for *_x, w in _rrows]
check("every status maps to exactly one exit code (0 has two: complete and rule_check_off)",
      len({s for _c, s in _all_rows}) == len(set(_all_rows)) == 5
      and {c for c, s in _all_rows if s in ("complete", "rule_check_off")} == {0}, f"{sorted(set(_all_rows))}")
check("scan_exit_code: the defaults (rule check off, nothing found) give today's result for every old row",
      all(ds.scan_exit_code(_m, _so, _o, _u, _ef) == ds.scan_exit_code(_m, _so, _o, _u, _ef, rule_check=False, found=0,
                                                                         not_present=0) == _want
          for _n, _m, _so, _o, _u, _ef, _want in _rows))
check("exit 4 is its own constant, next to 0-3", ds.EXIT_UNVERIFIED == 4
      and len({ds.EXIT_OK, ds.EXIT_ERROR, ds.EXIT_VULN_FOUND, ds.EXIT_MISSING_DEPS, ds.EXIT_UNVERIFIED}) == 5)

print("Rule verifier: one host snapshot in, a rule state per address out")
import copy as _copy
_A4, _A6, _A4B = "192.0.2.50", "2001:db8:2::50", "192.0.2.51"
_PR = ("present", "")
def _NP(reason): return ("not_present", reason)
def _NC(reason): return ("not_checked", reason)
_HANDLE = [0]
def _h():
    _HANDLE[0] += 1
    return _HANDLE[0]
def _ndoc(*objs):
    return {"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7",
                                       "json_schema_version": 1}}] + list(objs)}
def _ntab(family="inet", name="danfoss_shield", flags=None):
    t = {"family": family, "name": name, "handle": _h()}
    if flags:
        t["flags"] = flags
    return {"table": t}
def _nchain(name="forward", hook="forward", family="inet", table="danfoss_shield"):
    c = {"family": family, "table": table, "name": name, "handle": _h()}
    if hook:
        c.update({"type": "filter", "hook": hook, "prio": 0, "policy": "accept"})
    return {"chain": c}
def _nrule(ip, wan="wan0", chain="forward", op="in", packets=0, comment="danfoss_shield", iif="iifname",
           verdict="drop"):
    r = {"family": "inet", "table": "danfoss_shield", "chain": chain, "handle": _h()}
    if comment is not None:
        r["comment"] = comment
    r["expr"] = [{"match": {"op": "==", "left": {"meta": {"key": iif}}, "right": wan}},
                 {"match": {"op": "==", "left": {"payload": {"protocol": "ip6" if ":" in ip else "ip", "field": "daddr"}},
                            "right": ip}},
                 {"match": {"op": op, "left": {"ct": {"key": "state"}}, "right": "new"}},
                 {"counter": {"packets": packets, "bytes": packets * 60}}, {verdict: None}]
    return {"rule": r}
def _nother(family, table, chain, expr):
    return {"rule": {"family": family, "table": table, "chain": chain, "handle": _h(), "expr": expr}}
def _ours(*rules, flags=None, chain=None):
    return _ndoc(_ntab(flags=flags), chain or _nchain(), *rules)
def _with(*objs):
    return _ndoc(_ntab(), _nchain(), _nrule(_A4), _nrule(_A6), *objs)
def _iline(ip, wan="wan0", plen=None):
    return (f"-A FORWARD -d {ip}/{plen or (128 if ':' in ip else 32)} -i {wan} -m conntrack --ctstate NEW "
            f"-m comment --comment danfoss_shield -j DROP")
_IPT0 = ["-P FORWARD ACCEPT"]
_NO_NFT = {"nft_json": "absent", "nf_tables": False}
_RAW0 =["-P PREROUTING ACCEPT", "-P OUTPUT ACCEPT"]
_D6 = {"dst": "default", "gateway": "2001:db8:1::2", "dev": "wan0", "metric": 1024, "flags": [], "pref": "medium"}
def _dflt(*devs):
    return [{"dst": "default", "gateway": "198.51.100.2", "dev": d, "flags": []} for d in devs]
def _rget(ip, dev="lan0"):
    if ":" in ip:
        return [{"dst": ip, "from": "::", "dev": dev, "protocol": "kernel", "prefsrc": "2001:db8:2::1", "metric": 256,
                 "flags": [], "pref": "medium"}]
    return [{"dst": ip, "dev": dev, "prefsrc": "192.0.2.1", "flags": [], "uid": 0, "cache": []}]
def _snap(**over):
    s = {"nft_json": _ours(_nrule(_A4), _nrule(_A6)),
         "ipt": {4: list(_IPT0), 6: list(_IPT0)},
         "raw": {4: list(_RAW0), 6: list(_RAW0), "legacy4": "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n",
                 "legacy6": "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n"},
         "defaults": {4: _dflt("wan0"), 6: [dict(_D6)]},
         "route_get": {_A4: _rget(_A4), _A6: _rget(_A6)},
         "forwarding": {4: True, 6: True}, "nf_tables": True}
    for k, v in over.items():
        if k != "nft_json" and isinstance(s.get(k), dict) and isinstance(v, dict):
            s[k].update(v)
        else:
            s[k] = v
    return s
def _vr(snap, addrs=(_A4, _A6), wan=None):
    try:
        return ds.verify_rules(snap, list(addrs), wan)
    except Exception as e:
        return f"raised {type(e).__name__}: {e}"
def _vcheck(name, got, want):
    check(f"verify_rules: {name}", got == want, f"got={got}")
_S0_DROP4 = "-A FORWARD -d 192.0.2.50/32 -i wan0 -m conntrack --ctstate NEW -m comment --comment danfoss_shield -j DROP"
_S0_DROP6 = ("-A FORWARD -d 2001:db8:2::50/128 -i wan0 -m conntrack --ctstate NEW -m comment --comment danfoss_shield "
             "-j DROP")
assert _iline(_A4) == _S0_DROP4 and _iline(_A6) == _S0_DROP6
_S0_DEFAULTS = [{"type": "unreachable", "dst": "default", "metric": 50, "flags": []},
                {"type": "blackhole", "dst": "default", "metric": 60, "flags": []},
                {"dst": "default", "gateway": "203.0.113.2", "dev": "d1", "metric": 100, "flags": []},
                {"dst": "default", "gateway": "203.0.113.130", "dev": "d2", "metric": 200, "flags": []}]
_S0_MULTI = [{"dst": "default", "flags": [], "nexthops": [
    {"gateway": "203.0.113.2", "dev": "d1", "weight": 1, "flags": []},
    {"gateway": "203.0.113.130", "dev": "d2", "weight": 1, "flags": []}]}]
_S0_NOTRACK = {"rule": {"family": "ip", "table": "raw0", "chain": "pre", "handle": 4, "expr": [{"notrack": None}]}}
_S0_XT_CT = {"rule": {"family": "ip", "table": "raw", "chain": "PREROUTING", "handle": 5,
                      "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"xt": {"type": "target", "name": "CT"}}]}}
_S0_RAW = ["-P PREROUTING ACCEPT", "-P OUTPUT ACCEPT", "-A PREROUTING -j CT --notrack", "-A PREROUTING -p tcp -j NOTRACK"]
_S0_ACCEPT_ABOVE = ["-P FORWARD ACCEPT",
                    "-A FORWARD -d 192.0.2.50/32 -i wan0 -m comment --comment danfoss_shield -j ACCEPT", _S0_DROP4]
_NOTRACK = [{"notrack": None}]
_CTR = {"counter": {"packets": 0, "bytes": 0}}
_ACCEPT = {"rule": {"family": "inet", "table": "danfoss_shield", "chain": "forward", "handle": 90,
                    "expr": [_CTR, {"accept": None}]}}
_VIA_WAN = [{"dst": _A4, "gateway": "198.51.100.2", "dev": "wan0", "prefsrc": "198.51.100.1", "flags": [], "uid": 0,
             "cache": []}]
_LOCAL4 = [{"type": "local", "dst": _A4, "dev": "lo", "table": "local", "prefsrc": _A4, "flags": [], "uid": 0,
            "cache": ["local"]}]
_LOCAL6 = [{"type": "local", "dst": _A6, "from": "::", "dev": "lo", "table": "local", "protocol": "kernel",
            "prefsrc": _A6, "metric": 0, "flags": [], "pref": "medium"}]
_BCAST4 = [{"type": "broadcast", "dst": _A4, "dev": "lan0", "table": "local", "prefsrc": "192.0.2.1", "flags": [],
            "uid": 0, "cache": ["local", "brd"]}]
_NETDEV_FWD = (_ntab("netdev", "x"),
               {"chain": {"family": "netdev", "table": "x", "name": "in", "handle": 2, "type": "filter",
                          "hook": "ingress", "prio": 0, "dev": "wan0", "policy": "accept"}},
               _nother("netdev", "x", "in", [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                                                        "right": _A4}}, {"fwd": {"dev": "lan0"}}]))
_UFW = "-A FORWARD -j ufw-before-forward"

_vcheck("nftables canonical rules from nft -j are present for IPv4 and IPv6",
        _vr(_snap()), {_A4: _PR, _A6: _PR})
_vcheck("an IPv6 address is checked against the IPv6 inputs only",
        _vr(_snap(**_NO_NFT, ipt={6: _IPT0 + [_iline(_A6, "wan6")]}, defaults={6: [dict(_D6, dev="wan6")]})),
        {_A4: _NP("missing"), _A6: _PR})
_vcheck("iptables and ip6tables canonical DROP rules from -S are present (as lines or as text)",
        _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_S0_DROP4], 6: "\n".join(_IPT0 + [_S0_DROP6]) + "\n"})),
        {_A4: _PR, _A6: _PR})
_vcheck("both backends holding the rule is present",
        _vr(_snap(ipt={4: _IPT0 + [_iline(_A4)], 6: _IPT0 + [_iline(_A6)]})), {_A4: _PR, _A6: _PR})
_vcheck("one backend per uplink is enough (nftables for one, iptables for the other)",
        _vr(_snap(nft_json=_ours(_nrule(_A4, "d1")), ipt={4: _IPT0 + [_iline(_A4, "d2")]}, defaults={4: _S0_DEFAULTS[2:]}),
            (_A4,)), {_A4: _PR})
_vcheck("no rule in either backend is missing (no table, or our table without rules)",
        (_vr(_snap(nft_json=_ndoc())), _vr(_snap(nft_json=_ours()))),
        ({_A4: _NP("missing"), _A6: _NP("missing")},) * 2)
_vcheck("a failed nft read gives tool_failed for every address, even with the iptables rules in place",
        _vr(_snap(nft_json=None, ipt={4: _IPT0 + [_iline(_A4)], 6: _IPT0 + [_iline(_A6)]})),
        {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")})
_IPT_BOTH = {4: _IPT0 + [_S0_DROP4], 6: _IPT0 + [_S0_DROP6]}
_s_nfkey = _snap(nft_json="absent", ipt=_IPT_BOTH)
del _s_nfkey["nf_tables"]
_vcheck("without the nft tool, an nf_tables ruleset in use or not known to be unused gives tool_failed",
        tuple(_vr(_snap(nft_json="absent", nf_tables=_v, ipt=_IPT_BOTH)) for _v in (True, None, "no", False))
        + (_vr(_s_nfkey),),
        ({_A4: _NC("tool_failed"), _A6: _NC("tool_failed")},) * 3 + ({_A4: _PR, _A6: _PR},)
        + ({_A4: _NC("tool_failed"), _A6: _NC("tool_failed")},))
_vcheck("an error inside the verifier gives tool_failed for every address",
        _vr(_snap(nft_json={"nftables": 5})), {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")})
_s_noroute = _snap()
del _s_noroute["route_get"][_A6]
_s_nonft = _snap(ipt={4: _IPT0 + [_iline(_A4)], 6: _IPT0 + [_iline(_A6)]}, nf_tables=False)
del _s_nonft["nft_json"]
_s_nolegacy4, _s_nolegacy6 = _snap(), _snap()
del _s_nolegacy4["raw"]["legacy4"]
del _s_nolegacy6["raw"]["legacy6"]
_vcases = [(_snap(ipt={6: None}), {_A4: _PR, _A6: _NC("tool_failed")}),
           (_snap(raw={6: None}), {_A4: _PR, _A6: _NC("tool_failed")}),
           (_snap(raw={"legacy4": None}), {_A4: _NC("tool_failed"), _A6: _PR}),
           (_snap(raw={"legacy6": None}), {_A4: _PR, _A6: _NC("tool_failed")}),
           (_snap(defaults={4: None}), {_A4: _NC("tool_failed"), _A6: _PR}),
           (_s_noroute, {_A4: _PR, _A6: _NC("tool_failed")}),
           (_snap(raw=None), {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")}),
           (_s_nonft, {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")}),
           (_s_nolegacy4, {_A4: _NC("tool_failed"), _A6: _PR}),
           (_s_nolegacy6, {_A4: _PR, _A6: _NC("tool_failed")})]
_vbad = [(_i, _g) for _i, (_s, _w) in enumerate(_vcases) for _g in [_vr(_s)] if _g != _w]
check("verify_rules: a failed or missing read gives tool_failed for the family that needs it", not _vbad, f"{_vbad}")
_vcheck("forwarding off gives forwarding_off even with the rule in place",
        _vr(_snap(forwarding={4: False})), {_A4: _NP("forwarding_off"), _A6: _PR})
_s_nofwd = _snap()
del _s_nofwd["forwarding"][6]
_vcheck("forwarding unknown gives tool_failed, never present (missing, or not true or false)",
        (_vr(_snap(forwarding={4: None})), _vr(_s_nofwd), _vr(_snap(forwarding={4: "0"})), _vr(_snap(forwarding={4: 1}))),
        ({_A4: _NC("tool_failed"), _A6: _PR}, {_A4: _PR, _A6: _NC("tool_failed")}, {_A4: _NC("tool_failed"), _A6: _PR},
         {_A4: _NC("tool_failed"), _A6: _PR}))
_vcheck("no default route and no configured WAN gives wan_unknown",
        _vr(_snap(defaults={4: []})), {_A4: _NC("wan_unknown"), _A6: _PR})
_NHID = {"dst": "default", "nhid": 5, "flags": []}
_MULTI_NODEV = [{"dst": "default", "flags": [], "nexthops": [
    {"gateway": "203.0.113.2", "dev": "d1", "weight": 1, "flags": []},
    {"gateway": "203.0.113.130", "weight": 1, "flags": []}]}]
_vcheck("a default route without a device gives wan_unknown, even with a configured WAN, and so does a nexthop without one",
        (_vr(_snap(defaults={4: _dflt("wan0") + [_NHID]})), _vr(_snap(defaults={4: _dflt("wan0") + [_NHID]}), wan="wan0"),
         _vr(_snap(defaults={4: _MULTI_NODEV}))),
        ({_A4: _NC("wan_unknown"), _A6: _PR},) * 3)
_vcheck("unreachable, blackhole, prohibit and throw defaults are skipped",
        _vr(_snap(nft_json=_ours(_nrule(_A4, "d1"), _nrule(_A4, "d2")),
                  defaults={4: _S0_DEFAULTS + [{"type": "prohibit", "dst": "default", "flags": []},
                                               {"type": "throw", "dst": "default", "flags": []}]}), (_A4,)),
        {_A4: _PR})
_vcheck("two uplinks with a rule for one of them is not present (either one)",
        (_vr(_snap(nft_json=_ours(_nrule(_A4, "d1")), defaults={4: _S0_DEFAULTS}), (_A4,)),
         _vr(_snap(nft_json=_ours(_nrule(_A4, "d2")), defaults={4: _S0_DEFAULTS}), (_A4,))),
        ({_A4: _NP("missing")},) * 2)
_vcheck("two controllers with a rule for only one of them: the other is missing, in either backend",
        (_vr(_snap(nft_json=_ours(_nrule(_A4)), route_get={_A4B: _rget(_A4B)}), (_A4, _A4B)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_iline(_A4)]}, route_get={_A4B: _rget(_A4B)}), (_A4, _A4B))),
        ({_A4: _PR, _A4B: _NP("missing")},) * 2)
_vcheck("a multipath default puts every nexthop device in the uplink set",
        (_vr(_snap(nft_json=_ours(_nrule(_A4, "d1")), defaults={4: _S0_MULTI}), (_A4,)),
         _vr(_snap(nft_json=_ours(_nrule(_A4, "d1"), _nrule(_A4, "d2")), defaults={4: _S0_MULTI}), (_A4,))),
        ({_A4: _NP("missing")}, {_A4: _PR}))
_vcheck("the configured WAN is added to the uplink set, next to the default-route devices",
        (_vr(_snap(), (_A4,), wan="wan1"),
         _vr(_snap(nft_json=_ours(_nrule(_A4), _nrule(_A4, "wan1"))), (_A4,), wan="wan1"),
         _vr(_snap(defaults={4: []}), (_A4,), wan="wan0"),
         _vr(_snap(nft_json=_ours(_nrule(_A4, "wan1"))), (_A4,), wan="wan1")),
        ({_A4: _NP("missing")}, {_A4: _PR}, {_A4: _PR}, {_A4: _NP("missing")}))
_POLICY = {"dst": "default", "gateway": "203.0.113.2", "dev": "wan1", "table": "2", "flags": []}
_vcheck("a default route in another routing table (policy routing) is an uplink too",
        (_vr(_snap(defaults={4: _dflt("wan0") + [_POLICY]}), (_A4,)),
         _vr(_snap(nft_json=_ours(_nrule(_A4), _nrule(_A4, "wan1")), defaults={4: _dflt("wan0") + [_POLICY]}), (_A4,))),
        ({_A4: _NP("missing")}, {_A4: _PR}))
_vcheck("a controller address routed through an uplink gives route_via_wan",
        _vr(_snap(route_get={_A4: _VIA_WAN})), {_A4: _NP("route_via_wan"), _A6: _PR})
_vcheck("a route answer that names no device gives tool_failed",
        (_vr(_snap(route_get={_A4: [{"dst": _A4, "flags": []}]})), _vr(_snap(route_get={_A4: []}))),
        ({_A4: _NC("tool_failed"), _A6: _PR},) * 2)
_vcheck("an address of this host (a local route) gives local_address; a broadcast route gives tool_failed",
        (_vr(_snap(route_get={_A4: _LOCAL4, _A6: _LOCAL6})), _vr(_snap(route_get={_A4: _BCAST4}))),
        ({_A4: _NP("local_address"), _A6: _NP("local_address")}, {_A4: _NC("tool_failed"), _A6: _PR}))
_vcheck("nft notrack in a prerouting chain gives untracked_traffic",
        _vr(_snap(nft_json=_with(_ntab("inet", "raw0"), _nchain("pre", "prerouting", "inet", "raw0"),
                                 _nother("inet", "raw0", "pre", _NOTRACK)))),
        {_A4: _NP("untracked_traffic"), _A6: _NP("untracked_traffic")})
_vcheck("nft notrack only in an output base chain is ignored (that chain sees only traffic this host sends)",
        _vr(_snap(nft_json=_with(_ntab("inet", "t"), _nchain("out", "output", "inet", "t"),
                                 _nother("inet", "t", "out", _NOTRACK)))),
        {_A4: _PR, _A6: _PR})
_vcheck("nft notrack in an output chain counts when a rule jumps to it, and in any regular chain",
        (_vr(_snap(nft_json=_with(_ntab("inet", "t"), _nchain("out", "output", "inet", "t"), _nchain("mine", None, "inet", "t"),
                                  _nother("inet", "t", "out", [{"jump": {"target": "mine"}}]),
                                  _nother("inet", "t", "mine", _NOTRACK)))),
         _vr(_snap(nft_json=_with(_ntab("inet", "t"), _nchain("pre", "prerouting", "inet", "t"),
                                  _nchain("out", "output", "inet", "t"),
                                  _nother("inet", "t", "pre", [{"jump": {"target": "out"}}]),
                                  _nother("inet", "t", "out", _NOTRACK))))),
        ({_A4: _NP("untracked_traffic"), _A6: _NP("untracked_traffic")},) * 2)
_vcheck("nft notrack in an output chain counts when a verdict map goes to it",
        _vr(_snap(nft_json=_with(_ntab("inet", "t"), _nchain("pre", "prerouting", "inet", "t"),
                                 _nchain("out", "output", "inet", "t"),
                                 _nother("inet", "t", "pre", [{"vmap": {"key": {"meta": {"key": "iifname"}},
                                                                        "data": {"set": [["wan0", {"goto": {"target": "out"}}]]}}}]),
                                 _nother("inet", "t", "out", _NOTRACK)))),
        {_A4: _NP("untracked_traffic"), _A6: _NP("untracked_traffic")})
_vcheck("an xt CT target in raw PREROUTING (iptables-nft -j CT or -j NOTRACK) gives untracked_traffic",
        _vr(_snap(nft_json=_with(_ntab("ip", "raw"), _nchain("PREROUTING", "prerouting", "ip", "raw"), _S0_XT_CT)), (_A4,)),
        {_A4: _NP("untracked_traffic")})
_RAWT = (_ntab("ip", "raw"), _nchain("PREROUTING", "prerouting", "ip", "raw"))
_vcheck("an xt statement that cannot be read counts as untracked in a raw table, and only there",
        (_vr(_snap(nft_json=_with(*_RAWT, _nother("ip", "raw", "PREROUTING", [_CTR, {"xt": None}]))), (_A4,)),
         _vr(_snap(nft_json=_with(*_RAWT, _nother("ip", "raw", "PREROUTING", [_CTR, {"xt": {"type": "target"}}]))), (_A4,)),
         _vr(_snap(nft_json=_with(_ntab("ip", "filter"), _nchain("FORWARD", "forward", "ip", "filter"),
                                  _nother("ip", "filter", "FORWARD", [{"xt": None}, _CTR, {"drop": None}]))), (_A4,)),
         _vr(_snap(nft_json=_with(*_RAWT, _nother("ip", "raw", "PREROUTING",
                                                  [{"xt": {"type": "match", "name": "comment"}}, _CTR, {"accept": None}]))),
             (_A4,))),
        ({_A4: _NP("untracked_traffic")}, {_A4: _NP("untracked_traffic")}, {_A4: _PR}, {_A4: _PR}))
_vcheck("nft notrack in an ip table leaves IPv6 addresses alone, and in an ip6 table IPv4 ones",
        (_vr(_snap(nft_json=_with(_ntab("ip", "raw0"), _nchain("pre", "prerouting", "ip", "raw0"), _S0_NOTRACK))),
         _vr(_snap(nft_json=_with(_ntab("ip6", "raw0"), _nchain("pre", "prerouting", "ip6", "raw0"),
                                  _nother("ip6", "raw0", "pre", _NOTRACK))))),
        ({_A4: _NP("untracked_traffic"), _A6: _PR}, {_A4: _PR, _A6: _NP("untracked_traffic")}))
_vcheck("nft fwd or dup, or an xt TEE target, gives redirected_traffic; a dup in an output base chain does not",
        (_vr(_snap(nft_json=_with(*_NETDEV_FWD))),
         _vr(_snap(nft_json=_with(_ntab("ip", "m"), _nchain("pre", "prerouting", "ip", "m"),
                                  _nother("ip", "m", "pre", [{"dup": {"addr": _A4, "dev": "lan0"}}])))),
         _vr(_snap(nft_json=_with(_ntab("ip", "mangle"), _nchain("PREROUTING", "prerouting", "ip", "mangle"),
                                  _nother("ip", "mangle", "PREROUTING", [_CTR, {"xt": {"type": "target", "name": "TEE"}}])))),
         _vr(_snap(nft_json=_with(_ntab("inet", "t"), _nchain("out", "output", "inet", "t"),
                                  _nother("inet", "t", "out", [{"dup": {"addr": _A4, "dev": "lan0"}}]))))),
        ({_A4: _NP("redirected_traffic"), _A6: _NP("redirected_traffic")}, {_A4: _NP("redirected_traffic"), _A6: _PR},
         {_A4: _NP("redirected_traffic"), _A6: _PR}, {_A4: _PR, _A6: _PR}))
_vcheck("iptables raw -j CT or -j NOTRACK outside OUTPUT gives untracked_traffic, per family",
        (_vr(_snap(raw={4: _S0_RAW})), _vr(_snap(raw={4: _RAW0 + [_S0_RAW[3]]})),
         _vr(_snap(raw={6: "\n".join(_RAW0 + ["-N mine", "-A mine -j CT --notrack"])}))),
        ({_A4: _NP("untracked_traffic"), _A6: _PR}, {_A4: _NP("untracked_traffic"), _A6: _PR},
         {_A4: _PR, _A6: _NP("untracked_traffic")}))
_vcheck("iptables raw OUTPUT -j CT is ignored, and a comment naming CT is not a target",
        _vr(_snap(raw={4: _RAW0 + ["-A OUTPUT -j CT --notrack", "-A OUTPUT -p udp -j NOTRACK",
                                   '-A PREROUTING -m comment --comment "-j CT" -j ACCEPT']})),
        {_A4: _PR, _A6: _PR})
_vcheck("an iptables raw listing line that cannot be read counts as untracked",
        (_vr(_snap(raw={4: _RAW0 + ["iptables: unexpected output"]})),
         _vr(_snap(raw={4: _RAW0 + ['-A PREROUTING -m comment --comment "open']}))),
        ({_A4: _NP("untracked_traffic"), _A6: _PR},) * 2)
_vcheck("the legacy raw tables, when they were read, count for their own family only",
        (_vr(_snap(raw={"legacy4": "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-A PREROUTING -j CT --notrack\n"})),
         _vr(_snap(raw={"legacy6": "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-A PREROUTING -j CT --notrack\n"}))),
        ({_A4: _NP("untracked_traffic"), _A6: _PR}, {_A4: _PR, _A6: _NP("untracked_traffic")}))
_vcheck("a legacy raw table that is not loaded counts as empty",
        _vr(_snap(raw={"legacy4": "not_loaded", "legacy6": "not_loaded"})), {_A4: _PR, _A6: _PR})
_vcheck("without the iptables tools and with no legacy raw table loaded, the nftables rules are present",
        _vr(_snap(ipt={4: "absent", 6: "absent"},
                  raw={4: "absent", 6: "absent", "legacy4": "not_loaded", "legacy6": "not_loaded"})),
        {_A4: _PR, _A6: _PR})
_vcheck("a listing marker in the wrong place gives tool_failed, never an empty listing",
        (_vr(_snap(raw={4: "not_loaded"})), _vr(_snap(raw={"legacy4": "absent"})), _vr(_snap(ipt={6: "not_loaded"}))),
        ({_A4: _NC("tool_failed"), _A6: _NC("tool_failed")},) * 3)
_vcheck("a dormant table gives chain_not_hooked",
        _vr(_snap(nft_json=_ours(_nrule(_A4), _nrule(_A6), flags=["dormant"]))),
        {_A4: _NP("chain_not_hooked"), _A6: _NP("chain_not_hooked")})
_vcheck("a regular chain named forward, or one on another hook, gives chain_not_hooked",
        (_vr(_snap(nft_json=_ours(_nrule(_A4), _nrule(_A6), chain=_nchain(hook=None)))),
         _vr(_snap(nft_json=_ours(_nrule(_A4), _nrule(_A6), chain=_nchain(hook="input"))))),
        ({_A4: _NP("chain_not_hooked"), _A6: _NP("chain_not_hooked")},) * 2)
_vcheck("our rules listed without their chain, or under two chains named forward, give chain_not_hooked",
        (_vr(_snap(nft_json=_ndoc(_ntab(), _nrule(_A4), _nrule(_A6)))),
         _vr(_snap(nft_json=_ndoc(_ntab(), _nchain(hook=None), _nchain(), _nrule(_A4), _nrule(_A6))))),
        ({_A4: _NP("chain_not_hooked"), _A6: _NP("chain_not_hooked")},) * 2)
_vcheck("a table named danfoss_shield in another family is not ours",
        _vr(_snap(nft_json=_with(_ntab("ip6", flags=["dormant"]), _nchain("forward", None, "ip6"),
                                 _nother("ip6", "danfoss_shield", "forward", [{"accept": None}])))),
        {_A4: _PR, _A6: _PR})
_vcheck("an untagged accept in our table gives foreign_rule",
        _vr(_snap(nft_json=_ours(_ACCEPT, _nrule(_A4), _nrule(_A6)))),
        {_A4: _NP("foreign_rule"), _A6: _NP("foreign_rule")})
_NOFAMILY = {"rule": {"table": "danfoss_shield", "chain": "forward", "handle": 91, "expr": [{"accept": None}]}}
_vcheck("an nft rule listed without a family gives tool_failed",
        _vr(_snap(nft_json=_ours(_NOFAMILY, _nrule(_A4), _nrule(_A6)))),
        {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")})
_vcheck("an impure nftables table does not hide the iptables rule",
        _vr(_snap(nft_json=_ours(_ACCEPT, _nrule(_A4)), ipt={4: _IPT0 + [_iline(_A4)]}), (_A4,)), {_A4: _PR})
_vcheck("a non-canonical rule naming the address gives not_canonical (the other addresses foreign_rule), in any spelling",
        (_vr(_snap(nft_json=_ours(_nrule(_A4, iif="oifname"), _nrule(_A6)))),
         _vr(_snap(nft_json=_ours(_nrule(_A4), _nrule("2001:DB8:2:0::50", iif="oifname"))), (_A6,))),
        ({_A4: _NP("not_canonical"), _A6: _NP("foreign_rule")}, {_A6: _NP("not_canonical")}))
_vcheck("a ct state match written with == or an accept verdict is not canonical",
        (_vr(_snap(nft_json=_ours(_nrule(_A4, op="=="))), (_A4,)),
         _vr(_snap(nft_json=_ours(_nrule(_A4, verdict="accept"))), (_A4,))),
        ({_A4: _NP("not_canonical")},) * 2)
_vcheck("counter values are ignored",
        _vr(_snap(nft_json=_ours(_nrule(_A4, packets=7), _nrule(_A6, packets=3)))), {_A4: _PR, _A6: _PR})
_vcheck("a rule without our comment, or with another comment, is not canonical",
        (_vr(_snap(nft_json=_ours(_nrule(_A4, comment=None))), (_A4,)),
         _vr(_snap(nft_json=_ours(_nrule(_A4, comment="other"))), (_A4,))),
        ({_A4: _NP("not_canonical")},) * 2)
_vcheck("our rule in another chain of our table is not canonical",
        _vr(_snap(nft_json=_ndoc(_ntab(), _nchain(), _nchain("input", "input"), _nrule(_A4, chain="input"))), (_A4,)),
        {_A4: _NP("not_canonical")})
_vcheck("a tagged iptables ACCEPT above our DROP gives foreign_rule",
        _vr(_snap(**_NO_NFT, ipt={4: _S0_ACCEPT_ABOVE}), (_A4,)), {_A4: _NP("foreign_rule")})
_vnear = [_S0_DROP4.replace("-j DROP", "-j ACCEPT"), _S0_DROP4.replace("-i wan0", "-o wan0"),
          _S0_DROP4.replace("NEW", "ESTABLISHED"), _S0_DROP4.replace("-d ", "-s "), _S0_DROP4.replace(" -j DROP", ""),
          _S0_DROP6]
_vbad = [(_l, _g) for _l in _vnear for _g in [_vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_l, _S0_DROP4]}), (_A4,))]
         if _g != {_A4: _NP("foreign_rule")}]
check("verify_rules: a tagged iptables rule that differs from our DROP in one part gives foreign_rule (target, -o for -i, "
      "state, -s for -d, no target, an IPv6 rule in the IPv4 listing)", not _vbad, f"{_vbad}")
_vcheck("an iptables rule above or between the tagged rules gives not_first; one below them does not",
        (_vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_UFW, _iline(_A4)]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_iline(_A4), _UFW, _iline("192.0.2.51")]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_iline(_A4), _UFW]}), (_A4,))),
        ({_A4: _NP("not_first")}, {_A4: _NP("not_first")}, {_A4: _PR}))
_vcheck("an iptables FORWARD line that cannot be read counts as another rule",
        (_vr(_snap(**_NO_NFT, ipt={4: _IPT0 + ['-A FORWARD -m comment --comment "x', _S0_DROP4]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + ["iptables: unexpected output", _S0_DROP4]}), (_A4,))),
        ({_A4: _NP("not_first")},) * 2)
_NOTICE = "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them."
_LEGACY_WARN = "# Warning: iptables-legacy tables present, use iptables-legacy to see them"
_vcheck("a notice in an -S listing counts as a line that cannot be read; the iptables-legacy notice does not",
        (_vr(_snap(**_NO_NFT, ipt={4: [_NOTICE] + _IPT0 + [_S0_DROP4]}), (_A4,)),
         _vr(_snap(raw={4: [_NOTICE.replace("filter", "raw")] + _RAW0}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_S0_DROP4, "", _LEGACY_WARN]}, raw={4: _RAW0 + ["", _LEGACY_WARN]}),
             (_A4,))),
        ({_A4: _NP("not_first")}, {_A4: _NP("untracked_traffic")}, {_A4: _PR}))
_vcheck("an iptables FORWARD chain that is not the built-in one gives chain_not_hooked; any policy is fine",
        (_vr(_snap(**_NO_NFT, ipt={4: ["-N FORWARD", _S0_DROP4]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: [_S0_DROP4]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + ["-N FORWARD", _S0_DROP4]}), (_A4,)),
         _vr(_snap(**_NO_NFT, ipt={4: ["-P FORWARD DROP", _S0_DROP4]}), (_A4,))),
        ({_A4: _NP("chain_not_hooked")},) * 3 + ({_A4: _PR},))
_IPF = (_ntab("ip", "filter", flags=["dormant"]), _nchain("FORWARD", "forward", "ip", "filter"))
_vcheck("a stopped iptables filter table (dormant, or FORWARD off the hook in the nft listing) gives chain_not_hooked",
        (_vr(_snap(nft_json=_ndoc(_ntab(), _nchain(), *_IPF), ipt={4: _IPT0 + [_S0_DROP4]}), (_A4,)),
         _vr(_snap(nft_json=_ndoc(_ntab(), _nchain(), _ntab("ip", "filter"), _nchain("FORWARD", None, "ip", "filter")),
                   ipt={4: _IPT0 + [_S0_DROP4]}), (_A4,)),
         _vr(_snap(nft_json=_ndoc(_ntab(), _nchain(), _ntab("ip6", "filter", flags=["dormant"]),
                                  _nchain("FORWARD", "forward", "ip6", "filter")), ipt={4: _IPT0 + [_S0_DROP4]}), (_A4,)),
         _vr(_snap(nft_json=_ndoc(_ntab(), _nchain(), _nrule(_A4), *_IPF), ipt={4: _IPT0 + [_S0_DROP4]}), (_A4,))),
        ({_A4: _NP("chain_not_hooked")}, {_A4: _NP("chain_not_hooked")}, {_A4: _PR}, {_A4: _PR}))
_vcheck("a tagged iptables DROP for a whole network gives foreign_rule",
        _vr(_snap(**_NO_NFT, ipt={4: _IPT0 + [_iline(_A4), _iline("192.0.2.0", plen=24)]}), (_A4,)),
        {_A4: _NP("foreign_rule")})
_vcheck("an -S listing handed over with several lines in one element is read line by line",
        (_vr(_snap(raw={4: ["-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-A PREROUTING -j CT --notrack"]})),
         _vr(_snap(**_NO_NFT, ipt={4: ["-P FORWARD ACCEPT\n" + _UFW, _S0_DROP4]}), (_A4,))),
        ({_A4: _NP("untracked_traffic"), _A6: _PR}, {_A4: _NP("not_first")}))
_vcheck("the first failing check decides: a failed read, forwarding, the uplinks, the route, notrack, a redirect, the rule",
        (_vr(_snap(forwarding={4: False}, nft_json=None)),
         _vr(_snap(forwarding={4: False}, defaults={4: []}), (_A4,)),
         _vr(_snap(defaults={4: []}, route_get={_A4: _VIA_WAN}), (_A4,)),
         _vr(_snap(defaults={4: []}, route_get={_A4: _LOCAL4}), (_A4,)),
         _vr(_snap(route_get={_A4: _LOCAL4}, raw={4: _S0_RAW}), (_A4,)),
         _vr(_snap(route_get={_A4: _VIA_WAN}, raw={4: _S0_RAW}), (_A4,)),
         _vr(_snap(nft_json=_ndoc(*_NETDEV_FWD), raw={4: _S0_RAW}), (_A4,)),
         _vr(_snap(nft_json=_ndoc(*_NETDEV_FWD)), (_A4,))),
        ({_A4: _NC("tool_failed"), _A6: _NC("tool_failed")}, {_A4: _NP("forwarding_off")}, {_A4: _NC("wan_unknown")},
         {_A4: _NC("wan_unknown")}, {_A4: _NP("local_address")}, {_A4: _NP("route_via_wan")}, {_A4: _NP("untracked_traffic")},
         {_A4: _NP("redirected_traffic")}))
try:
    _got = (ds.verify_rules(None, [_A4], None), ds.verify_rules(_snap(), None, None),
            ds.verify_rules(_snap(), [_A4, "controller"], None))
except Exception as _ex:
    _got = f"raised {type(_ex).__name__}"
_vcheck("never raises: no snapshot, no address list, a name instead of an address", _got,
        ({_A4: _NC("tool_failed")}, {}, {_A4: _PR, "controller": _NC("tool_failed")}))
try:
    _got = ds.verify_rules(_snap(), _A4, None)
except Exception as _ex:
    _got = f"raised {type(_ex).__name__}"
_vcheck("one address given as text is one address", _got, {_A4: _PR})
_s_pure = _snap(nft_json=_ours(_nrule(_A6), _nrule(_A4, packets=9)), ipt={4: _IPT0 + [_iline(_A4)]})
_s_before = _copy.deepcopy(_s_pure)
_r1, _r2 = _vr(_s_pure), _vr(_s_pure)
check("verify_rules: pure and repeatable (snapshot unchanged, the same answer twice, addresses in the order given)",
      _s_pure == _s_before and _r1 == _r2 == {_A4: _PR, _A6: _PR} and list(_r1) == [_A4, _A6], f"{_r1} {_r2}")

print("Rule check: the reading side (gates, reads, deadline)")
_RAWTXT = "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n"
_NFTCMD = ("nft", "-j", "-t", "list", "ruleset")
_D4CMD = ("ip", "-4", "-j", "route", "show", "table", "all", "default")
_D6CMD = ("ip", "-6", "-j", "route", "show", "table", "all", "default")
def _rgcmd(ip): return ("ip", "-j", "route", "get", ip)
def _iptcmd(f, *rest): return ("iptables" if f == 4 else "ip6tables",) + tuple(rest)
def _fake_host(over=None, absent=(), calls=None, tick=None):
    out = {_NFTCMD: json.dumps(_ours(_nrule(_A4), _nrule(_A6))),
           _iptcmd(4, "-V"): "iptables v1.8.11 (nf_tables)\n", _iptcmd(6, "-V"): "ip6tables v1.8.11 (nf_tables)\n",
           _iptcmd(4, "-w", "5", "-S", "FORWARD"): "-P FORWARD ACCEPT\n",
           _iptcmd(6, "-w", "5", "-S", "FORWARD"): "-P FORWARD ACCEPT\n",
           _iptcmd(4, "-w", "5", "-t", "raw", "-S"): _RAWTXT, _iptcmd(6, "-w", "5", "-t", "raw", "-S"): _RAWTXT,
           _D4CMD: json.dumps(_dflt("wan0")), _D6CMD: json.dumps([_D6]),
           _rgcmd(_A4): json.dumps(_rget(_A4)), _rgcmd(_A6): json.dumps(_rget(_A6)),
           ("iptables-legacy", "-w", "5", "-t", "raw", "-S"): _RAWTXT,
           ("ip6tables-legacy", "-w", "5", "-t", "raw", "-S"): _RAWTXT}
    out.update(over or {})
    def run(cmd, deadline_at):
        if calls is not None:
            calls.append((tuple(cmd), deadline_at))
        if tick is not None:
            tick(tuple(cmd))
        if cmd[0] in absent:
            return "absent"
        return out.get(tuple(cmd))
    return run
class _Tripwire(Exception):
    pass
def _s3(addrs=(_A4, _A6), linux=True, root=True, run=None, legacy=lambda f: set(), nft_use=lambda: None,
        fwd=lambda v6: True, wan=None, verify=None, **kw):
    saved = (ds._is_linux, ds.is_root, ds.host_forwards, ds.legacy_tables, ds.nf_tables_in_use, ds.verify_rules)
    ds._is_linux, ds.is_root, ds.host_forwards = (lambda: linux), (lambda: root), fwd
    ds.legacy_tables, ds.nf_tables_in_use = legacy, nft_use
    if verify is not None:
        ds.verify_rules = verify
    try:
        return ds.check_rules(addrs, wan, run=run, **kw)
    except Exception as e:
        return f"raised {type(e).__name__}: {e}"
    finally:
        (ds._is_linux, ds.is_root, ds.host_forwards, ds.legacy_tables, ds.nf_tables_in_use, ds.verify_rules) = saved
def _gated(**kw):
    touched = []
    def trip(*a, **k):
        touched.append(a[:1])
        raise _Tripwire("touched the host")
    real_popen, real_run = subprocess.Popen, subprocess.run
    subprocess.Popen = subprocess.run = trip
    try:
        got = _s3(run=trip, legacy=trip, nft_use=trip, fwd=trip, **kw)
    finally:
        subprocess.Popen, subprocess.run = real_popen, real_run
    return got, touched
_g, _t = _gated(linux=False)
check("rule check: off Linux nothing runs (not_linux for every address; no command, no read)",
      _g == ({_A4: _NC("not_linux"), _A6: _NC("not_linux")}, None, []) and not _t, f"{_g} touched={_t}")
_g, _t = _gated(root=False)
check("rule check: without root nothing runs (not_root for every address; no command, no read)",
      _g == ({_A4: _NC("not_root"), _A6: _NC("not_root")}, None, []) and not _t, f"{_g} touched={_t}")
_calls = []
_g = _s3(run=_fake_host(calls=_calls))
_cmds = [c for c, _ in _calls]
check("rule check: the IPv4 default routes are read with -4 (without it ip lists the IPv6 defaults too)",
      _D4CMD in _cmds and ("ip", "-j", "route", "show", "table", "all", "default") not in _cmds, f"{_cmds}")
check("rule check: the nft ruleset is read once, as JSON with set contents left out (nft -j -t list ruleset)",
      _cmds.count(_NFTCMD) == 1 and not [c for c in _cmds if c[0] == "nft" and c != _NFTCMD], f"{_cmds}")
check("rule check: a healthy host reads as present for both families (backend both, no notes)",
      _g == ({_A4: _PR, _A6: _PR}, "both", []), f"{_g}")
check("rule check: iptables reads wait for the lock (-w 5) and list only the FORWARD chain and the raw table",
      {c for c in _cmds if c[0] in ("iptables", "ip6tables")} == {_iptcmd(f, *r) for f in (4, 6) for r in (
          ("-V",), ("-w", "5", "-S", "FORWARD"), ("-w", "5", "-t", "raw", "-S"))}, f"{_cmds}")
_calls = []
_g = _s3(run=_fake_host(calls=_calls), clock=lambda: 1000.0)
check("rule check: each read gets at most CMD_TIMEOUT, and never past the deadline",
      _calls and all(d == 1000.0 + min(ds.CMD_TIMEOUT, ds.RULE_DEADLINE) for _c, d in _calls),
      f"{_calls[:3]}")
_many = [f"10.{i // 65536}.{i // 256 % 256}.{i % 256}" for i in range(ds.MAX_FIX_HOSTS + 1)]
_g, _t = _gated(addrs=_many)
check("rule check: more than MAX_FIX_HOSTS addresses nothing runs (too_many for every address)",
      isinstance(_g, tuple) and set(_g[0].values()) == {_NC("too_many")} and len(_g[0]) == len(_many) and not _t,
      f"{str(_g)[:200]} touched={_t}")
_calls = []
_g = _s3(addrs=_many[:-1], run=_fake_host(calls=_calls))
check("rule check: exactly MAX_FIX_HOSTS addresses are read (the cap is not hit)",
      isinstance(_g, tuple) and _NC("too_many") not in _g[0].values() and _calls, f"{str(_g)[:200]}")
_calls = []
_g = _s3(addrs=[_A4] * (ds.MAX_FIX_HOSTS + 5), run=_fake_host(calls=_calls))
check("rule check: the cap counts distinct addresses (repeats of one address are one)",
      _g == ({_A4: _PR}, "both", []) and [c for c, _ in _calls].count(_rgcmd(_A4)) == 1, f"{_g}")
_g, _t = _gated(addrs=[])
check("rule check: no address, nothing runs and nothing is returned", _g == ({}, None, []) and not _t, f"{_g} {_t}")
_calls = []
_g = _s3(addrs=(_A4,), run=_fake_host(calls=_calls))
check("rule check: only the families in use are read (an IPv4 address alone reads no IPv6 listing or route)",
      _g == ({_A4: _PR}, "both", []) and not [c for c, _ in _calls if c[0] == "ip6tables" or c[:2] == ("ip", "-6")],
      f"{_g} {[c for c, _ in _calls]}")
_calls = []
_g = _s3(addrs=(_A6, _A4, _A6), run=_fake_host(calls=_calls))
check("rule check: each address once, in the order given, one route read each",
      isinstance(_g, tuple) and list(_g[0]) == [_A6, _A4] and [c for c, _ in _calls].count(_rgcmd(_A6)) == 1,
      f"{_g}")
_clock = [1000.0]
def _tick25(cmd):
    _clock[0] += 25.0
_calls = []
_g = _s3(run=_fake_host(calls=_calls, tick=_tick25), clock=lambda: _clock[0])
check("rule check: no read starts after the deadline; every address left unread is tool_failed",
      isinstance(_g, tuple) and _g[0] == {_A4: _NC("tool_failed"), _A6: _NC("tool_failed")} and len(_calls) == 3
      and any("deadline" in n for n in _g[2]) and all(d <= 1060.0 for _c, d in _calls), f"{_g} {len(_calls)}")
_clock = [1000.0]
def _tick_route(cmd):
    if cmd[:4] == ("ip", "-j", "route", "get"):
        _clock[0] += 100.0
_g = _s3(run=_fake_host(tick=_tick_route), clock=lambda: _clock[0])
check("rule check: an address whose route read the deadline cut off is tool_failed; the one read before it stands",
      isinstance(_g, tuple) and _g[0] == {_A4: _PR, _A6: _NC("tool_failed")}
      and "could not read the route of 1 address" in _g[2], f"{_g}")
_g = _s3(run=_fake_host(absent=("nft", "iptables", "ip6tables")), nft_use=lambda: False)
check("rule check: without nft and iptables every address is no_backend (backend none)",
      _g == ({_A4: _NC("no_backend"), _A6: _NC("no_backend")}, "none", ["neither nft nor iptables is installed"]),
      f"{_g}")
_ipt_ours = {_iptcmd(4, "-w", "5", "-S", "FORWARD"): "-P FORWARD ACCEPT\n" + _iline(_A4) + "\n"}
_g = _s3(addrs=(_A4,), run=_fake_host(over=_ipt_ours, absent=("nft",)), nft_use=lambda: None)
check("rule check: without nft, a kernel whose nf_tables ruleset may be in use leaves the address unchecked, "
      "with a note to install nftables",
      isinstance(_g, tuple) and _g[0] == {_A4: _NC("tool_failed")} and _g[1] == "iptables"
      and any("install nftables" in n for n in _g[2]), f"{_g}")
_g = _s3(addrs=(_A4,), run=_fake_host(over=_ipt_ours, absent=("nft",)), nft_use=lambda: False)
check("rule check: without nft and with no nf_tables ruleset possible, iptables alone can show the rule present",
      _g == ({_A4: _PR}, "iptables", []), f"{_g}")
_legacy_v = {_iptcmd(4, "-V"): "iptables v1.8.7 (legacy)\n"}
_calls = []
_g = _s3(addrs=(_A4,), run=_fake_host(over=_legacy_v, calls=_calls), legacy=lambda f: set())
_cmds = [c for c, _ in _calls]
_calls2 = []
_g2 = _s3(addrs=(_A4,), run=_fake_host(over={**_legacy_v, **_ipt_ours}, absent=("nft",), calls=_calls2),
          legacy=lambda f: {"filter"}, nft_use=lambda: False)
_cmds2 = [c for c, _ in _calls2]
check("rule check: with legacy iptables a table that is not loaded is never listed (listing would load its module)",
      _g == ({_A4: _PR}, "both", []) and _iptcmd(4, "-V") in _cmds
      and not [c for c in _cmds if c[0].startswith("iptables") and c != _iptcmd(4, "-V")]
      and _iptcmd(4, "-w", "5", "-S", "FORWARD") in _cmds2 and _iptcmd(4, "-w", "5", "-t", "raw", "-S") not in _cmds2,
      f"{_g} {_cmds} {_cmds2}")
check("rule check: with legacy iptables a loaded filter table is listed and our rule there counts",
      _g2 == ({_A4: _PR}, "iptables", []) and not [c for c in _cmds2 if c[0] == "iptables-legacy"], f"{_g2} {_cmds2}")
_calls = []
_g = _s3(addrs=(_A4,), run=_fake_host(calls=_calls), legacy=lambda f: {"filter"})
_lraw = {("iptables-legacy", "-w", "5", "-t", "raw", "-S"): _RAWTXT + "-A PREROUTING -j CT --notrack\n"}
_calls2 = []
_g2 = _s3(addrs=(_A4,), run=_fake_host(over=_lraw, calls=_calls2), legacy=lambda f: {"raw", "filter"})
check("rule check: the legacy raw table is listed only when it is loaded, and a notrack there counts",
      _g == ({_A4: _PR}, "both", []) and not [c for c, _ in _calls if c[0] == "iptables-legacy"]
      and _g2 == ({_A4: _NP("untracked_traffic")}, "both", [])
      and ("iptables-legacy", "-w", "5", "-t", "raw", "-S") in [c for c, _ in _calls2], f"{_g} {_g2}")
_g = _s3(addrs=(_A4,), run=_fake_host(absent=("iptables-legacy",)), legacy=lambda f: {"raw"})
check("rule check: a loaded legacy raw table that cannot be listed (no iptables-legacy) leaves the address unchecked",
      isinstance(_g, tuple) and _g[0] == {_A4: _NC("tool_failed")}
      and "could not read the loaded legacy raw table (IPv4)" in _g[2], f"{_g}")
_g = _s3(addrs=(_A4,), run=_fake_host(), legacy=lambda f: None)
check("rule check: a legacy table list that cannot be read leaves the address unchecked",
      isinstance(_g, tuple) and _g[0] == {_A4: _NC("tool_failed")}, f"{_g}")
_bad_reads = [{_NFTCMD: "not json"}, {_NFTCMD: '{"nftables": 5}'}, {_NFTCMD: None}, {_D4CMD: "{"}, {_D4CMD: None},
              {_D4CMD: '{"dst": "default"}'}, {_rgcmd(_A4): "["}, {_rgcmd(_A4): None},
              {_iptcmd(4, "-w", "5", "-S", "FORWARD"): None}, {_iptcmd(4, "-w", "5", "-t", "raw", "-S"): None},
              {_iptcmd(4, "-V"): None}]
_vbad = [(b, g) for b in _bad_reads for g in [_s3(addrs=(_A4,), run=_fake_host(over=b))]
         if not (isinstance(g, tuple) and g[0] == {_A4: _NC("tool_failed")} and g[2])]
check("rule check: a failed or unparsable read is never an empty listing (tool_failed, with a note)", not _vbad,
      f"{_vbad[:2]}")
_g = _s3(addrs=(_A4,), run=_fake_host(), fwd=lambda v6: None)
check("rule check: an unreadable forwarding switch leaves the address unchecked, with a note",
      isinstance(_g, tuple) and _g[0] == {_A4: _NC("tool_failed")}
      and "could not read the forwarding switch (IPv4)" in _g[2], f"{_g}")
_g = _s3(addrs=(_A4,), run=_fake_host(over={_D4CMD: "\n"}))
check("rule check: empty route output reads as no routes (uplinks unknown, not a read error)",
      _g == ({_A4: _NC("wan_unknown")}, "both", []), f"{_g}")
_MAPPED, _ZONED = "::ffff:192.0.2.50", "fe80::1%lan0"
_calls = []
_g = _s3(addrs=(_MAPPED, _ZONED), run=_fake_host(calls=_calls))
check("rule check: an IPv4-mapped or zoned IPv6 address gets no route read and is not checked",
      isinstance(_g, tuple) and _g[0] == {_MAPPED: _NC("tool_failed"), _ZONED: _NC("tool_failed")}
      and not [c for c, _ in _calls if c[:4] == ("ip", "-j", "route", "get")], f"{_g}")
def _boom(cmd, deadline_at):
    raise RuntimeError("reader bug")
_got = (_s3(addrs=(_A4,), run=_boom), _s3(addrs=(_A4,), run=_fake_host(), verify=lambda *a: {}), _s3(addrs=5))
check("rule check: never raises (a reader that raises, a verifier answer without the address, an address list "
      "that cannot be read)",
      _got == (({_A4: _NC("tool_failed")}, None, ["the rule check failed"]), ({_A4: _NC("tool_failed")}, "both", []),
               ({}, None, [])), f"{_got}")
_marker = "MARKER-RULESET-TEXT-7f3a"
_noisy = {_NFTCMD: json.dumps(_ours(_nrule(_A4), _nother("inet", "danfoss_shield", "forward",
                                                         [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}},
                                                                     "right": _marker}}, {"accept": None}])))}
_logbuf = io.StringIO()
_lh = ds.logging.StreamHandler(_logbuf)
_lg = ds.logging.getLogger("danfoss_shield")
_old_level = _lg.level
_lg.addHandler(_lh)
_lg.setLevel(ds.logging.DEBUG)
try:
    _g = _s3(addrs=(_A4,), run=_fake_host(over=_noisy))
finally:
    _lg.removeHandler(_lh)
    _lg.setLevel(_old_level)
    _lh.close()
check("rule check: nothing a read prints reaches the log or the notes (even at debug)",
      isinstance(_g, tuple) and _g[0] == {_A4: _NP("foreign_rule")} and _marker not in _logbuf.getvalue()
      and _marker not in repr(_g), f"{_g}")
_kdir = Path(tempfile.mkdtemp(prefix="ds_kcfg_"))
def _kfile(name, text, gz=False):
    p = _kdir / name
    if gz:
        import gzip as _gz
        with _gz.open(p, "wt", encoding="ascii") as fh:
            fh.write(text)
    else:
        p.write_text(text, encoding="ascii")
    return str(p)
_kc = {"m": _kfile("m", "CONFIG_NETFILTER=y\nCONFIG_NF_TABLES=m\n"),
       "ygz": _kfile("y.gz", "CONFIG_NF_TABLES_INET=y\nCONFIG_NF_TABLES=y\n", gz=True),
       "n": _kfile("n", "# CONFIG_NF_TABLES is not set\n"), "none": _kfile("none", "CONFIG_NF_TABLES_INET=y\n"),
       "badgz": _kfile("bad.gz", "this is not gzip data")}
_kmissing = str(_kdir / "missing")
_got = [ds.kernel_config("CONFIG_NF_TABLES", c) for c in (
    (_kc["m"],), (_kc["ygz"],), (_kc["n"],), (_kc["none"],), (_kmissing, _kc["m"]), (_kc["badgz"], _kc["n"]),
    (_kmissing,), (str(_kdir / "x-{release}"),))]
check("kernel_config: y, m and n read from a plain or gzip file; the first readable file decides; missing key or no "
      "readable file is None",
      _got == ["m", "y", "n", None, "m", "n", None, None], f"{_got}")
_mods_with = _kfile("mods1", "nf_conntrack 1 0 - Live 0x0\nnf_tables 249856 0 - Live 0x0\n")
_mods_without = _kfile("mods2", "nf_tables_set 1 0 - Live 0x0\nip_tables 1 0 - Live 0x0\n")
_got = [ds.nf_tables_in_use((_kc["ygz"],), _mods_without), ds.nf_tables_in_use((_kc["m"],), _mods_with),
        ds.nf_tables_in_use((_kc["m"],), _mods_without), ds.nf_tables_in_use((_kc["n"],), _mods_with),
        ds.nf_tables_in_use((_kmissing,), _mods_without), ds.nf_tables_in_use((_kc["m"],), _kmissing)]
check("nf_tables_in_use: False only without nf_tables or with its module not loaded; built in, loaded or unknown "
      "is None",
      _got == [None, None, False, False, None, None], f"{_got}")
_names = _kfile("names", "raw\nfilter\n")
_got = [ds.legacy_tables(4, {4: _names}), ds.legacy_tables(6, {6: _kmissing}), ds.legacy_tables(4, {4: str(_kdir)})]
check("legacy_tables: the loaded tables, an empty set when the list does not exist, None when it cannot be read",
      _got == [{"raw", "filter"}, set(), None], f"{_got}")
check("rule check: deeply nested JSON from a read is a failed read, not a crash",
      ds._json_of("[" * 200000, "routes") is None and ds._json_of("[" * 200000, "nft") is None)
_trip_calls = []
def _trip_popen(*a, **k):
    _trip_calls.append(a)
    raise _Tripwire("spawned")
_real_popen = subprocess.Popen
subprocess.Popen = _trip_popen
try:
    _got = ds.read_command(["/bin/sh", "-c", "printf x"], ds.time.monotonic() - 1)
finally:
    subprocess.Popen = _real_popen
check("read_command: no time left starts no command (None)", _got is None and not _trip_calls, f"{_got} {_trip_calls}")
if sys.platform.startswith("linux"):
    def _rc(script, wait=10.0, cap=ds.RULE_READ_CAP):
        _st = ds.time.monotonic()
        _out = ds.read_command(["/bin/sh", "-c", script], _st + wait, cap)
        return _out, ds.time.monotonic() - _st
    check("read_command: the output of a command that exits 0", _rc("printf 'ok\\n'")[0] == "ok\n")
    check("read_command: an exit code other than 0 is a failed read", _rc("printf x; exit 3")[0] is None)
    check("read_command: a command that is not installed is absent",
          ds.read_command(["danfoss-shield-no-such-tool"], ds.time.monotonic() + 5) == "absent")
    _o, _el = _rc("head -c 5000 /dev/zero", cap=1000)
    check("read_command: output past the cap is a failed read, even when the command exits 0", _o is None, f"{_o!r}")
    _o, _el = _rc("head -c 3000000 /dev/zero", cap=1000)
    check("read_command: a flood is stopped at the cap (None, quickly)", _o is None and _el < 5, f"{_el:.1f}s")
    _o, _el = _rc("sleep 5", wait=0.3)
    check("read_command: a run past the deadline is killed (None, well before it would end)", _o is None and _el < 3,
          f"{_o!r} {_el:.1f}s")
    _pidf = _kdir / "left.pid"
    _o, _el = _rc(f"sleep 5 & echo $! > '{_pidf}'; printf x", wait=0.5)
    def _gone(pid):
        _end = ds.time.monotonic() + 3
        while ds.time.monotonic() < _end:
            try:
                _state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except (OSError, IndexError):
                return True
            if _state == "Z":
                return True
            ds.time.sleep(0.05)
        return False
    _left = int(_pidf.read_text().strip()) if _pidf.exists() else None
    check("read_command: a process the command started that holds the output open is killed at the deadline (None)",
          _o is None and _el < 3 and _left is not None and _gone(_left), f"{_o!r} {_el:.1f}s pid={_left}")
    check("read_command: a command that closes its output and exits 0 a moment later is read in full",
          _rc("printf ok; exec >&-; sleep 0.3; exit 0")[0] == "ok")
    check("read_command: the command gets the fixed PATH and the C locale, nothing from the caller",
          _rc("printf '%s|%s|%s' \"$PATH\" \"$LC_ALL\" \"${HOME-unset}\"")[0] == f"{ds.SAFE_PATH}|C|unset")
    check("read_command: output that is not UTF-8 is a failed read", _rc("printf '\\377'")[0] is None)
else:
    for _n in ("the output of a command that exits 0", "an exit code other than 0 is a failed read",
               "a command that is not installed is absent", "output past the cap is a failed read, even when the "
               "command exits 0", "a flood is stopped at the cap (None, quickly)", "a run past the deadline is killed "
               "(None, well before it would end)", "a process the command started that holds the output open is killed "
               "at the deadline (None)", "a command that closes its output and exits 0 a moment later is read in full",
               "the command gets the fixed PATH and the C locale, nothing from the caller",
               "output that is not UTF-8 is a failed read"):
        skip(f"read_command: {_n}")

print("JSON report, schema 1")
_REAL_CHECK_RULES = ds.check_rules
def _rules_present(addresses, wan_cfg, **kw):
    return {a: ("present", "") for a in dict.fromkeys(addresses)}, "nftables", []
ds.check_rules = _rules_present
_TOP = {"schema", "schema_version", "tool", "command", "started_utc", "finished_utc", "exit_code", "status",
        "summary", "results"}
_SCAN_SUM = {"total", "probe_errors", "silent", "own", "silent_own", "all_refused", "unresolved",
             "nothing_answered", "silent_ok", "export_failed", "rule_check", "rule_backend", "rule_checked_utc",
             "rule_present", "rule_not_present", "rule_not_checked", "incomplete", "ipv6_unchecked"}
_BANNED = {"argv", "key", "host", "user", "path", "firmware", "api_key"}
_SCAN_ROW = {"ip", "port", "controller", "match", "auth", "partial_probe", "timestamp", "body_snippet", "rule",
             "rule_reason"}
_SHODAN_ROW = {"ip", "port", "controller", "org"}
def _all_keys(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _all_keys(x)
    elif isinstance(v, list):
        for x in v:
            yield from _all_keys(x)
def _all_strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _all_strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _all_strings(x)
def _ascii_clean(raw):
    return bool(raw) and all(b == 10 or 32 <= b < 127 for b in raw)
def _load(f):
    raw = f.read_bytes() if f.exists() else b""
    try:
        return raw, json.loads(raw.decode("ascii"))
    except ValueError:
        return raw, {}
_jdir = Path(tempfile.mkdtemp())
_evil = "a\x1bb\x7fc\u202ed\u009be\u00e9"
_base_meta = {"unresolved": [], "total": 4, "probe_errors": 0, "silent": 0, "own": 0, "silent_own": 0, "all_refused": 0}
def _scan_rows(rows, meta=None):
    return lambda *a, **k: (rows, dict(_base_meta, **(meta or {})))
_ts = "2026-01-01T00:00:00+00:00"
_row_open = {"ip": "192.168.1.5", "port": 80, "controller": "Danfoss StoreView", "match": "StoreView",
             "auth": ds.AUTH_OPEN, "timestamp": _ts, "body_snippet": _evil}
_row_unk = {"ip": "192.168.1.6", "port": 8080, "controller": ds.XWEB_LABEL, "match": "XWEB", "auth": ds.AUTH_UNKNOWN,
            "partial_probe": [443], "timestamp": _ts, "body_snippet": ""}
_row_clo = {"ip": "192.168.1.7", "port": 80, "controller": "Danfoss StoreView", "match": "AK-SM", "auth": ds.AUTH_CLOSED,
            "timestamp": _ts, "body_snippet": "", "extra": "not in the schema"}
_docs = {}
for _n, _rows, _meta, _want in (("complete", [_row_clo], {}, (0, "complete")),
                                ("incomplete", [_row_clo, _row_unk], {}, (1, "incomplete")),
                                ("vulnerable", [_row_open, _row_unk], {"unresolved": ["typed-name.example"]}, (2, "vulnerable"))):
    _f = _jdir / f"{_n}.json"
    _rc, _o = run_main(["scan", "192.168.1.0/29", "-o", str(_f)], {"scan_targets": _scan_rows(_rows, _meta)})
    _raw, _doc = _load(_f)
    _docs[_n] = (_raw, _doc)
    check(f"report {_n}: exit_code in the file equals the real exit code {_want[0]}",
          _rc == _want[0] and _doc.get("exit_code") == _rc, f"rc={_rc} file={_doc.get('exit_code')}")
    check(f"report {_n}: status {_want[1]}", _doc.get("status") == _want[1], f"{_doc.get('status')}")
    check(f"report {_n}: exact keys at every level",
          set(_doc) == _TOP and set(_doc.get("tool", {})) == {"name", "version"}
          and set(_doc.get("summary", {})) == _SCAN_SUM
          and len(_doc.get("results", [])) == len(_rows)
          and all(set(r) == _SCAN_ROW for r in _doc.get("results", [])), f"{_doc}")
_raw, _doc = _docs["vulnerable"]
check("report: schema name, version and tool", _doc.get("schema") == "danfoss-shield/report"
      and _doc.get("schema_version") == 1 and _doc.get("tool") == {"name": "danfoss-shield", "version": ds.VERSION})
check("report: command is the subcommand name", _doc.get("command") == "scan")
check("report: a missing value is null, never absent",
      _doc["results"][0]["partial_probe"] is None and _doc["results"][1]["partial_probe"] == [443], f"{_doc.get('results')}")
check("report: unresolved is a count; the typed name is not in the file",
      _doc["summary"]["unresolved"] == 1 and b"typed-name" not in _raw, f"{_doc.get('summary')}")
check("report: no banned key name anywhere", not (set(_all_keys(_doc)) & _BANNED), f"{set(_all_keys(_doc)) & _BANNED}")
check("report: pure ASCII, no control bytes", _ascii_clean(_raw))
check("report: no control or format character survives in any string",
      all(ch.isprintable() for s in _all_strings(_doc) for ch in s), f"{_doc['results'][0]['body_snippet']!r}")
check("report: started and finished are UTC times",
      all(str(_doc.get(k, "")).endswith("+00:00") for k in ("started_utc", "finished_utc")))
_f = _jdir / "check.json"
_rc, _o = run_main(["check", "192.168.1.5", "-o", str(_f)], {"scan_targets": _scan_rows([_row_clo])})
check("report: the check command names itself", _load(_f)[1].get("command") == "check" and _rc == 0, f"rc={_rc}")
try:
    ds.export_results([], str(_jdir / "none.json"))
    check("a .json export without the report document is refused", False, "no raise")
except ValueError:
    check("a .json export without the report document is refused", True)
try:
    ds.report_json({"x": float("nan")})
    check("a NaN never reaches the file", False, "no raise")
except ValueError:
    check("a NaN never reaches the file", True)
_saved_key_env = os.environ.get("SHODAN_API_KEY")
os.environ["SHODAN_API_KEY"] = "PLANTED-ENV-KEY-7731"
_sh_data = {"matches": [{"ip_str": "8.8.8.5", "port": 80, "data": "StoreView", "org": "Org" + _evil}], "total": 1}
_sh_argv = ["shodan", "--api-key", "PLANTED-ARGV-KEY-9913", "--net", "8.8.8.0/28", "--authorized", "-o"]
_f = _jdir / "shodan.json"
_rc, _o = run_main(_sh_argv + [str(_f)], {"_shodan_search": lambda key, q: _sh_data})
_raw, _doc = _load(_f)
check("shodan report: lookup_only, exit 0", _rc == 0 and _doc.get("status") == "lookup_only" and _doc.get("exit_code") == 0,
      f"rc={_rc} {_doc.get('status')}")
check("shodan report: exact keys at every level", set(_doc) == _TOP
      and set(_doc.get("summary", {})) == {"matches", "outside", "truncated"}
      and len(_doc.get("results", [])) == 1 and all(set(r) == _SHODAN_ROW for r in _doc["results"]), f"{_doc}")
check("shodan report: device text is cleaned, file is pure ASCII",
      _ascii_clean(_raw) and all(ch.isprintable() for s in _all_strings(_doc) for ch in s))
_logtxt = ds.log_file().read_text(encoding="utf-8", errors="replace") if ds.log_file().exists() else ""
check("a planted key in env and argv appears nowhere in the report, the log or the output",
      b"PLANTED" not in _raw and "PLANTED" not in _logtxt and "PLANTED" not in _o)
_f = _jdir / "shodan-trunc.json"
_rc, _o = run_main(_sh_argv + [str(_f)], {"_shodan_search": lambda key, q: dict(_sh_data, total=5)})
_doc = _load(_f)[1]
check("shodan report: truncated -> incomplete, exit 1", _rc == 1 and _doc.get("status") == "incomplete"
      and _doc.get("exit_code") == 1 and _doc.get("summary", {}).get("truncated") is True, f"rc={_rc} {_doc}")
_f = _jdir / "shodan-outside.json"
_out_data = {"matches": _sh_data["matches"] + [{"ip_str": "9.9.9.9", "port": 80, "data": "StoreView", "org": "x"}], "total": 2}
_rc, _o = run_main(_sh_argv + [str(_f)], {"_shodan_search": lambda key, q: _out_data})
_doc = _load(_f)[1]
check("shodan report: a result outside the range -> incomplete, exit 1, not saved", _rc == 1
      and _doc.get("status") == "incomplete" and _doc.get("summary", {}).get("outside") == 1
      and [r["ip"] for r in _doc.get("results", [])] == ["8.8.8.5"], f"rc={_rc} {_doc}")
check("shodan_exit_code never says complete",
      all(ds.shodan_exit_code(t, o)[1] != "complete" for t in (False, True) for o in (0, 1)))
if _saved_key_env is None:
    os.environ.pop("SHODAN_API_KEY", None)
else:
    os.environ["SHODAN_API_KEY"] = _saved_key_env

print("Release assets")
import hashlib
_mr_spec = importlib.util.spec_from_file_location("make_release", HERE.parent / "tools" / "make_release.py")
mr = importlib.util.module_from_spec(_mr_spec)
_mr_spec.loader.exec_module(mr)
def _mr_at(root, *a):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = mr.main(list(a) + ["--root", str(root)])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()
_tool_bytes = (HERE.parent / "danfoss_shield.py").read_bytes()
_tool_sha = hashlib.sha256(_tool_bytes).hexdigest()
_rel = Path(tempfile.mkdtemp())
(_rel / "danfoss_shield.py").write_bytes(_tool_bytes)
_rc1, _o1, _e1 = _mr_at(_rel)
_first = {q.name: q.read_bytes() for q in (_rel / "dist").iterdir()}
_rc2, _o2, _e2 = _mr_at(_rel)
_second = {q.name: q.read_bytes() for q in (_rel / "dist").iterdir()}
_sbom_name = f"danfoss-shield-{ds.VERSION}.cdx.json"
check("release: dist holds exactly the three assets",
      _rc1 == 0 and set(_first) == {"danfoss_shield.py", _sbom_name, "SHA256SUMS"}, f"rc={_rc1} {sorted(_first)} {_e1}")
check("release: two runs give identical bytes", _rc2 == 0 and _first == _second)
check("release: the tool asset is the tool, byte for byte", _first.get("danfoss_shield.py") == _tool_bytes)
_sbom = json.loads(_first.get(_sbom_name, b"{}").decode("ascii"))
_comp = (_sbom.get("components") or [{}])[0]
check("release: the SBOM hash equals the tool hash", _comp.get("hashes") == [{"alg": "SHA-256", "content": _tool_sha}], f"{_comp}")
check("release: SBOM is CycloneDX 1.7, one component, MIT, a purl that names the tag v<version>, no dependencies, no timestamp",
      _sbom.get("bomFormat") == "CycloneDX" and _sbom.get("specVersion") == "1.7" and len(_sbom.get("components", [])) == 1
      and _comp.get("licenses") == [{"license": {"id": "MIT"}}]
      and _comp.get("purl") == f"pkg:github/drg-src/danfoss-shield@v{ds.VERSION}" and _comp.get("version") == ds.VERSION
      and _sbom.get("dependencies") == [{"ref": _comp.get("bom-ref"), "dependsOn": []}]
      and b"timestamp" not in _first.get(_sbom_name, b""), f"{_sbom}")
check("release: SHA256SUMS lists exactly the tool and the SBOM in sha256sum -c format",
      _first.get("SHA256SUMS", b"").decode("ascii").splitlines()
      == [f"{_tool_sha}  danfoss_shield.py", f"{hashlib.sha256(_first.get(_sbom_name, b'')).hexdigest()}  {_sbom_name}"])
check("release: the printed lines are the SHA256SUMS file", _o1 == _first.get("SHA256SUMS", b"").decode("ascii"))
check("release: --check passes on a fresh dist", _mr_at(_rel, "--check")[0] == 0)
_asset = _rel / "dist" / _sbom_name
_asset.write_bytes(_asset.read_bytes() + b" ")
check("release: --check finds a changed asset (exit 1)", _mr_at(_rel, "--check")[0] == 1)
_asset.unlink()
check("release: --check finds a missing asset (exit 1)", _mr_at(_rel, "--check")[0] == 1)
_mr_at(_rel)
(_rel / "dist" / "danfoss-shield-0.9.0.cdx.json").write_bytes(b"{}\n")
check("release: --check reports a file in dist that is not an asset (exit 1)", _mr_at(_rel, "--check")[0] == 1)
(_rel / "dist" / "danfoss-shield-0.9.0.cdx.json").unlink()
check("release: --check passes again once the extra file is gone", _mr_at(_rel, "--check")[0] == 0)
_rel2 = Path(tempfile.mkdtemp())
(_rel2 / "danfoss_shield.py").write_bytes(b'raise SystemExit("must not run")\nVERSION = "9.8.7"\n')
check("release: VERSION is read with ast, the tool is never run",
      mr.read_version((_rel2 / "danfoss_shield.py").read_bytes()) == "9.8.7" and _mr_at(_rel2)[0] == 0)
(_rel2 / "danfoss_shield.py").write_bytes(b'VERSION = "1.2"\n')
check("release: a malformed VERSION is refused (exit 2)", _mr_at(_rel2)[0] == 2)
(_rel2 / "danfoss_shield.py").write_bytes(('VERSION = "' + chr(0x661) + '.2.3"\n').encode("utf-8"))
try:
    _rc_digits = _mr_at(_rel2)[0]
except UnicodeError:
    _rc_digits = "crash"
check("release: a VERSION with non-ASCII digits is refused (exit 2)", _rc_digits == 2, f"rc={_rc_digits}")
(_rel2 / "danfoss_shield.py").unlink()
check("release: a missing tool file is refused (exit 2)", _mr_at(_rel2)[0] == 2)
(_rel / "x").mkdir(exist_ok=True)
_rc_dots, _o_dots, _e_dots = _mr_at(_rel / "x" / "..")
check("release: a --root with .. is refused (exit 2)", _rc_dots == 2 and "'..'" in _e_dots, f"rc={_rc_dots}")
_rel3 = Path(tempfile.mkdtemp())
try:
    os.symlink(_rel / "danfoss_shield.py", _rel3 / "danfoss_shield.py")
    _can_link = True
except (OSError, NotImplementedError, AttributeError):
    _can_link = False
if _can_link:
    check("release: a linked tool file is refused (exit 2)", _mr_at(_rel3)[0] == 2)
    _rel4 = Path(tempfile.mkdtemp())
    (_rel4 / "danfoss_shield.py").write_bytes(_tool_bytes)
    os.symlink(Path(tempfile.mkdtemp()), _rel4 / "dist", target_is_directory=True)
    check("release: a linked dist folder is refused (exit 2)", _mr_at(_rel4)[0] == 2)
    _rel5 = Path(tempfile.mkdtemp())
    (_rel5 / "danfoss_shield.py").write_bytes(_tool_bytes)
    os.symlink(_rel / "dist", _rel5 / "dist", target_is_directory=True)
    check("release: --check refuses a linked dist folder that holds good assets (exit 1)",
          _mr_at(_rel5, "--check")[0] == 1)
else:
    skip("release: link refusal needs the right to make links")
check("repo: .gitattributes turns off line-ending conversion",
      (HERE.parent / ".gitattributes").read_text(encoding="ascii").split() == ["*", "-text"])

print("--json on stdout")
class _TtyIO(io.StringIO):
    def isatty(self):
        return True
class _BrokenOut(io.StringIO):
    def write(self, s):
        raise BrokenPipeError(32, "Broken pipe")
def run_main_split(argv, patches=None, stdout=None, stderr=None):
    old_argv = sys.argv
    saved = {}
    out = stdout if stdout is not None else io.StringIO()
    err = stderr if stderr is not None else io.StringIO()
    code = 0
    try:
        for k, v in (patches or {}).items():
            saved[k] = getattr(ds, k); setattr(ds, k, v)
        sys.argv = ["danfoss_shield.py"] + list(argv)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                ds.main()
            except SystemExit as e:
                code = 0 if e.code is None else e.code
    finally:
        sys.argv = old_argv
        for k, v in saved.items():
            setattr(ds, k, v)
    return code, out.getvalue(), err.getvalue()
def _jl(text):
    try:
        return json.loads(text)
    except ValueError:
        return None
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([_row_open, _row_unk])})
_jd = _jl(_o) or {}
check("--json: stdout holds exactly one JSON document", _jl(_o) is not None and _o.count('"schema":') == 1, f"{_o[:160]!r}")
check("--json: exit_code in the document equals the real exit code", _rc == 2 and _jd.get("exit_code") == 2, f"rc={_rc}")
check("--json: the summary goes to stderr", "addresses scanned, 2 controllers found" in _e
      and "scanned" not in _o, _e[:200])
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json", "-o", str(_jdir / "msg.json")],
                             {"scan_targets": _scan_rows([_row_clo])})
check("--json: messages go to stderr", "Results exported to" in _e and "Results exported" not in _o, _e[:200])
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows([_row_clo])})
check("without --json the summary stays on stdout", _rc == 0 and "addresses scanned, 1 controller found" in _o
      and "scanned" not in _e, _o[:200])
_f = _jdir / "same.json"
_rc, _o, _e = run_main_split(["check", "192.168.1.6", "--json", "-o", str(_f)], {"scan_targets": _scan_rows([_row_unk])})
check("--json and -o give the same document on a successful write",
      _rc == 1 and _f.exists() and _f.read_text(encoding="ascii") == _o, f"rc={_rc}")
def _export_fail_path(results, path, report=None):
    raise PermissionError("denied: /home/someone/private-dir/out.json")
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json", "-o", "x.json"],
                             {"scan_targets": _scan_rows([_row_clo]), "export_results": _export_fail_path})
_jd = _jl(_o) or {}
check("--json after a failed write: exit 1, status incomplete, export_failed true", _rc == 1
      and _jd.get("exit_code") == 1 and _jd.get("status") == "incomplete"
      and (_jd.get("summary") or {}).get("export_failed") is True, f"rc={_rc} {_jd}")
check("--json: the error text with a local path stays on stderr", "private-dir" not in _o and "private-dir" in _e)
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json", "-o", "x.json"],
                             {"scan_targets": _scan_rows([_row_open]), "export_results": _export_fail_path})
check("--json: an open endpoint still exits 2 when the write fails",
      _rc == 2 and (_jl(_o) or {}).get("exit_code") == 2 and (_jl(_o) or {}).get("status") == "vulnerable", f"rc={_rc}")
_rc, _o, _e = run_main_split(["--quiet", "scan", "192.168.1.0/29", "--json", "-o", str(_jdir / "quiet.json")],
                             {"scan_targets": _scan_rows([_row_clo])})
check("--json -q: one document on stdout, no info messages", _rc == 0 and _jl(_o) is not None
      and (_jdir / "quiet.json").is_file() and "Results exported" not in _e and "Results exported" not in _o, f"rc={_rc}")
def _scan_logs_found(*a, **k):
    ds.logger.info(f"192.168.1.5:80  Danfoss StoreView  {ds.colors.FAIL}auth endpoint open{ds.colors.ENDC}")
    return [_row_open], dict(_base_meta)
_saved_nc = os.environ.pop("NO_COLOR", None)
_lf = ds.log_file()
_lf_size = _lf.stat().st_size if _lf.exists() else 0
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29"], {"scan_targets": _scan_logs_found}, stdout=_TtyIO())
check("a terminal on stdout gets colour without --json (the test can see colour)", "\x1b[" in _o and _rc == 2)
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_logs_found}, stdout=_TtyIO())
check("--json with stdout on a terminal and stderr redirected: no colour codes anywhere",
      "\x1b[" not in _e and "\x1b[" not in _o and "auth endpoint open" in _e and _jl(_o) is not None)
with open(_lf, "rb") as _fh:
    _fh.seek(_lf_size)
    _new_log = _fh.read().decode("utf-8", errors="replace")
check("the log file never stores colour codes", "auth endpoint open" in _new_log and "\x1b" not in _new_log)
if _saved_nc is not None:
    os.environ["NO_COLOR"] = _saved_nc
def _scan_refuse(*a, **k):
    raise ValueError("refused: /home/someone/secret-target-list.txt")
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_refuse})
_jd = _jl(_o) or {}
check("--json error document: every report key plus error_kind; summary and results null",
      _rc == 1 and set(_jd) == _TOP | {"error_kind"} and _jd.get("status") == "error" and _jd.get("error_kind") == "refused"
      and _jd.get("summary") is None and _jd.get("results") is None and _jd.get("exit_code") == 1, f"rc={_rc} {_jd}")
check("--json error document: the message with a path goes to stderr only",
      "secret-target-list" not in _o and "secret-target-list" in _e)
def _scan_interrupt(*a, **k):
    raise KeyboardInterrupt
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_interrupt})
check("--json after Ctrl+C: one error document, exit 1",
      _rc == 1 and (_jl(_o) or {}).get("error_kind") == "interrupted" and (_jl(_o) or {}).get("exit_code") == 1)
def _scan_root(*a, **k):
    raise ds.NeedsRoot("needs root")
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_root})
check("--json: exit 3 (needs root) leaves stdout empty", _rc == 3 and _o == "", f"rc={_rc} {_o!r}")
def _scan_bug(*a, **k):
    raise TypeError("bug")
_so = io.StringIO()
try:
    run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_bug}, stdout=_so)
    _raised = False
except TypeError:
    _raised = True
_jd = _jl(_so.getvalue()) or {}
check("--json after an unexpected error: one error document, and the error still surfaces",
      _raised and _jd.get("error_kind") == "unexpected" and _jd.get("exit_code") == 1, f"{_jd}")
try:
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([_row_open])},
                                 stdout=_BrokenOut())
except BrokenPipeError:
    _rc = "the broken pipe escaped"
check("--json: a broken pipe on stdout never lowers exit 2", _rc == 2, f"rc={_rc}")
try:
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([_row_clo])},
                                 stdout=_BrokenOut())
except BrokenPipeError:
    _rc = "the broken pipe escaped"
check("--json: a broken pipe on a clean scan keeps exit 0", _rc == 0, f"rc={_rc}")
class _FullDisk(io.StringIO):
    def flush(self):
        raise OSError(28, "No space left on device")
class _ClosedOut(io.StringIO):
    def write(self, s):
        raise ValueError("I/O operation on closed file.")
def _json_scan_with(scan, stdout):
    try:
        return run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": scan}, stdout=stdout)
    except (OSError, ValueError) as e:
        return f"{type(e).__name__} escaped", "", ""
_rc, _o, _e = _json_scan_with(_scan_rows([_row_clo]), _FullDisk())
check("--json: a full disk on stdout turns a clean scan into exit 1 and says so on stderr",
      _rc == 1 and "could not write the JSON document to stdout" in _e, f"rc={_rc}")
_rc, _o, _e = _json_scan_with(_scan_rows([_row_open]), _FullDisk())
check("--json: a full disk on stdout keeps exit 2 when an endpoint is open", _rc == 2, f"rc={_rc}")
_rc, _o, _e = _json_scan_with(_scan_rows([_row_clo]), _ClosedOut())
check("--json: a closed stdout exits 1, never 0", _rc == 1, f"rc={_rc}")
_rc, _o, _e = _json_scan_with(_scan_refuse, _FullDisk())
check("--json: a full disk while writing the error document still exits 1", _rc == 1, f"rc={_rc}")
class _FdErrorOut(io.StringIO):
    def __init__(self, fd, err):
        super().__init__()
        self._fd, self._err = fd, err
    def fileno(self):
        return self._fd
    def write(self, s):
        raise OSError(self._err, os.strerror(self._err))
def _json_einval(windows, kind, scan, err=22):
    if kind == "pipe":
        _r, fd = os.pipe()
        os.close(_r)
    else:
        fd = os.open(str(TMP / "einval-target.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        return run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": scan, "_WINDOWS": windows},
                              stdout=_FdErrorOut(fd, err))
    except (OSError, ValueError) as e:
        return f"{type(e).__name__} escaped", "", ""
    finally:
        os.close(fd)
_rc, _o, _e = _json_einval(True, "pipe", _scan_rows([_row_clo]))
check("--json: on Windows a pipe whose reader has gone (EINVAL) keeps a clean scan at exit 0",
      _rc == 0 and "could not write" not in _e, f"rc={_rc}")
_rc, _o, _e = _json_einval(True, "pipe", _scan_rows([_row_open]))
check("--json: on Windows a pipe whose reader has gone (EINVAL) keeps exit 2", _rc == 2, f"rc={_rc}")
_rc, _o, _e = _json_einval(True, "file", _scan_rows([_row_clo]))
check("--json: on Windows EINVAL on a file (not a pipe) is a write failure, exit 1",
      _rc == 1 and "could not write the JSON document to stdout" in _e, f"rc={_rc}")
_rc, _o, _e = _json_einval(False, "pipe", _scan_rows([_row_clo]))
check("--json: off Windows EINVAL on a pipe is a write failure, exit 1",
      _rc == 1 and "could not write the JSON document to stdout" in _e, f"rc={_rc}")
_rc, _o, _e = _json_einval(True, "pipe", _scan_rows([_row_clo]), err=28)
check("--json: on Windows another error on a pipe (ENOSPC) is a write failure, exit 1",
      _rc == 1 and "could not write the JSON document to stdout" in _e, f"rc={_rc}")
class _NoFdOut(io.StringIO):
    def write(self, s):
        raise OSError(22, os.strerror(22))
try:
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"],
                                 {"scan_targets": _scan_rows([_row_clo]), "_WINDOWS": True}, stdout=_NoFdOut())
except (OSError, ValueError) as _ex:
    _rc, _e = f"{type(_ex).__name__} escaped", ""
check("--json: on Windows EINVAL on a stdout with no file descriptor is a write failure, exit 1",
      _rc == 1 and "could not write the JSON document to stdout" in _e, f"rc={_rc}")
_gone = subprocess.Popen([sys.executable, "-I", "-c", "pass"], stdin=subprocess.PIPE)
_gone.wait()
try:
    _sub = subprocess.Popen([sys.executable, "-I", "-B", str(SRC), "scan", "192.168.1.0/29", "--json", "-o", str(TMP)],
                            stdout=_gone.stdin, stderr=subprocess.PIPE, text=True, env=env)
finally:
    _gone.stdin.close()
try:
    _e, _hung = _sub.communicate(timeout=60)[1], False
except subprocess.TimeoutExpired:
    _sub.kill()
    _e, _hung = _sub.communicate()[1], True
check("real process: --json into a pipe whose reader has gone never adds a write failure",
      not _hung and _sub.returncode == 1 and "is a folder" in _e and "could not write" not in _e,
      f"hung={_hung} rc={_sub.returncode} {_e[-200:]!r}")
_rc, _o, _e = run_main_split(["--install-timer", "scan", "--json"])
check("--json with an install option is refused before anything runs (exit 1, stdout empty)", _rc == 1 and _o == "")
_rc7, _o7, _e7 = run_main_split(["--install-timer", "--json"])
check("--json with an install option and no command names the clash (exit 1, stdout empty)",
      _rc7 == 1 and _o7 == "" and "cannot be combined with --install-timer" in _e7 and "unrecognized arguments" not in _e7,
      _e7[-200:])
check("--json with an install option names the clash, not an unknown argument",
      "cannot be combined with --install-timer" in _e and "unrecognized arguments" not in _e, _e[-200:])
_saved_cols_h = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "80"
try:
    _rc_h, _help = run_main(["--help"])
    _rc_fh, _fhelp = run_main(["fix", "--help"])
finally:
    if _saved_cols_h is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols_h
check("help fits 80 columns", _rc_h == 0 and all(len(l) <= 80 for l in _help.splitlines()),
      str([l for l in _help.splitlines() if len(l) > 80][:2]))
check("help lists the exit codes and their precedence", "An open endpoint (2) outranks 4, and 4 outranks 1." in _help
      and "exit codes:" in _help and "  4  a controller's drop rule is not verified present" in _help)
check("-q says the summary still prints", "Show only warnings, errors and the summary" in _flat(_help))
check("help: the setup flags have their own group", "setup (each runs alone, without a command):" in _help)
check("help: fix --help groups its options", _rc_fh == 0 and all(g in _fhelp for g in
      ("targets:", "what to block:", "before it changes anything:", "repair and undo:"))
      and all(len(l) <= 80 for l in _fhelp.splitlines()), _fhelp[:300])
_rc, _o, _e = run_main_split(["shodan", "--json", "--api-key", "K", "--net", "8.8.8.0/28", "--authorized"])
check("shodan has no --json (exit 1)", _rc == 1 and _o == "")
ds.setup_logging(verbose=False, quiet=False, no_color=True)

print("Rule check: wiring into scan and check")
ds.check_rules = _REAL_CHECK_RULES
_row_err = {"ip": "192.168.1.9", "port": None, "controller": "", "auth": ds.AUTH_UNKNOWN, "probe_error": True}
def _rules_as(state, reason, backend="nftables", notes=(), calls=None):
    def fake(addresses, wan_cfg, **kw):
        if calls is not None:
            calls.append(list(addresses))
        return {a: (state, reason) for a in dict.fromkeys(addresses)}, backend, list(notes)
    return fake
def _rules_never(addresses, wan_cfg, **kw):
    raise AssertionError("check_rules ran")
_WHO = {"not_root", "not_linux"}
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([dict(_row_clo)])})
_jd = _jl(_o) or {}
_r0 = (_jd.get("results") or [{}])[0]
check("rule check on, not root: a found controller with a closed endpoint exits 4 (unverified), never 0",
      _rc == 4 and _jd.get("exit_code") == 4 and _jd.get("status") == "unverified"
      and _r0.get("rule") == "not_checked" and _r0.get("rule_reason") in _WHO, f"rc={_rc} {_r0}")
check("rule check: one --json document on exit 4", _o.count('"schema":') == 1 and _jd.get("exit_code") == 4, f"{_o[:120]!r}")
check("rule check: the Ledger row shows NOT CHECKED with its reason, and the legend names it in words",
      any(l.startswith("192.168.1.7:80") and "[NOT CHECKED] not_" in l for l in _e.splitlines())
      and ("the rule check needs root on the gateway" in _e or "the rule check runs on Linux only" in _e), _e[-400:])
check("rule check: the coverage note follows the table, and claims no check when none ran (not root)",
      "note: the rule check covers only the addresses found" in _flat(_e) and "were checked" not in _e
      and _e.index("192.168.1.7:80") < _e.index("note: the rule check"), _e[-300:])
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"],
                             {"scan_targets": _scan_rows([dict(_row_clo)]), "check_rules": _rules_as("not_present", "missing")})
check("rule check: a missing rule exits 4 and the Ledger says why",
      _rc == 4 and any(l.startswith("192.168.1.7:80") and "[NOT PRESENT] missing" in l for l in _e.splitlines())
      and "missing  not every uplink has a drop rule for it" in _e, f"rc={_rc} {_e[-300:]}")
_calls = []
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"],
                             {"scan_targets": _scan_rows([dict(_row_clo), dict(_row_clo, ip="192.168.1.8"), dict(_row_err)]),
                              "check_rules": _rules_as("present", "", calls=_calls)})
_jd = _jl(_o) or {}
_sm = _jd.get("summary") or {}
_rows = _jd.get("results") or []
check("rule check: one check runs, over the controllers' addresses only (not a probe-error row)",
      _calls == [["192.168.1.7", "192.168.1.8"]], f"rc={_rc} calls={_calls}")
check("rule check: summary fields (on, backend, time, counts, ipv6_unchecked)",
      _sm.get("rule_check") == "on" and _sm.get("rule_backend") == "nftables"
      and str(_sm.get("rule_checked_utc", "")).endswith("+00:00") and _sm.get("rule_present") == 2
      and _sm.get("rule_not_present") == 0 and _sm.get("rule_not_checked") == 0 and _sm.get("ipv6_unchecked") is True,
      f"{_sm}")
check("rule check: rule_reason is null when present; a probe-error row keeps both rule fields null",
      [(r.get("rule"), r.get("rule_reason")) for r in _rows] == [("present", None), ("present", None), (None, None)],
      f"{_rows}")
check("rule check: summary incomplete is true when an auth state is unknown (the lower state stays visible)",
      _sm.get("incomplete") is True and _jd.get("status") == "incomplete", f"{_jd.get('status')} {_sm.get('incomplete')}")
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"],
                             {"scan_targets": _scan_rows([dict(_row_clo)]), "check_rules": _rules_as("present", "")})
_jd = _jl(_o) or {}
check("rule check: present and nothing else open or unknown exits 0 complete, incomplete false",
      _rc == 0 and _jd.get("status") == "complete" and (_jd.get("summary") or {}).get("incomplete") is False, f"rc={_rc}")
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"],
                             {"scan_targets": _scan_rows([dict(_row_clo)]),
                              "check_rules": _rules_as("not_checked", "tool_failed", notes=["could not read the default routes (IPv4)"])})
check("rule check: the check's notes print as warnings", "warning: rule check: could not read the default routes (IPv4)" in _e,
      _e[-300:])
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([]), "check_rules": _rules_never})
_jd = _jl(_o) or {}
_sm = _jd.get("summary") or {}
check("rule check: no controller found runs no rule check (exit 0 complete, backend and time null, ipv6_unchecked false)",
      _rc == 0 and _jd.get("status") == "complete" and _sm.get("rule_check") == "on" and _sm.get("rule_backend") is None
      and _sm.get("rule_checked_utc") is None and _sm.get("ipv6_unchecked") is False, f"rc={_rc} {_sm}")
_rc, _o, _e = run_main_split(["--quiet", "scan", "192.168.1.0/29", "--no-rule-check", "--json"],
                             {"scan_targets": _scan_rows([dict(_row_clo)]), "check_rules": _rules_never})
_jd = _jl(_o) or {}
_r0 = (_jd.get("results") or [{}])[0]
check("--no-rule-check: the warning shows even with --quiet",
      "rule check off (--no-rule-check): exit 0 does not mean a drop rule is present" in _flat(_e), _e[-300:])
check("--no-rule-check: no rule command runs; exit 0 rule_check_off; each controller row not_checked / rule_check_off",
      _rc == 0 and _jd.get("status") == "rule_check_off" and (_r0.get("rule"), _r0.get("rule_reason")) == ("not_checked", "rule_check_off")
      and (_jd.get("summary") or {}).get("rule_check") == "off", f"rc={_rc} {_r0}")
_rc_open, _o, _e = run_main_split(["check", "192.168.1.5", "--no-rule-check", "--json"],
                                  {"scan_targets": _scan_rows([dict(_row_open)]), "check_rules": _rules_never})
_rc_unk, _o, _e = run_main_split(["check", "192.168.1.6", "--no-rule-check", "--json"],
                                 {"scan_targets": _scan_rows([dict(_row_unk)]), "check_rules": _rules_never})
check("--no-rule-check never hides an open endpoint (2) or an unknown state (1); check takes the flag too",
      (_rc_open, _rc_unk) == (2, 1), f"{(_rc_open, _rc_unk)}")
_cfgf = ds.config_file()
_cfgf.parent.mkdir(parents=True, exist_ok=True)
_cfg_before = _cfgf.read_text(encoding="utf-8") if _cfgf.exists() else None
_cfgf.write_text("[danfoss-shield]\nno_rule_check = true\nrule_check = off\n", encoding="utf-8")
try:
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([dict(_row_clo)])})
finally:
    if _cfg_before is None:
        _cfgf.unlink()
    else:
        _cfgf.write_text(_cfg_before, encoding="utf-8")
check("the rule check cannot be switched off from the config file (command line only)",
      _rc == 4 and (_jl(_o) or {}).get("status") == "unverified", f"rc={_rc}")
_rc_fix, _o = run_main(["fix", "192.168.1.5", "--no-rule-check", "--dry-run"])
_rc_sh, _o2 = run_main(["shodan", "--net", "8.8.8.0/28", "--no-rule-check"])
check("--no-rule-check exists only on scan and check (fix and shodan refuse it)", _rc_fix != 0 and _rc_sh != 0
      and "--no-rule-check" not in " ".join(ds._exec_start("192.168.1.0/24", TMP / "scans")), f"fix={_rc_fix} shodan={_rc_sh}")
_many_rows = [dict(_row_clo, ip=f"192.168.2.{i}") for i in range(1, ds.RULE_LIST_MAX + 4)]
_rc, _o, _e = run_main_split(["scan", "192.168.2.0/27"], {"scan_targets": _scan_rows(_many_rows), "check_rules": _rules_as("not_present", "missing")})
check("rule check: every controller without a rule gets its own row; the reason is explained once",
      _o.count("[NOT PRESENT] missing") == len(_many_rows) and _o.count("not every uplink has a drop rule for it") == 1,
      _o[-300:])
_cap_rows = [dict(_row_clo, ip=f"192.168.{3 + i // 250}.{1 + i % 250}") for i in range(ds.TABLE_ROW_MAX + 7)]
_rc, _o, _e = run_main_split(["scan", "192.168.3.0/23"], {"scan_targets": _scan_rows(_cap_rows), "check_rules": _rules_as("not_present", "missing")})
check("Ledger: more rows than the table cap are summed, not dropped",
      _o.count("[NOT PRESENT] missing") == ds.TABLE_ROW_MAX and "... and 7 more (the report file lists all: -o FILE)" in _o, _o[-300:])
_cdir = Path(tempfile.mkdtemp(prefix="ds_rule_exp_"))
_rc, _o = run_main(["scan", "192.168.1.0/29", "-o", str(_cdir / "r.csv")],
                   {"scan_targets": _scan_rows([dict(_row_clo), dict(_row_err)]), "check_rules": _rules_as("not_present", "missing")})
_csv_text = (_cdir / "r.csv").read_text(encoding="utf-8") if (_cdir / "r.csv").exists() else ""
_rc2, _o2 = run_main(["scan", "192.168.1.0/29", "-o", str(_cdir / "r.txt")],
                     {"scan_targets": _scan_rows([dict(_row_clo)]), "check_rules": _rules_as("not_present", "missing")})
_txt = (_cdir / "r.txt").read_text(encoding="utf-8") if (_cdir / "r.txt").exists() else ""
check("CSV export carries rule and rule_reason columns",
      "rule" in _csv_text.splitlines()[0].split(",") and "rule_reason" in _csv_text.splitlines()[0].split(",")
      and "not_present,missing" in _csv_text, _csv_text[:300])
check("text export line names the rule and its reason", "| rule: not_present (missing)" in _txt, _txt[:200])
_new_strings = list(ds.RULE_REASON_TEXT.values()) + [
    "rule check off (--no-rule-check): exit 0 does not mean a drop rule is present.",
    "the rule check covers the addresses found; other addresses the same controllers may have (IPv4 or IPv6) were neither "
    "found nor checked."]
import re as _re_s4
check("no new rule-check text says protected, safe or fixed",
      not [s for s in _new_strings if _re_s4.search(r"\b(protected|safe|fixed)\b", s, _re_s4.I)])
check("every reason the verifier and the check can give has words for the summary",
      {"missing", "not_canonical", "chain_not_hooked", "foreign_rule", "not_first", "untracked_traffic", "redirected_traffic",
       "forwarding_off", "route_via_wan", "local_address", "tool_failed", "wan_unknown", "not_linux", "not_root", "no_backend",
       "too_many", "rule_check_off"} <= set(ds.RULE_REASON_TEXT))

print("Version and CI permissions")
check("VERSION is 1.1.0", ds.VERSION == "1.1.0")
_wf =HERE.parent / ".github" / "workflows" / "tests.yml"
_wf_txt = _wf.read_text(encoding="utf-8") if _wf.exists() else ""
check("CI workflow declares read-only permissions", "permissions:" in _wf_txt and "contents: read" in _wf_txt)
import re as _re
_uses = _re.findall(r"uses:\s*(\S+)", _wf_txt)
check("CI: every action is pinned to a full commit hash",
      bool(_uses) and all(_re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in _uses), f"{_uses}")
check("CI: checkout never keeps credentials",
      _wf_txt.count("actions/checkout@") == _wf_txt.count("persist-credentials: false") > 0)
check("CI: no macOS job (no macOS claim is made)", "macos" not in _wf_txt.lower())
check("CI: the release check builds, compares and verifies the checksums",
      all(s in _wf_txt for s in ("run: python tools/make_release.py\n", "run: python tools/make_release.py --check\n",
                                 "run: sha256sum -c SHA256SUMS")))
check("CI: no secrets, no write permission, no publishing step",
      "secrets." not in _wf_txt and "write" not in _wf_txt and "release" not in _wf_txt.replace("release-check", "")
      .replace("tools/make_release.py", "").replace("release assets", ""))

print("Fix uses the verifier: pre-read, plain add or whole-set repair, read-back")
import re as _re_s5
_F4, _F4B, _F4C, _F6 = "192.168.10.50", "192.168.10.51", "192.168.10.52", "fd00:2::50"
_S5 = "fix: "
class _FakeFw:
    def __init__(self, table=False, flags=None, chain=None, rules=(), ipt4=None, ipt6=None, fail=(), input_chain=False,
                 ipt_input=(), over=None, lose=(), nft_none=False, ipt_none=False, back_none=False, raise_read=False,
                 extra=()):
        self.table, self.flags, self.chain, self.rules = table, flags, chain, list(rules)
        self.ipt = {4: list(_IPT0 if ipt4 is None else ipt4), 6: list(_IPT0 if ipt6 is None else ipt6)}
        self.fail, self.input_chain, self.ipt_input, self.over = fail, input_chain, list(ipt_input), over or {}
        self.lose, self.nft_none, self.ipt_none, self.back_none = set(lose), nft_none, ipt_none, back_none
        self.raise_read, self.extra = raise_read, list(extra)
        self.cmds, self.inputs, self.reads, self.saved = [], [], 0, []
    def _ours(self, late):
        rules = [r for r in self.rules if not (late and any(isinstance(s, str) and s in self.lose
                                                            for s in ds._nodes(r)))]
        objs = []
        if self.table:
            objs.append(_ntab(flags=self.flags))
            if self.chain:
                objs.append(_nchain(hook="forward" if self.chain == "hooked" else None))
            objs += rules
        return _ndoc(*(objs + self.extra))
    def snapshot(self, addrs, deadline_at, run=None, clock=None):
        if self.raise_read:
            raise AssertionError("the rules were read")
        self.reads += 1
        late = self.reads > 1
        gone = late and self.back_none
        ipt = {f: None if (self.ipt_none or gone) else [l for l in self.ipt[f]
                                                        if not (late and any(a in l for a in self.lose))]
               for f in (4, 6)}
        return _snap(nft_json=None if (self.nft_none or gone) else self._ours(late), ipt=ipt,
                     route_get={a: _rget(a) for a in addrs}, **self.over)
    def run(self, cmd, **kw):
        c = list(cmd)
        self.cmds.append(c)
        if "input" in kw:
            self.inputs.append(kw["input"])
        line = " ".join(c)
        if any(line.startswith(f) for f in self.fail):
            return subprocess.CompletedProcess(c, 1, "", "Error: could not process rule: " + (kw.get("input") or line))
        if c[0] == "nft":
            rc, out = self._nft(c, kw.get("input")), ""
        elif c[0] in ("iptables", "ip6tables"):
            rc, out = self._ipt(c)
        else:
            rc, out = 0, ""
        return subprocess.CompletedProcess(c, rc, out, "" if rc == 0 else "Error: refused")
    def _nft(self, c, text):
        t = ["inet", "danfoss_shield"]
        if c[1:3] == ["list", "chain"]:
            return 0 if (self.input_chain and c[3:6] == t + ["input"]) else 1
        if c[1:3] in (["flush", "chain"], ["delete", "chain"]) and c[3:6] == t + ["input"]:
            self.input_chain = self.input_chain and c[1] == "flush"
            return 0
        if c[1:] == ["-f", "-"]:
            return self._script(text)
        if c[1:] == ["add", "table"] + t:
            self.table = True
            return 0
        if c[1:3] == ["add", "chain"] and c[3:6] == t + ["forward"]:
            if not self.table or self.chain == "regular":
                return 1
            self.chain = "hooked"
            return 0
        if c[1:3] == ["add", "rule"] and c[3:6] == t + ["forward"]:
            return self._add(c[6:])
        return 1
    def _add(self, args):
        if not self.table or not self.chain or "daddr" not in args:
            return 1
        ip, wan = args[args.index("daddr") + 1], args[1].strip('"')
        if args != ds.nft_rule_args(ip, wan):
            return 1
        self.rules.append(_nrule(ip, wan=wan))
        return 0
    def _script(self, text):
        before = (self.table, self.flags, self.chain, list(self.rules))
        t = "inet danfoss_shield"
        for line in (text or "").splitlines():
            if line == f"add table {t}":
                self.table = True
            elif line == f"delete table {t}" and self.table:
                self.table, self.flags, self.chain, self.rules = False, None, None, []
            elif line == f"add chain {t} forward {{ type filter hook forward priority 0 ; }}" and self.table \
                    and self.chain is None:
                self.chain = "hooked"
            elif not (line.startswith(f"add rule {t} forward ") and self._add(line.split()[5:]) == 0):
                self.table, self.flags, self.chain, self.rules = before
                return 1
        return 0
    def _ipt(self, c):
        f = 6 if c[0] == "ip6tables" else 4
        args = c[1:-2] if c[-2:] == ["-w", "5"] else c[1:]
        if args[:1] == ["-S"]:
            listing = self.ipt[f] if args[1:2] == ["FORWARD"] else ["-P INPUT ACCEPT"] + self.ipt_input
            return 0, "\n".join(listing) + "\n"
        if args[:1] == ["-D"]:
            book = self.ipt[f] if args[1] == "FORWARD" else self.ipt_input
            line = " ".join(["-A"] + args[1:])
            if line in book:
                book.remove(line)
                return 0, ""
            return 1, ""
        if args[:2] in (["-I", "FORWARD"], ["-A", "FORWARD"]):
            rest = args[2:]
            if "-d" not in rest or "-i" not in rest:
                return 1, ""
            ip, wan = rest[rest.index("-d") + 1], rest[rest.index("-i") + 1]
            if rest != ds.ipt_rule_args(ip, wan):
                return 1, ""
            top = 1 if self.ipt[f][:1] and self.ipt[f][0].startswith("-P ") else 0
            self.ipt[f].insert(top if args[0] == "-I" else len(self.ipt[f]), _iline(ip, wan))
            return 0, ""
        return 1, ""
def _ours_fw(*addrs, more=(), **kw):
    return _FakeFw(table=True, chain="hooked", rules=[_nrule(a) for a in addrs] + list(more), **kw)
def _s5_env(fw, fwd=True):
    names = ("is_root", "read_rule_snapshot", "host_addresses", "default_gateways", "host_forwards",
             "validate_wan_interface", "save_applied_rules", "_run")
    saved = {n: getattr(ds, n) for n in names}
    ds.is_root = lambda: True
    ds.read_rule_snapshot = fw.snapshot
    ds.host_addresses = lambda: ([], True)
    ds.default_gateways = lambda: ([], True)
    ds.host_forwards = lambda v6: True
    ds.validate_wan_interface = lambda w: None
    ds.host_forwards = lambda v6: fwd
    ds.save_applied_rules = lambda backend: fw.saved.append(backend)
    ds._run = ORIG["_run"]
    return saved
def _s5(fw, addrs, backend="nftables", force=False, dry=False):
    saved, real_run = _s5_env(fw), ds.subprocess.run
    log = io.StringIO()
    handler = ds.logging.StreamHandler(log)
    ds.logger.addHandler(handler)
    ds.subprocess.run = fw.run
    try:
        try:
            got = ORIG["apply_firewall_rules"](list(addrs), "wan0", backend, dry, force, False)
        except Exception as e:
            got = e
    finally:
        ds.subprocess.run = real_run
        ds.logger.removeHandler(handler)
        for n, v in saved.items():
            setattr(ds, n, v)
    return got, log.getvalue()
def _s5_main(fw, argv, backend="nftables", fwd=True):
    saved, real_run = _s5_env(fw, fwd), ds.subprocess.run
    ds.subprocess.run = fw.run
    try:
        return run_main(["fix"] + list(argv) + ["--wan", "wan0"],
                        {"detect_firewall_backend": lambda p: backend, "resolve_wan": lambda e, c: "wan0"})
    finally:
        ds.subprocess.run = real_run
        for n, v in saved.items():
            setattr(ds, n, v)
def _writes(fw):
    return [c for c in fw.cmds if (c[0] == "nft" and c[1] in ("add", "delete", "flush", "-f"))
            or (c[0] in ("iptables", "ip6tables") and c[1] in ("-I", "-D", "-A"))]
def _adds_up(r, n):
    return isinstance(r, dict) and r["added"] + r["existing"] + r["failed"] == n
_S5_RUNS = []
def _s5c(name, r, n, cond_fn, extra=""):
    _S5_RUNS.append((r, n))
    try:
        ok = isinstance(r, dict) and cond_fn(r)
    except Exception as e:
        ok, extra = False, f"{extra} raised {type(e).__name__}: {e}"
    check(_S5 + name, ok, f"{r} {extra}")

_fw = _FakeFw(fail=("nft add table",))
_r, _ = _s5(_fw, [_F4, _F4B])
_s5c("a failed table add adds no rule and fails every target, naming the command", _r, 2, lambda r:
     r["failed"] == 2 and not any(c[1:3] == ["add", "rule"] for c in _fw.cmds)
     and any("nft add table inet danfoss_shield" in s for s in r["failed_steps"]))
_fw = _FakeFw(fail=("nft add chain",))
_r, _ = _s5(_fw, [_F4, _F4B])
_s5c("a failed chain add adds no rule and fails every target, naming the command", _r, 2, lambda r:
     r["failed"] == 2 and not any(c[1:3] == ["add", "rule"] for c in _fw.cmds)
     and any("nft add chain inet danfoss_shield forward" in s for s in r["failed_steps"]))
_fw = _FakeFw(fail=(f'nft add rule inet danfoss_shield forward iifname "wan0" ip daddr {_F4B}',))
_r, _ = _s5(_fw, [_F4, _F4B])
_s5c("one failed rule add fails that target; the other is added and read back", _r, 2, lambda r:
     r["added"] == 1 and r["failed"] == 1 and any(_F4B in s for s in r["failed_steps"]) and _fw.reads == 2)
_fw = _ours_fw(_F4)
_r, _ = _s5(_fw, [_F4])
_s5c("a canonical pair in a running table is already in place: nothing is written, it is read back", _r, 1, lambda r:
     r["existing"] == 1 and r["added"] == 0 and not _writes(_fw) and _fw.reads == 2, f"writes={_writes(_fw)}")
_fw = _ours_fw(_F4, flags=["dormant"])
_r, _ = _s5(_fw, [_F4])
_s5c("the same pair in a dormant table is repaired, not counted as in place", _r, 1, lambda r:
     r["added"] == 1 and r["existing"] == 0 and r["repaired"] and _fw.flags is None
     and _writes(_fw) == [["nft", "-f", "-"]])
_fw = _FakeFw(table=True, chain="regular", rules=[_nrule(_F4)])
_r, _ = _s5(_fw, [_F4B])
_s5c("a chain forward off the hook is rebuilt in one nft -f - transaction with the whole set", _r, 1, lambda r:
     r["added"] == 1 and r["repaired"] and _fw.chain == "hooked" and _writes(_fw) == [["nft", "-f", "-"]]
     and len(_fw.inputs) == 1 and _F4 in _fw.inputs[0] and _F4B in _fw.inputs[0])
_fw = _ours_fw(_F4, more=[_nother("inet", "danfoss_shield", "forward", [{"counter": None}])])
_r, _ = _s5(_fw, [_F4])
_s5c("a rule in our table that names no address is removed by the rebuild, and a warning counts it", _r, 1, lambda r:
     r["added"] == 1 and r["repaired"] and len(_fw.rules) == 1 and any("removed 1 rule" in w for w in r["warnings"]))
_ufw = "-A FORWARD -i wan0 -j ACCEPT"
_fw = _FakeFw(ipt4=["-P FORWARD ACCEPT", _ufw, _iline(_F4)])
_r, _ = _s5(_fw, [_F4B], backend="iptables")
_s5c("iptables: a foreign rule before our block means -D of every tagged rule, then -I in address order", _r, 1,
     lambda r: r["added"] == 1 and r["repaired"]
     and _fw.ipt[4] == ["-P FORWARD ACCEPT", _iline(_F4), _iline(_F4B), _ufw]
     and [c[1] for c in _writes(_fw)] == ["-D", "-I", "-I"]
     and any("absent for a moment" in w for w in r["warnings"]), f"lines={_fw.ipt[4]}")
_fw = _FakeFw(ipt4=["-P FORWARD ACCEPT", _iline(_F4), "-A FORWARD -i wan0 -m comment --comment danfoss_shield -j ACCEPT"])
_r, _ = _s5(_fw, [_F4], backend="iptables")
_s5c("iptables: a tagged rule that names no address is removed by the repair, and a warning counts it", _r, 1,
     lambda r: r["added"] == 1 and r["repaired"] and _fw.ipt[4] == ["-P FORWARD ACCEPT", _iline(_F4)]
     and any("removed 1 tagged rule" in w for w in r["warnings"]), f"lines={_fw.ipt[4]}")
_fw = _ours_fw(_F4, flags=["dormant"])
_r, _ = _s5(_fw, [_F4B])
_s5c("repairing for target A keeps pair B from an earlier run, and the read-back covers both", _r, 1, lambda r:
     r["added"] == 1 and len(_fw.inputs) == 1 and _F4 in _fw.inputs[0] and _F4B in _fw.inputs[0]
     and sorted(x["rule"]["expr"][1]["match"]["right"] for x in _fw.rules) == [_F4, _F4B])
_fw = _ours_fw(_F4, flags=["dormant"], lose=(_F4,))
_r, _ = _s5(_fw, [_F4B])
_s5c("a kept pair missing when read back is a failed step, even though this run's target is in place", _r, 1,
     lambda r: r["added"] == 1 and any(s.startswith(f"{_F4} (a rule kept") for s in r["failed_steps"]))
_fw = _ours_fw(_F4, more=[_nrule(_F4C, verdict="accept")])
_r, _ = _s5(_fw, [_F4])
_s5c("a rule in our table that names address C and is not ours is refused before any command", _r, 1, lambda r:
     r["refused"] and _F4C in r["refused"] and "fix --rollback" in r["refused"] and not _writes(_fw)
     and r["failed"] == 1)
_fw = _ours_fw(_F4, more=[_nother("inet", "danfoss_shield", "forward", [{"match": {"op": "==", "left": {"payload":
    {"protocol": "ip", "field": "daddr"}}, "right": "@blocked"}}, {"drop": None}])])
_r, _ = _s5(_fw, [_F4B])
_s5c("a rule in our table that matches a named set is refused before any command, never rebuilt away", _r, 1,
     lambda r: r["refused"] and "@blocked" in r["refused"] and "fix --rollback" in r["refused"] and not _writes(_fw)
     and r["failed"] == 1)
_fw = _FakeFw(table=True, chain="hooked", flags=["dormant"], rules=[_nrule(_F4, wan='wan0" ; flush ruleset ; "')])
_r, _ = _s5(_fw, [_F4B])
_s5c("a kept rule whose interface text fix cannot write back is refused, never put into the nft script", _r, 1,
     lambda r: r["refused"] and "cannot write back" in r["refused"] and not _writes(_fw) and not _fw.inputs)
_fw = _FakeFw(ipt4=["-N FORWARD", _iline(_F4)])
_r, _ = _s5(_fw, [_F4B], backend="iptables")
_s5c("iptables: tagged rules in a regular chain named FORWARD are refused before any command", _r, 1, lambda r:
     r["refused"] and "not active" in r["refused"] and not _writes(_fw))
_fw = _FakeFw(extra=[_ntab(family="ip", name="filter", flags=["dormant"])])
_r, _ = _s5(_fw, [_F4], backend="iptables")
_s5c("iptables: a stopped filter table is refused before any command, even with no tagged rule yet", _r, 1,
     lambda r: r["refused"] and "not active" in r["refused"] and not _writes(_fw))
_fw = _FakeFw(lose=(_F4,))
_r, _ = _s5(_fw, [_F4, _F4B])
_s5c("read-back: a pair missing after a successful command fails that target", _r, 2, lambda r:
     r["added"] == 1 and r["failed"] == 1
     and any(s.startswith("not found when read back") and _F4 in s for s in r["failed_steps"]))
_fw = _FakeFw(back_none=True)
_r, _ = _s5(_fw, [_F4, _F4B])
_s5c("read-back: a read that fails after the write fails every target", _r, 2, lambda r:
     r["failed"] == 2 and r["added"] == 0 and any(s.startswith("could not read back") for s in r["failed_steps"]))
for _label, _over, _reason in (
        ("forwarding off", {"forwarding": {4: False}}, "forwarding_off"),
        ("a second uplink without a rule", {"defaults": {4: _dflt("wan0", "wan1")}}, "missing"),
        ("notrack before the forward hook", {"raw": {4: ["-P PREROUTING ACCEPT", "-A PREROUTING -j CT --notrack"]}},
         "untracked_traffic")):
    _fw = _FakeFw(over=_over)
    _r, _ = _s5(_fw, [_F4])
    _s5c(f"a host condition ({_label}) is a warning, never a failure", _r, 1, lambda r:
         r["added"] == 1 and r["failed"] == 0 and not r["failed_steps"]
         and any(w.startswith(ds.RULE_REASON_TEXT[_reason]) and "scan will report unverified" in w
                 for w in r["warnings"]))
_fw = _FakeFw(nft_none=True)
_r, _ = _s5(_fw, [_F4])
_s5c("pre-read: nft without JSON (or a failed read) is refused and nothing is changed", _r, 1, lambda r:
     r["refused"] and r["refused"].startswith("could not read the current rules") and not _writes(_fw))
_fw = _FakeFw(nft_none=True)
_r, _ = _s5(_fw, [_F4], backend="iptables")
_s5c("pre-read: the iptables backend fails closed too when nft cannot list JSON", _r, 1, lambda r:
     r["refused"] and "nft could not list the ruleset as JSON" in r["refused"] and not _writes(_fw))
_fw = _FakeFw(ipt_none=True)
_r, _ = _s5(_fw, [_F4], backend="iptables")
_s5c("pre-read: a failed iptables -S read is refused and nothing is changed", _r, 1, lambda r:
     r["refused"] and "iptables -S FORWARD failed" in r["refused"] and not _writes(_fw))
_fw = _FakeFw(input_chain=True, fail=("nft flush chain",))
_r, _ = _s5(_fw, [_F4])
_s5c("a failed flush of the old INPUT chain stops the run before any rule or read", _r, 1, lambda r:
     r["failed"] == 1 and any("old INPUT rules failed" in s for s in r["failed_steps"]) and _fw.reads == 0
     and not any(c[1:3] == ["add", "rule"] for c in _fw.cmds))
_fw = _FakeFw(ipt_input=["-A INPUT -d 192.168.10.50/32 -m comment --comment danfoss_shield -j DROP"],
              fail=("iptables -D INPUT",))
_r, _ = _s5(_fw, [_F4], backend="iptables")
_s5c("a failed iptables -D of an old INPUT rule stops the run before any rule", _r, 1, lambda r:
     r["failed"] == 1 and any("old INPUT rules failed" in s for s in r["failed_steps"]) and _fw.reads == 0)
_fw = _FakeFw(raise_read=True)
_r, _ = _s5(_fw, [_F4, _F4B], dry=True)
_s5c("a dry run reads no rules at all and counts every target as would-add", _r, 2, lambda r:
     r["added"] == 2 and not r["failed_steps"] and not _writes(_fw))
_fw = _ours_fw(_F4)
_r, _ = _s5(_fw, [_F4], force=True)
_s5c("--force rebuilds the whole set; it never adds a duplicate", _r, 1, lambda r:
     r["added"] == 1 and r["repaired"] and _writes(_fw) == [["nft", "-f", "-"]] and len(_fw.rules) == 1)
_fw = _ours_fw(_F4, flags=["dormant"], fail=("nft -f -",))
_r, _log = _s5(_fw, [_F4B])
_s5c("a failed rebuild fails its targets and leaves the table as it was; the log names no address", _r, 1, lambda r:
     r["failed"] == 1 and r["added"] == 0 and _fw.flags == ["dormant"] and len(_fw.rules) == 1
     and "nft -f -: exit code 1" in _log and _F4B not in _log and _F4 not in _log, f"log={_log!r}")
_fw = _FakeFw(ipt4=["-P FORWARD ACCEPT", _ufw, _iline(_F4)], fail=("iptables -D FORWARD",))
_r, _ = _s5(_fw, [_F4B], backend="iptables")
_s5c("iptables: a failed -D still inserts the whole set, names the step and fails the read-back", _r, 1, lambda r:
     _fw.ipt[4][1:3] == [_iline(_F4), _iline(_F4B)] and r["failed"] == 1
     and any(s.startswith("removing an old tagged rule failed") for s in r["failed_steps"]), f"lines={_fw.ipt[4]}")
_fw = _FakeFw()
_r, _ = _s5(_fw, [_F4, _F6], backend="iptables")
_s5c("iptables: IPv4 and IPv6 targets go to iptables and ip6tables and are read back per family", _r, 2, lambda r:
     r["added"] == 2 and _fw.ipt[4][1:] == [_iline(_F4)] and _fw.ipt[6][1:] == [_iline(_F6)])
check(_S5 + "added, already in place and failed always add up to the targets",
      all(_adds_up(r, n) for r, n in _S5_RUNS), f"{[(r, n) for r, n in _S5_RUNS if not _adds_up(r, n)][:2]}")

_out_all = []
_rc, _o = _s5_main(_FakeFw(), [_F4]); _out_all.append(_o)
check(_S5 + "dispatcher: a rule added and read back exits 0 with the row 'added and read back'",
      _rc == 0 and _re_s5.search(r"^" + _re_s5.escape(_F4) + r"\s+added and read back$", _o, _re_s5.M) is not None
      and "1 added and read back, 0 already in place, 0 failed" in _o, f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_ours_fw(_F4), [_F4]); _out_all.append(_o)
check(_S5 + "dispatcher: a rule already in place exits 0 with the row 'already in place'",
      _rc == 0 and _re_s5.search(r"^" + _re_s5.escape(_F4) + r"\s+already in place$", _o, _re_s5.M) is not None
      and "0 added and read back, 1 already in place, 0 failed" in _o, f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(over={"forwarding": {4: False}}), [_F4]); _out_all.append(_o)
_wline = "warning: " + ds.RULE_REASON_TEXT["forwarding_off"]
check(_S5 + "dispatcher: a host warning prints after the counts, and the rule that does not pass the check exits 4",
      _rc == 4 and _wline in _flat(_o) and "already in place, " in _o
      and _flat(_o).index(_wline) > _flat(_o).index("already in place, "), f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_ours_fw(_F4, more=[_nrule(_F4C, verdict="accept")]), [_F4]); _out_all.append(_o)
check(_S5 + "dispatcher: a refusal exits 1 and prints the way out", _rc == 1 and "error: a rule for" in _o
      and "fix --rollback" in _o, f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(lose=(_F4,)), [_F4]); _out_all.append(_o)
check(_S5 + "dispatcher: a rule not found when read back exits 1", _rc == 1 and "error: not found when read back" in _o,
      f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_ours_fw(_F4, flags=["dormant"], lose=(_F4,)), [_F4B]); _out_all.append(_o)
check(_S5 + "dispatcher: a kept rule missing when read back exits 1",
      _rc == 1 and "a rule kept from an earlier run" in _o, f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(raise_read=True), [_F4, "--dry-run"]); _out_all.append(_o)
check(_S5 + "dispatcher: a dry run prints 'would add' and says the rules were not read",
      _rc == 0 and _re_s5.search(r"^" + _re_s5.escape(_F4) + r"\s+would be added$", _o, _re_s5.M) is not None
      and "1 would be added, 0 already in place, 0 failed" in _o and "the forward rules are not read" in _flat(_o)
      and "commands (copy as is):" in _o and _o.index("commands (copy as is):") > _o.index("1 would be added"),
      f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(over={"forwarding": {4: False}}), [_F4], fwd=False); _out_all.append(_o)
check(_S5 + "dispatcher: on a host that does not forward, a real run warns once, from the read-back, and exits 4",
      _rc == 4 and _o.count(_wline) == 1 and "forwarding is off on this host" not in _o, f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(over={"forwarding": {4: False}}, lose=(_F4B,)), [_F4, _F4B], fwd=False); _out_all.append(_o)
check(_S5 + "dispatcher: a rule that fails the check and another that failed exit 4 (4 outranks 1), and the exit line names the failure",
      _rc == 4 and _flat(_o).endswith("[EXIT 4] rules in place and read back; the rule check does not pass yet; also: a rule failed"),
      f"rc={_rc} out={_o[-400:]}")
_rc, _o = _s5_main(_FakeFw(over={"forwarding": {4: False}}), [_F4, "--dry-run"], fwd=False); _out_all.append(_o)
check(_S5 + "dispatcher: on a host that does not forward, a dry run warns that the rules cannot apply here",
      _rc == 0 and "IPv4 forwarding is off on this host, so these rules cannot apply here" in _flat(_o), f"rc={_rc} out={_o[-400:]}")
check(_S5 + "dispatcher: a dry run that warned the rules cannot apply here gives no next line",
      _rc == 0 and "next:" not in _o, f"rc={_rc} out={_o[-300:]}")
_rc, _o = run_main(["--install-timer"], {"is_root": lambda: False})
check("exit line: a refused timer install ends with the one exit line", _rc == 1
      and [l for l in _o.splitlines() if l.strip()][-1] == "[EXIT 1] setup failed; the timer was not installed", _o[-300:])
_bad_words = _re_s5.compile(r"\b(rule present|protect\w*|safe|fixed)\b", _re_s5.I)
check(_S5 + "fix never says rule present, protected, safe or fixed",
      not any(_bad_words.search(o) for o in _out_all), f"{[_bad_words.findall(o) for o in _out_all]}")


print("Timer: root on the Linux gateway only, a pinned verifying scan, the forwarding warning")
import shlex as _shlex_s6
_S6 = "timer: "
def _s6_install(subnet="192.168.1.0/24", root=True, linux=True, forwards=lambda v6: True):
    folder = Path(tempfile.mkdtemp(prefix="ds_units_"))
    names = ("is_root", "_is_linux", "unit_dir", "root_only_path", "check_root_dir", "host_forwards")
    saved = {n: getattr(ds, n) for n in names}
    log = io.StringIO()
    handler = ds.logging.StreamHandler(log)
    ds.logger.addHandler(handler)
    ds.is_root, ds._is_linux = (lambda: root), (lambda: linux)
    ds.unit_dir = lambda r: folder
    ds.root_only_path = lambda p: p
    ds.check_root_dir = lambda d: Path(d).mkdir(parents=True, exist_ok=True)
    ds.host_forwards = forwards
    code = None
    try:
        try:
            ds.install_systemd_timer(subnet)
        except SystemExit as e:
            code = e.code
    finally:
        ds.logger.removeHandler(handler)
        for n, v in saved.items():
            setattr(ds, n, v)
    svc = folder / "danfoss-shield.service"
    return code, log.getvalue(), (svc.read_text(encoding="utf-8") if svc.exists() else None)
def _exec_argv(unit):
    line = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
    return _shlex_s6.split(line[len("ExecStart="):])

_code, _log, _unit = _s6_install(root=False)
check(_S6 + "a non-root install on Linux is refused with the way out, and writes no unit",
      _code not in (None, 0) and _unit is None and "installed as root" in _log
      and "systemctl --user disable --now danfoss-shield.timer" in _log, f"code={_code} log={_log[-300:]!r}")
_code, _log, _unit = _s6_install(linux=False)
check(_S6 + "an install off Linux is refused, and writes no unit",
      _code not in (None, 0) and _unit is None and "on Linux" in _log, f"code={_code} log={_log[-300:]!r}")
_code, _log, _unit = _s6_install()
_argv6 = _exec_argv(_unit) if _unit else []
check(_S6 + "as root on Linux the unit runs exactly the verifying scan (no --no-rule-check)",
      _code is None and _argv6[2:] == ["--quiet", "scan", "192.168.1.0/24", "--silent-ok", "--output",
                                       str(ds.data_dir() / "scans" / "scan-latest.json")]
      and "--no-rule-check" not in (_unit or "") and ds._parse_check(_argv6[2:])[0]
      and "systemctl daemon-reload && systemctl enable --now danfoss-shield.timer" in _log,
      f"code={_code} argv={_argv6}")
_code, _log, _unit = _s6_install(forwards=lambda v6: False)
check(_S6 + "forwarding off: the install warns that the scan will fail, and still installs",
      _code is None and _unit is not None and "IPv4 forwarding is off" in _log and "exit 4" in _log,
      f"code={_code} log={_log[-300:]!r}")
_code, _log, _unit = _s6_install(forwards=lambda v6: None)
check(_S6 + "forwarding unknown: the install warns too", _code is None and "could not be read" in _log,
      f"log={_log[-300:]!r}")
_code, _log, _unit = _s6_install(subnet="fd00:1::/64", forwards=lambda v6: not v6)
check(_S6 + "an IPv6 subnet reads the IPv6 forwarding switch", _code is None and "IPv6 forwarding is off" in _log,
      f"log={_log[-300:]!r}")
_timer_runs = []
for _state, _reason, _want in (("not_checked", "no_backend", 4), ("not_checked", "tool_failed", 4), ("present", "", 0)):
    _rc, _o = run_main(_argv6[2:], {"scan_targets": _scan_rows([_row_clo]), "check_rules": _rules_as(_state, _reason)})
    _timer_runs.append((_reason or _state, _rc, _want))
check(_S6 + "the timer's own command fails closed: no backend or a failed read exits 4, a verified rule exits 0",
      bool(_argv6) and all(rc == want for _n, rc, want in _timer_runs), f"{_timer_runs}")


print("Ledger layout")
_rows3 = [dict(_row_clo), dict(_row_open), dict(_row_unk)]
_miss = _rules_as("not_present", "missing")
_saved_nc = os.environ.pop("NO_COLOR", None)
try:
    _tty = _TtyIO()
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows(_rows3), "check_rules": _miss},
                                 stdout=_tty)
    check("Ledger: on a terminal the states are coloured chips (OPEN white on red)",
          "\033[97;41m OPEN \033[0m" in _o and "\033[30;45m UNKNOWN \033[0m" in _o and "\033[30;43m NOT PRESENT \033[0m" in _o,
          repr(_o[-300:]))
    check("Ledger: the exit line is a chip coloured by meaning (exit 2 red)", "\033[97;41m EXIT 2 \033[0m open auth endpoint found" in _o,
          repr(_o[-200:]))
    check("Ledger: no green anywhere (exit 0 is not a safety statement)", "\033[92m" not in _o and "\033[32m" not in _o)
    os.environ["NO_COLOR"] = "1"
    _rc, _o, _e = run_main_split(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows(_rows3), "check_rules": _miss},
                                 stdout=_TtyIO())
    check("Ledger: NO_COLOR on a terminal gives no colour code", "\033[" not in _o and "[OPEN]" in _o, repr(_o[-200:]))
    del os.environ["NO_COLOR"]
    _rc, _o, _e = run_main_split(["--no-color", "scan", "192.168.1.0/29"],
                                 {"scan_targets": _scan_rows(_rows3), "check_rules": _miss}, stdout=_TtyIO())
    check("Ledger: --no-color on a terminal gives no colour code", "\033[" not in _o and "[OPEN]" in _o, repr(_o[-200:]))
    _rc, _o_pipe, _e = run_main_split(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows(_rows3), "check_rules": _miss})
    check("Ledger: a pipe gives no colour code and the same words", "\033[" not in _o_pipe and "[OPEN]" in _o_pipe
          and "[EXIT 2] open auth endpoint found" in _o_pipe, _o_pipe[-200:])
finally:
    if _saved_nc is None:
        os.environ.pop("NO_COLOR", None)
    else:
        os.environ["NO_COLOR"] = _saved_nc

_lines = _o_pipe.splitlines()
_hdr = next((l for l in _lines if l.startswith("ADDRESS")), "")
_rowl = [l for l in _lines if l.startswith("192.168.1.")]
check("Ledger: the table header names the four columns", _hdr.split() == ["ADDRESS", "CONTROLLER", "AUTH", "DROP", "RULE"], _hdr)
check("Ledger: rows run worst first (open, unknown, closed)",
      [l.split()[0] for l in _rowl] == ["192.168.1.5:80", "192.168.1.6:8080", "192.168.1.7:80"], str(_rowl))
_mix = [dict(_row_clo, ip="192.168.1.2"), dict(_row_open, ip="192.168.1.9"), dict(_row_unk, ip="192.168.1.5"),
        dict(_row_clo, ip="192.168.1.3")]
_mix_rules = lambda addresses, wan_cfg, **kw: ({"192.168.1.2": ("present", None), "192.168.1.9": ("not_present", "missing"),
                                                "192.168.1.5": ("present", None), "192.168.1.3": ("not_present", "missing")},
                                               "nftables", [])
_rc, _o_mix = run_main(["scan", "192.168.1.0/28"], {"scan_targets": _scan_rows(_mix), "check_rules": _mix_rules})
check("Ledger: worst first even when address order differs (open, unknown, then a missing rule before a present one)",
      [l.split()[0] for l in _o_mix.splitlines() if l.startswith("192.168.1.")]
      == ["192.168.1.9:80", "192.168.1.5:8080", "192.168.1.3:80", "192.168.1.2:80"], _o_mix[-400:])
check("Ledger: the AUTH and DROP RULE columns are aligned under their titles",
      all(l.index("[NOT PRESENT]") == _hdr.index("DROP RULE") for l in _rowl)
      and _rowl[0].index("[OPEN]") == _hdr.index("AUTH"), "\n".join([_hdr] + _rowl))
check("Ledger: the legend explains each state and reason word once", _o_pipe.count("answered without a login (likely vulnerable)") == 1
      and _o_pipe.count("not every uplink has a drop rule for it") == 1, _o_pipe[-400:])
check("Ledger: the header line names the tool, version and run first",
      _lines[0] == f"-- danfoss-shield {ds.VERSION} -- scan 192.168.1.0/29 --", _lines[0])
_nz = [l for l in _lines if l.strip()]
check("Ledger: the exit line is the last line", _nz[-1].startswith("[EXIT 2] "), _nz[-1])
check("Ledger: next lines come right before the exit line; the command stands on its own line",
      _nz[-4] == "next: on the gateway, as root, preview the block:"
      and _nz[-3] == "  sudo python3 danfoss_shield.py fix 192.168.1.5 --wan IFACE --dry-run",
      "\n".join(_nz[-5:]))
check("Ledger: an open endpoint gets 'patch the controller' as the last next line",
      _nz[-2] == "next: patch the controller; the block only buys time", "\n".join(_nz[-3:]))

_rc, _o, _e = run_main_split(["-q", "scan", "192.168.1.0/29"], {"scan_targets": _scan_rows(_rows3), "check_rules": _miss})
check("Ledger: no header line with -q", "-- danfoss-shield" not in _o and "[EXIT 2]" in _o, _o[:200])
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows(_rows3), "check_rules": _miss})
check("Ledger: with --json the header and the exit line go to stderr, stdout holds only the document",
      "-- danfoss-shield" not in _o and "EXIT" not in _o and _jl(_o) and "-- danfoss-shield" in _e and "[EXIT 2]" in _e,
      f"{_o[:80]!r} {_e[:120]!r}")

_present = _rules_as("present", None)
_rc, _o = run_main(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows([dict(_row_open)]), "check_rules": _present})
check("Ledger: open endpoint with every drop rule present: no fix next line, the exit words say the rules stop new WAN connections",
      _rc == 2 and "preview the block" not in _o and "next: patch the controller" in _o
      and "[EXIT 2] open auth endpoint; verified drop rules cover new WAN connections only" in _flat(_o), _o[-300:])
_rc, _o = run_main(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows([dict(_row_clo)]), "check_rules": _present})
check("Ledger: a clean scan has no next line and exits 0 with plain words", _rc == 0 and "next:" not in _o
      and "[EXIT 0] nothing open seen; each controller found has a verified drop rule" in _flat(_o), _o[-300:])
_rc, _o = run_main(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows([dict(_row_clo)])})
check("Ledger: not root: NOT CHECKED, a next line to run as root on the gateway, exit 4 in words",
      _rc == 4 and "next: run the scan as root on the Linux gateway to check the drop rule" in _o
      and "[EXIT 4] a controller's drop rule is not verified present" in _o, _o[-300:])
_rc, _o = run_main(["scan", "192.168.1.0/29"], {"scan_targets": _scan_rows([], {"silent": 2, "all_refused": 1, "total": 6})})
_nz2 = [l for l in _o.splitlines() if l.strip()]
check("Ledger: NOT SEEN names the silent and refusing addresses on one line before the exit line",
      "[NOT SEEN] 2 addresses never answered on any port (state unknown); 1 address refused every probed port (a filtered controller looks the same)" in _flat(_o)
      and _nz2[-1].startswith("[EXIT 1] "), _o[-300:])
check("Ledger: exit words exist for every scan status and differ", len({ds.scan_exit_words(s, [dict(_row_clo)], True) for s in
      (ds.STATUS_VULNERABLE, ds.STATUS_UNVERIFIED, ds.STATUS_INCOMPLETE, ds.STATUS_RULE_CHECK_OFF, ds.STATUS_COMPLETE)}) == 5)
_codes = []
for _rows_c, _rules_c in (([dict(_row_open)], _miss), ([dict(_row_clo)], _present), ([dict(_row_clo)], None),
                          ([dict(_row_clo), dict(_row_unk)], _present)):
    _p = {"scan_targets": _scan_rows(_rows_c)}
    if _rules_c:
        _p["check_rules"] = _rules_c
    _rc, _o = run_main(["scan", "192.168.1.0/29"], _p)
    _last = [l for l in _o.splitlines() if l.strip()][-1]
    _codes.append((_rc, _last[:8]))
check("Ledger: the exit chip always names the real exit code", all(last == f"[EXIT {rc}]" for rc, last in _codes), str(_codes))
_saved_cols = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "80"
try:
    _rc, _o = run_main(["scan", "192.168.1.0/29", "--silent-ok"], {"scan_targets": _scan_rows([dict(_row_clo)], {"silent": 3, "all_refused": 2}),
                                                                   "check_rules": _miss})
finally:
    if _saved_cols is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols
_long_exit = ds.exit_line(4, "word " * 30)
check("Ledger: a long exit line wraps under its words within 80 columns", all(len(l) <= 80 for l in _long_exit.splitlines())
      and len(_long_exit.splitlines()) > 1 and all(l.startswith(" " * 9) for l in _long_exit.splitlines()[1:]), _long_exit)
check("Ledger: every exit wording fits one 80-column line", all(len(ds.exit_line(c, w)) <= 80 for c, w in (
      [(2, ds.scan_exit_words(s, [dict(_row_clo, rule="present")], True)) for s in
       (ds.STATUS_VULNERABLE, ds.STATUS_UNVERIFIED, ds.STATUS_INCOMPLETE, ds.STATUS_RULE_CHECK_OFF, ds.STATUS_COMPLETE)]
      + [(1, ds.fix_exit_words(d, f, p, r)) for d in (True, False) for f in (0, 1) for p in (False, True) for r in (None, "x")])))
check("Ledger: every prose line fits 80 columns at COLUMNS=80 (a command line may be longer)",
      all(len(l) <= 80 or l.startswith("  sudo python3 danfoss_shield.py fix ") for l in _o.splitlines())
      and "  sudo python3 danfoss_shield.py fix 192.168.1.7 --wan IFACE --dry-run" in _o,
      str([l for l in _o.splitlines() if len(l) > 80][:2]))
_saved_vw = ds.validate_wan_interface
ds.validate_wan_interface = lambda w: None
try:
    _rc, _o = run_main(["fix", "192.168.1.5", "--wan", "wan0"], {"detect_firewall_backend": lambda p: "nftables",
                                                                 "resolve_wan": lambda e, c: "wan0", "is_root": lambda: False})
finally:
    ds.validate_wan_interface = _saved_vw
check("Ledger: an error ends with an exit line too (fix without root: exit 3)", _rc == 3
      and [l for l in _o.splitlines() if l.strip()][-1] == "[EXIT 3] root missing where needed", _o[-200:])
_fwp = _FakeFw()
_saved_p, _real_run_p = _s5_env(_fwp), ds.subprocess.run
ds.save_applied_rules = lambda backend: ["saved to /var/lib/danfoss-shield/danfoss_shield.nft", "to persist, add the include line"]
ds.subprocess.run = _fwp.run
try:
    _rc, _o = run_main(["fix", _F4, "--wan", "wan0"], {"detect_firewall_backend": lambda p: "nftables", "resolve_wan": lambda e, c: "wan0"})
finally:
    ds.subprocess.run = _real_run_p
    for _n_p, _v_p in _saved_p.items():
        setattr(ds, _n_p, _v_p)
_o_l = [l for l in _o.splitlines() if l.strip()]
_i_cnt = next((i for i, l in enumerate(_o_l) if "already in place, " in l), -1)
_i_np = next((i for i, l in enumerate(_o_l) if l.startswith("[NOT PERSISTENT]")), -1)
_i_note = next((i for i, l in enumerate(_o_l) if l.startswith("note:")), -1)
check("Ledger: fix: NOT PERSISTENT comes right after the count line, before the notes",
      _rc == 0 and _i_cnt >= 0 and _i_np == _i_cnt + 1 and (_i_note == -1 or _i_np < _i_note), "\n".join(_o_l[-10:]))
check("Ledger: fix: success gives a next line to check the rule and exit 0 in words",
      "next: check the rule:" in _o and f"  sudo python3 danfoss_shield.py check {_F4}" in _o
      and _o_l[-1] == "[EXIT 0] every target has its drop rule, read back", "\n".join(_o_l[-4:]))
_fwv = _FakeFw()
_saved_v, _real_run_v = _s5_env(_fwv), ds.subprocess.run
ds.save_applied_rules = lambda backend: None
ds.subprocess.run = _fwv.run
try:
    _rc, _o = run_main(["fix", _F4, "--wan", "wan0"], {"detect_firewall_backend": lambda p: "nftables",
                                                       "resolve_wan": lambda e, c: "wan0",
                                                       "verify_rules": lambda back, good, wan: {ip: ("not_present", "untracked_traffic")
                                                                                               for ip in good}})
finally:
    ds.subprocess.run = _real_run_v
    for _n_v, _v_v in _saved_v.items():
        setattr(ds, _n_v, _v_v)
_o_v = [l for l in _o.splitlines() if l.strip()]
check("fix: a rule read back that the rule check does not count yet is NOT VERIFIED in its row, counted, and the exit "
      "words say the check does not pass; no 'check the rule' next line; exit 4 (DRG 2026-12-03)",
      _rc == 4 and any(l.startswith(_F4) and "[NOT VERIFIED] untracked_traffic" in l for l in _o_v)
      and "1 not verified by the rule check" in _o and "next:" not in _o
      and _o_v[-1] == "[EXIT 4] rules in place and read back; the rule check does not pass yet",
      "\n".join(_o_v[-8:]))
_rc, _o = _s5_main(_FakeFw(raise_read=True), [_F4, "--dry-run"])
_o_l = [l for l in _o.splitlines() if l.strip()]
check("Ledger: dry run: the commands come last, after the notes, then next and the exit line",
      _o_l[-1] == "[EXIT 0] dry run, nothing was changed" and _o_l[-2] == "next: the same command without --dry-run"
      and _o_l.index("commands (copy as is):") > max(i for i, l in enumerate(_o_l) if l.startswith("note:")), "\n".join(_o_l[-8:]))
_rc, _o, _e = run_main_split(["scan", "192.168.1.0/29", "--json"], {"scan_targets": _scan_rows([_row_clo]),
                             "check_rules": _present}, stdout=_FullDisk())
check("exit line: a lost --json document turns a clean scan's exit line into exit 1 and says why (printed after the write)",
      _rc == 1 and [l for l in _e.splitlines() if l.strip()][-1] == "[EXIT 1] the JSON document could not be written"
      and _e.count("[EXIT ") == 1, _e[-300:])
_rc, _o, _e = _json_scan_with(_scan_rows([_row_clo]), _FullDisk())
check("exit line: a lost --json document keeps exit 4 and adds the reason to its words",
      _rc == 4 and "[EXIT 4] a controller's drop rule is not verified present; the JSON document could not be written"
      in _flat(_e) and _e.count("[EXIT ") == 1, _e[-300:])
_rc, _o = run_main(["fix"], {})
check("exit line: fix with no targets ends with an exit line", _rc == 1
      and [l for l in _o.splitlines() if l.strip()][-1] == "[EXIT 1] no targets given", _o[-200:])
_argv_q = ["nft", "add", "rule", "inet", "t", "f", "iifname", '"wan0"', "comment", "danfoss shield", "drop"]
check("copy as is: a dry-run command line splits back into the exact argv (shell-safe)",
      ds._run(list(_argv_q), True) and _shx.split(ds.DRY_COMMANDS[-1]) == _argv_q, ds.DRY_COMMANDS[-1])
_fxs = {"refused": None, "added": 2, "existing": 0, "failed": 1, "per_target": {
    "192.168.1.2": ("added", ""), "192.168.1.3": ("failed", "not found when read back"), "192.168.1.4": ("added", "")}}
_fl = ds.fix_ledger_lines(["192.168.1.2", "192.168.1.3", "192.168.1.4"], _fxs, False)
_rows_fl = [l for l in _fl if l.startswith("192.168.1.")]
check("fix table: failed rows come first", _rows_fl[0].startswith("192.168.1.3") and "[FAILED]" in _rows_fl[0], str(_rows_fl))
_big_fx = {"refused": None, "added": 59, "existing": 0, "failed": 1,
           "per_target": dict({f"10.0.0.{i}": ("added", "") for i in range(1, 60)}, **{"10.0.1.1": ("failed", "x")})}
_fl2 = ds.fix_ledger_lines(list(_big_fx["per_target"]), _big_fx, False)
check("fix table: past the cap the failed row is still shown (first) and the hidden count says how many failed",
      any(l.startswith("10.0.1.1") for l in _fl2) and any(l == "... and 10 more (1 failed in all)" for l in _fl2), str(_fl2[-4:]))
_spec_c = importlib.util.spec_from_file_location("ds_fresh_colour", str(Path(ds.__file__)))
_ds_c = importlib.util.module_from_spec(_spec_c)
_spec_c.loader.exec_module(_ds_c)
check("colour starts off until setup_logging decides (a fresh import has colour off)", _ds_c.colors.disabled is True)
_nlp = ds.scan_next_lines(ds.STATUS_UNVERIFIED, [dict(_row_clo, rule="not_present", rule_reason="missing")], "wan0")
check("Ledger: exit 4 with a missing rule gives the fix preview as the next line, ready to paste",
      _nlp[0] == "next: on the gateway, as root, preview the block:"
      and _nlp[1] == f"  sudo python3 danfoss_shield.py fix {_row_clo['ip']} --wan wan0 --dry-run", str(_nlp))
check("fix exit words: a rule that does not pass the check outranks a failure and names it (exit 4 outranks 1)",
      ds.fix_exit_words(False, 1, True, None, 2) == "rules in place and read back; the rule check does not pass yet; also: a rule failed, sweep unfinished"
      and ds.fix_exit_words(True, 0, False, None, 2) == "dry run, nothing was changed")
check("scan exit words name the causes the code outranked, and an unfinished scan names its causes",
      ds.scan_exit_words(ds.STATUS_VULNERABLE, [dict(_row_open, rule="not_present")], True, ["auth unknown"]) == "open auth endpoint found; also: auth unknown"
      and ds.scan_exit_words(ds.STATUS_INCOMPLETE, [], True, ["scan unfinished", "report not written"])
      == "result unknown: scan unfinished, report not written")
class _K32:
    def __init__(self, ok):
        self.ok = ok
    def GetStdHandle(self, n):
        return 7
    def GetConsoleMode(self, h, ref):
        return self.ok
    def SetConsoleMode(self, h, mode):
        return self.ok
class _FdS:
    def fileno(self):
        return 2
check("Windows console: colour stays on only when escape-code processing can be switched on; a stream with no "
      "console behind it is left to isatty",
      ds._enable_vt(_FdS(), kernel32=_K32(1)) is True and ds._enable_vt(_FdS(), kernel32=_K32(0)) is False
      and ds._enable_vt(_TtyIO(), kernel32=_K32(0)) is True)
check("argparse colour is off on Python 3.14 and later (its help colours include green)",
      ds.PARSER_KW == ({"color": False} if sys.version_info >= (3, 14) else {}))
_pub = [dict(_row_open, ip="198.51.100.7", rule="not_present", rule_reason="missing")]
_nl = ds.scan_next_lines(ds.STATUS_VULNERABLE, _pub, None)
check("next: a public address gets no fix command (fix refuses it), only the internal-address advice",
      not any("danfoss_shield.py fix" in l for l in _nl) and any("internal address" in l for l in _nl), str(_nl))
_ln_cf = io.StringIO()
import logging as _lg_cf
_h_cf = _lg_cf.StreamHandler(_ln_cf)
_h_cf.setFormatter(ds._ConsoleFormatter("%(message)s"))
_saved_cols_cf = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "80"
try:
    _h_cf.handle(_lg_cf.LogRecord("t", _lg_cf.WARNING, __file__, 0, "warning: " + "word " * 30, None, None))
finally:
    if _saved_cols_cf is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols_cf
_buf_cf = io.StringIO()
_saved_cols_cf2 = os.environ.get("COLUMNS")
os.environ["COLUMNS"] = "80"
try:
    ds.setup_logging(verbose=False, quiet=False, no_color=True, stream=_buf_cf)
    _lg_cf.getLogger("danfoss_shield").warning("warning: " + "word " * 30)
finally:
    if _saved_cols_cf2 is None:
        os.environ.pop("COLUMNS", None)
    else:
        os.environ["COLUMNS"] = _saved_cols_cf2
check("the console handler setup_logging installs wraps long lines at the terminal width",
      len(_buf_cf.getvalue().splitlines()) > 1 and all(len(l) <= 80 for l in _buf_cf.getvalue().splitlines()), _buf_cf.getvalue())
check("console lines wrap at the terminal width when written; the record itself stays one line for the log file",
      all(len(l) <= 80 for l in _ln_cf.getvalue().splitlines()) and len(_ln_cf.getvalue().splitlines()) > 1
      and _ln_cf.getvalue().startswith("warning: "), _ln_cf.getvalue())

for _name, _val in ORIG.items():
    setattr(ds, _name, _val)
ds.setup_logging(verbose=False, quiet=False, no_color=True)

print("Nothing is left open")
gc.collect()
check("no unclosed socket or file was reported during the whole run", not LEAKS, f"{len(LEAKS)} leak(s): {LEAKS[:4]}")

print("Nothing is left behind")
import shutil as _shutil_rm
_log = ds.logging.getLogger("danfoss_shield")
for _h in list(_log.handlers):
    _log.removeHandler(_h)
    _h.close()
for _t in reversed(TEMP_DIRS):
    if os.path.isdir(_t) and not os.path.islink(_t):
        _shutil_rm.rmtree(_t, ignore_errors=True)
_left = [t for t in TEMP_DIRS if os.path.lexists(t)]
check("every temp folder the suite made is removed at the end", not _left, f"{len(_left)} left: {_left[:3]}")

passed = sum(1 for _, ok, _ in results if ok is True)
skipped = sum(1 for _, ok, _ in results if ok is None)
total = len(results) - skipped
print(f"\n==== {passed}/{total} passed, {skipped} skipped ====")
sys.exit(0 if passed == total else 1)

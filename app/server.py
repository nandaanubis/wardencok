#!/usr/bin/env python3
"""WardenCok - live SSH / Postfix SASL attack monitor.

Single-container app: log ingestion API, SQLite storage, GeoIP enrichment and
a static dashboard. Python standard library only.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "wardencok.db")
SECRET_FILE = os.path.join(DATA_DIR, "session_secret")
PORT = int(os.environ.get("PORT", "8123"))
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:8123").rstrip("/")
COOKIE_SECURE = "; Secure" if PUBLIC_URL.lower().startswith("https://") else ""
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(18)
    print("[wardencok] No ADMIN_PASSWORD set - generated initial password: " + ADMIN_PASSWORD,
          flush=True)
    print("[wardencok] Change it after login via 'Change password'.", flush=True)
try:
    AGENT_INTERVAL = max(5, int(os.environ.get("AGENT_INTERVAL", "15")))
except (TypeError, ValueError):
    AGENT_INTERVAL = 15
try:
    AGENT_BACKFILL = max(0, int(os.environ.get("AGENT_BACKFILL", "3000")))
except (TypeError, ValueError):
    AGENT_BACKFILL = 3000

if os.path.exists(SECRET_FILE):
    SESSION_SECRET = open(SECRET_FILE, "rb").read()
else:
    SESSION_SECRET = secrets.token_bytes(32)
    with open(SECRET_FILE, "wb") as f:
        f.write(SESSION_SECRET)
    os.chmod(SECRET_FILE, 0o600)

GEO_LOCK = threading.Lock()
GEO_DB_LOCK = threading.Lock()
AUTH_LOCK = threading.Lock()
LOGIN_ATTEMPTS = {}
MAX_BODY = 2 * 1024 * 1024
IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
RE_BRACKET = re.compile(r"\[(" + IPV4 + r")\]")
RE_ANY_IP = re.compile(r"\b(" + IPV4 + r")\b")

SEVERITY = {
    "ssh_failed": "critical",
    "ssh_invalid_user": "high",
    "ssh_auth_fail": "critical",
    "ssh_other": "medium",
    "sasl_failed": "critical",
    "postfix_relay": "high",
    "postfix_lostauth": "medium",
    "postfix_ssl": "medium",
}

KIND_LABEL = {
    "ssh_failed": "SSH Failed Password",
    "ssh_invalid_user": "SSH Invalid User",
    "ssh_auth_fail": "SSH Auth Failure",
    "ssh_other": "SSH Probe",
    "sasl_failed": "Postfix SASL Login",
    "postfix_relay": "Postfix Relay Denied",
    "postfix_lostauth": "Postfix AUTH Drop",
    "postfix_ssl": "Postfix TLS Probe",
}


def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            salt TEXT NOT NULL,
            pw_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            host TEXT NOT NULL DEFAULT '',
            token TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            last_seen TEXT,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            ip TEXT NOT NULL,
            country TEXT,
            code TEXT,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL,
            username TEXT,
            message TEXT,
            raw TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
        CREATE INDEX IF NOT EXISTS idx_events_server_ip ON events(server_id, ip);
        CREATE INDEX IF NOT EXISTS idx_events_raw ON events(server_id, raw);
        CREATE TABLE IF NOT EXISTS ip_stats (
            server_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            country TEXT,
            code TEXT,
            city TEXT,
            lat REAL,
            lon REAL,
            count INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT,
            last_seen TEXT,
            kinds TEXT NOT NULL DEFAULT '',
            last_kind TEXT,
            banned INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (server_id, ip)
        );
        CREATE TABLE IF NOT EXISTS geo_cache (
            ip TEXT PRIMARY KEY,
            country TEXT,
            code TEXT,
            city TEXT,
            lat REAL,
            lon REAL,
            checked_at INTEGER NOT NULL
        );
        """
    )
    existing = conn.execute("SELECT 1 FROM users WHERE username=?", (ADMIN_USER,)).fetchone()
    if not existing:
        salt = secrets.token_hex(16)
        pw = hashlib.pbkdf2_hmac("sha256", ADMIN_PASSWORD.encode(), bytes.fromhex(salt), 200000).hex()
        conn.execute("INSERT INTO users(username,salt,pw_hash) VALUES(?,?,?)",
                     (ADMIN_USER, salt, pw))
    elif os.environ.get("RESET_ADMIN_PASSWORD") == "1":
        salt = secrets.token_hex(16)
        pw = hashlib.pbkdf2_hmac("sha256", ADMIN_PASSWORD.encode(), bytes.fromhex(salt), 200000).hex()
        conn.execute("UPDATE users SET salt=?, pw_hash=? WHERE username=?",
                     (salt, pw, ADMIN_USER))
    conn.commit()
    conn.close()
    for path in (DB_PATH, SECRET_FILE):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def safe_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def login_allowed(addr):
    now = time.time()
    with AUTH_LOCK:
        hits = [t for t in LOGIN_ATTEMPTS.get(addr, []) if now - t < 300]
        LOGIN_ATTEMPTS[addr] = hits
        return len(hits) < 6


def login_failed(addr):
    with AUTH_LOCK:
        LOGIN_ATTEMPTS.setdefault(addr, []).append(time.time())


def login_reset(addr):
    with AUTH_LOCK:
        LOGIN_ATTEMPTS.pop(addr, None)


def hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 200000).hex()


# Equalise login timing for unknown usernames (mitigate user enumeration).
DUMMY_SALT = secrets.token_hex(16)
DUMMY_HASH = hash_password(secrets.token_hex(16), DUMMY_SALT)


def make_session(username, pw_hash=""):
    payload = username + "|" + pw_hash[:12]
    data = base64.urlsafe_b64encode(payload.encode()).decode()
    sig = hmac.new(SESSION_SECRET, data.encode(), hashlib.sha256).hexdigest()
    return data + "." + sig


def verify_session(cookie):
    try:
        data, sig = cookie.split(".", 1)
    except (ValueError, AttributeError):
        return None
    expected = hmac.new(SESSION_SECRET, data.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        username, fingerprint = base64.urlsafe_b64decode(data.encode()).decode().split("|", 1)
    except Exception:
        return None
    conn = db()
    row = conn.execute("SELECT pw_hash FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not row or not hmac.compare_digest(row["pw_hash"][:12], fingerprint):
        return None
    return username


def geolocate(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        return {"country": "Private / Local", "code": "--", "city": "", "lat": None, "lon": None}

    with GEO_DB_LOCK:
        conn = db()
        row = conn.execute("SELECT * FROM geo_cache WHERE ip=?", (ip,)).fetchone()
        conn.close()
    if row and time.time() - row["checked_at"] < 30 * 86400:
        return {"country": row["country"], "code": row["code"], "city": row["city"],
                "lat": row["lat"], "lon": row["lon"]}

    result = None
    with GEO_LOCK:
        for url in (
            "https://ipwho.is/%s" % ip,
            "http://ip-api.com/json/%s?fields=status,country,countryCode,city,lat,lon,query" % ip,
        ):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "wardencok-monitor/1.0"})
                with urllib.request.urlopen(req, timeout=4) as resp:
                    data = json.loads(resp.read().decode())
                if data.get("success") is True or data.get("status") == "success":
                    result = {
                        "country": data.get("country") or "Unknown",
                        "code": (data.get("country_code") or data.get("countryCode") or "??").upper(),
                        "city": data.get("city") or "",
                        "lat": data.get("latitude") if "latitude" in data else data.get("lat"),
                        "lon": data.get("longitude") if "longitude" in data else data.get("lon"),
                    }
                    break
            except Exception:
                continue
    if result is None:
        result = {"country": "Unknown", "code": "??", "city": "", "lat": None, "lon": None}
    with GEO_DB_LOCK:
        conn = db()
        conn.execute(
            "INSERT OR REPLACE INTO geo_cache(ip,country,code,city,lat,lon,checked_at) VALUES(?,?,?,?,?,?,?)",
            (ip, result["country"], result["code"], result["city"], result["lat"], result["lon"], int(time.time())),
        )
        conn.commit()
        conn.close()
    return result


def parse_syslog_ts(text, fallback=None):
    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", text or "")
    if m:
        year = datetime.now().year
        try:
            dt = datetime.strptime("%d %s %s %s" % (year, m.group(1), m.group(2), m.group(3)),
                                   "%Y %b %d %H:%M:%S")
            if dt > datetime.now() + timedelta(days=1):
                dt = dt.replace(year=year - 1)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    return fallback or now_str()


def parse_line(filename, line):
    """Return dict(ip, kind, username, ts) or None for uninteresting lines."""
    f = (filename or "").lower()
    is_mail = any(x in f for x in ("mail.log", "maillog", "mail"))
    is_auth = any(x in f for x in ("auth.log", "secure", "auth"))
    ts = parse_syslog_ts(line)
    ip = None
    kind = None
    user = None

    if is_mail:
        m = RE_BRACKET.search(line)
        if m and re.search(r"SASL\s+\w+\s+authentication failed", line, re.I):
            ip = m.group(1)
            kind = "sasl_failed"
            u = re.search(r"sasl_username=(\S+)", line)
            user = u.group(1) if u else None
        else:
            m = re.search(r"NOQUEUE: reject:.*?\[(" + IPV4 + r")\].*?(Relay access denied|Client host rejected)", line, re.I)
            if m:
                ip, kind = m.group(1), "postfix_relay"
            else:
                m = re.search(r"lost connection after AUTH from .*?\[(" + IPV4 + r")\]", line, re.I)
                if m:
                    ip, kind = m.group(1), "postfix_lostauth"
                else:
                    m = re.search(r"SSL_accept error from .*?\[(" + IPV4 + r")\]", line, re.I)
                    if m:
                        ip, kind = m.group(1), "postfix_ssl"

    if is_auth and not kind:
        m = re.search(r"Failed (?:password|publickey|keyboard-interactive) for (?:invalid user )?(\S+) from (" + IPV4 + r")", line, re.I)
        if m:
            user, ip, kind = m.group(1), m.group(2), "ssh_failed"
        else:
            m = re.search(r"Invalid user (\S+) from (" + IPV4 + r")", line, re.I)
            if m:
                user, ip, kind = m.group(1), m.group(2), "ssh_invalid_user"
            else:
                m = re.search(r"authentication failure.*?rhost=(" + IPV4 + r")", line, re.I)
                if m:
                    ip, kind = m.group(1), "ssh_auth_fail"
                    u = re.search(r"user=(\S+)", line)
                    user = u.group(1) if u else None
                else:
                    m = re.search(r"(?:Failed|Accepted) \w+ for .*? from (" + IPV4 + r")", line, re.I)
                    if m and "accepted" not in line.lower():
                        ip, kind = m.group(1), "ssh_other"

    if not ip or not kind:
        return None
    return {"ip": ip, "kind": kind, "username": user, "ts": ts}


AGENT_TEMPLATE = r'''#!/bin/bash
# WardenCok agent installer - generated by the dashboard.
set -e
umask 077
echo "[wardencok] Installing log forwarding agent..."
if [ "$EUID" -ne 0 ]; then echo "Run as root (sudo bash ...)"; exit 1; fi

cat > /usr/local/bin/wardencok-agent.py <<'PYEOF'
import ast, json, os, re, subprocess, threading, time, urllib.request
from datetime import datetime
API = "__API__"
TOKEN = "__TOKEN__"
BACKFILL = __BACKFILL__
LOG_FILES = ["/var/log/auth.log", "/var/log/secure", "/var/log/mail.log", "/var/log/maillog"]
queue = []
lock = threading.Lock()
MAX_QUEUE = 20000

def enqueue(item):
    with lock:
        queue.append(item)
        if len(queue) > MAX_QUEUE:
            del queue[:len(queue) - MAX_QUEUE]

def tail(path):
    while True:
        try:
            with open(path, "r", errors="ignore") as f:
                f.seek(0, 2)
                inode = os.fstat(f.fileno()).st_ino
                while True:
                    line = f.readline()
                    if line:
                        enqueue({"file": os.path.basename(path), "line": line.rstrip("\n")})
                        continue
                    st = os.stat(path)
                    if st.st_ino != inode or st.st_size < f.tell():
                        break
                    time.sleep(0.5)
        except Exception:
            time.sleep(2)

def watch_new_files():
    known = set()
    while True:
        for path in LOG_FILES:
            if os.path.exists(path) and path not in known:
                known.add(path)
                threading.Thread(target=tail, args=(path,), daemon=True).start()
        time.sleep(5)

def journal_tail(units):
    # Systems without rsyslog files (journald only) still expose sshd logs here.
    import subprocess
    while True:
        try:
            cmd = ["journalctl", "-f", "-n", "0", "-o", "short"] + list(units)
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in proc.stdout:
                line = line.rstrip("\n")
                if not line:
                    continue
                enqueue({"file": "auth.log", "line": line})
        except Exception:
            pass
        time.sleep(3)

def collect_ips(node, ips):
    if isinstance(node, dict):
        for value in node.values():
            collect_ips(value, ips)
    elif isinstance(node, (list, tuple)):
        for value in node:
            collect_ips(value, ips)
    elif isinstance(node, str):
        ips.append(node)

def banned_ips():
    try:
        out = subprocess.check_output(["fail2ban-client", "banned"], text=True, timeout=8)
        try:
            data = json.loads(out)
        except Exception:
            # Fail2Ban <= 0.11 prints a Python repr with single quotes.
            data = ast.literal_eval(out)
        ips = []
        collect_ips(data, ips)
        return sorted(set(ips))
    except Exception:
        pass
    # Fallback for older releases without the "banned" subcommand.
    try:
        status = subprocess.check_output(["fail2ban-client", "status"], text=True, timeout=5)
        match = re.search(r"Jail list:\s*(.*)", status)
        jails = [x.strip() for x in match.group(1).split(",")] if match else []
        ips = []
        for jail in jails:
            detail = subprocess.check_output(["fail2ban-client", "status", jail], text=True, timeout=5)
            found = re.search(r"Banned IP list:\s*(.*)", detail)
            if found:
                ips.extend(found.group(1).split())
        return sorted(set(ips))
    except Exception:
        return []

def send_loop():
    while True:
        time.sleep(__INTERVAL__)
        with lock:
            if not queue:
                continue
            batch = queue[:500]
            del queue[:500]
        payload = json.dumps({
            "hostname": os.uname()[1],
            "ts": datetime.now().isoformat(),
            "lines": batch,
            "banned": banned_ips(),
        }).encode()
        for attempt in range(3):
            try:
                req = urllib.request.Request(API, data=payload, method="POST",
                    headers={"Content-Type": "application/json", "X-Server-Token": TOKEN})
                urllib.request.urlopen(req, timeout=10).read()
                break
            except Exception:
                time.sleep(2 * (attempt + 1))

def backfill_once():
    if BACKFILL <= 0:
        return
    state_dir = "/var/lib/wardencok-agent"
    marker = os.path.join(state_dir, "backfill.done")
    try:
        os.makedirs(state_dir, exist_ok=True)
        if os.path.exists(marker):
            return
        # Mail logs first so SASL/relay events are not stuck behind a large
        # SSH backfill queue.
        for path in ["/var/log/mail.log", "/var/log/maillog",
                     "/var/log/auth.log", "/var/log/secure"]:
            if not os.path.exists(path):
                continue
            try:
                out = subprocess.check_output(["tail", "-n", str(BACKFILL), path],
                                              text=True, stderr=subprocess.DEVNULL, timeout=10)
                for line in out.splitlines():
                    enqueue({"file": os.path.basename(path), "line": line})
            except Exception:
                pass
        with open(marker, "w") as f:
            f.write(str(int(time.time())))
        os.chmod(marker, 0o600)
    except Exception:
        pass

backfill_once()
threading.Thread(target=watch_new_files, daemon=True).start()
if not any(os.path.exists(p) for p in ("/var/log/auth.log", "/var/log/secure")):
    threading.Thread(target=journal_tail, args=(["-u", "ssh", "-u", "sshd"],), daemon=True).start()
if not any(os.path.exists(p) for p in ("/var/log/mail.log", "/var/log/maillog")):
    threading.Thread(target=journal_tail, args=(["-u", "postfix"],), daemon=True).start()
threading.Thread(target=send_loop, daemon=True).start()
print("[wardencok] agent started; watching:", ", ".join(LOG_FILES), "+ journald fallback", flush=True)
while True:
    time.sleep(60)
PYEOF
chown root:root /usr/local/bin/wardencok-agent.py
chmod 600 /usr/local/bin/wardencok-agent.py

if command -v systemctl >/dev/null 2>&1; then
cat > /etc/systemd/system/wardencok-agent.service <<'EOF'
[Unit]
Description=WardenCok log forwarding agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/wardencok-agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/wardencok-agent.service
  systemctl daemon-reload
  systemctl enable --now wardencok-agent.service
  echo "[wardencok] systemd service enabled: wardencok-agent.service"
else
  touch /var/log/wardencok-agent.log
  chmod 600 /var/log/wardencok-agent.log
  nohup /usr/bin/python3 /usr/local/bin/wardencok-agent.py >/var/log/wardencok-agent.log 2>&1 &
  echo "[wardencok] started in background (no systemd found)"
fi
rm -f /tmp/wardencok-agent.sh
echo "[wardencok] Done. Check: systemctl status wardencok-agent"
'''


def agent_script(token):
    safe_url = PUBLIC_URL.replace('"', '\\"').replace("'", "'\\''")
    return (AGENT_TEMPLATE.replace("__API__", safe_url + "/api/ingest")
            .replace("__TOKEN__", token)
            .replace("__INTERVAL__", str(AGENT_INTERVAL))
            .replace("__BACKFILL__", str(AGENT_BACKFILL)))


MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "WardenCok/1.0"

    def log_message(self, fmt, *args):
        pass

    def send_bytes(self, body, status=200, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; connect-src 'self'; "
            "form-action 'self'; base-uri 'self'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data, status=200):
        self.send_bytes(json.dumps(data), status, "application/json; charset=utf-8")

    def redirect(self, location):
        self.send_bytes("", 302, "text/plain", {"Location": location})

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return b""
        if length > MAX_BODY:
            self.close_connection = True
            return b""
        return self.rfile.read(length) if length else b""

    def origin_ok(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return urllib.parse.urlparse(origin).netloc.lower() == host.lower()

    def json_body(self):
        try:
            value = json.loads(self.read_body().decode("utf-8", "replace"))
            return value if isinstance(value, dict) else {}
        except Exception:
            return {}

    def user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if part.strip().startswith("wardencok_session="):
                return verify_session(part.strip().split("=", 1)[1])
        return None

    def require_auth(self):
        if not self.user():
            self.redirect("/login")
            return False
        return True

    def serve_static(self, rel):
        rel = rel.lstrip("/")
        path = os.path.normpath(os.path.join(STATIC, rel))
        if not (path == STATIC or path.startswith(STATIC + os.sep)) or not os.path.isfile(path):
            self.send_bytes("Not found", 404, "text/plain")
            return
        ext = os.path.splitext(path)[1].lower()
        self.send_bytes(open(path, "rb").read(), 200, MIME.get(ext, "application/octet-stream"))

    # ---------- GET ----------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self.send_json({"ok": True, "time": now_str()})
            return
        if path.startswith("/static/"):
            self.serve_static(path[len("/static/"):])
            return
        if path == "/login":
            self.serve_static("login.html")
            return
        if path == "/logout":
            self.send_bytes("", 302, "text/plain", {
                "Location": "/login",
                "Set-Cookie": "wardencok_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" + COOKIE_SECURE,
            })
            return
        if path.startswith("/agent/") and path.endswith(".sh"):
            token = path[len("/agent/"):-3]
            conn = db()
            row = conn.execute("SELECT id FROM servers WHERE token=? AND enabled=1", (token,)).fetchone()
            conn.close()
            if not row:
                self.send_bytes("Not found", 404, "text/plain")
                return
            self.send_bytes(agent_script(token), 200, "text/x-shellscript; charset=utf-8")
            return
        if path.startswith("/api/"):
            if not self.require_auth():
                return
            self.api_get(path, query)
            return
        if not self.require_auth():
            return
        if path in ("/", "/app"):
            self.serve_static("index.html")
        else:
            self.serve_static("index.html")

    def api_get(self, path, query):
        conn = db()
        if path == "/api/servers":
            rows = conn.execute("SELECT id,name,host,token,created_at,last_seen,enabled FROM servers ORDER BY id").fetchall()
            out = []
            for r in rows:
                c = conn.execute("SELECT COUNT(*) FROM events WHERE server_id=?", (r["id"],)).fetchone()[0]
                d = dict(r)
                d["events"] = c
                out.append(d)
            self.send_json({"servers": out})
            conn.close()
            return

        if path == "/api/overview":
            sid = safe_int(query.get("server", ["all"])[0])
            a = [] if sid is None else [sid]
            where = "" if sid is None else "WHERE s.server_id=?"
            ewhere = "" if sid is None else "WHERE server_id=?"
            k = {}
            k["attacks_24h"] = conn.execute("SELECT COUNT(*) FROM events " + ewhere +
                (" AND " if ewhere else "WHERE ") + "ts>=datetime('now','-1 day')", a).fetchone()[0]
            k["unique_ips_24h"] = conn.execute("SELECT COUNT(DISTINCT ip) FROM events " + ewhere +
                (" AND " if ewhere else "WHERE ") + "ts>=datetime('now','-1 day')", a).fetchone()[0]
            k["banned_ips"] = conn.execute("SELECT COUNT(*) FROM ip_stats WHERE banned=1" +
                (" AND server_id=?" if sid is not None else ""), a).fetchone()[0]
            k["ssh_24h"] = conn.execute("SELECT COUNT(*) FROM events " + ewhere +
                (" AND " if ewhere else "WHERE ") + "ts>=datetime('now','-1 day') AND kind LIKE 'ssh%'", a).fetchone()[0]
            k["sasl_24h"] = conn.execute("SELECT COUNT(*) FROM events " + ewhere +
                (" AND " if ewhere else "WHERE ") + "ts>=datetime('now','-1 day') AND kind='sasl_failed'", a).fetchone()[0]
            k["events_total"] = conn.execute("SELECT COUNT(*) FROM events " + ewhere, a).fetchone()[0]
            row = conn.execute("SELECT MAX(ts) FROM events " + ewhere, a).fetchone()
            k["last_event"] = row[0] if row else None

            markers = []
            for r in conn.execute("SELECT s.*, sr.name AS server_name, "
                "(SELECT COUNT(*) FROM events e WHERE e.server_id=s.server_id AND e.ip=s.ip "
                " AND e.ts>=datetime('now','-1 day')) AS count24, "
                "(SELECT COUNT(*) FROM events e WHERE e.server_id=s.server_id AND e.ip=s.ip "
                " AND e.kind LIKE 'ssh%') AS ssh_count, "
                "(SELECT COUNT(*) FROM events e WHERE e.server_id=s.server_id AND e.ip=s.ip "
                " AND e.kind LIKE 'sasl%') AS sasl_count, "
                "(SELECT COUNT(*) FROM events e WHERE e.server_id=s.server_id AND e.ip=s.ip "
                " AND e.kind LIKE 'postfix%') AS postfix_count "
                "FROM ip_stats s JOIN servers sr ON sr.id=s.server_id " + where +
                " ORDER BY count24 DESC", a).fetchall():
                markers.append(dict(r))
            top = sorted(markers, key=lambda x: (x["count24"] or 0, x["count"] or 0), reverse=True)[:12]
            timeline = {}
            for r in conn.execute("SELECT strftime('%H',ts) h, COUNT(*) c FROM events " + ewhere +
                (" AND " if ewhere else "WHERE ") + "ts>=datetime('now','-1 day') GROUP BY h", a).fetchall():
                timeline[r["h"]] = r["c"]
            self.send_json({"kpis": k, "markers": markers, "top": top, "timeline": timeline})
            conn.close()
            return

        if path == "/api/events":
            sid = safe_int(query.get("server", ["all"])[0])
            kind = query.get("kind", ["all"])[0]
            q = query.get("q", [""])[0]
            try:
                limit = min(int(query.get("limit", ["150"])[0]), 500)
            except ValueError:
                limit = 150
            clauses, args = [], []
            if sid is not None:
                clauses.append("e.server_id=?"); args.append(sid)
            if kind and kind != "all":
                clauses.append("e.kind=?"); args.append(kind)
            if q:
                clauses.append("(e.ip LIKE ? OR e.username LIKE ? OR e.raw LIKE ?)")
                args.extend(["%" + q + "%"] * 3)
            where = "WHERE " + " AND ".join(clauses) if clauses else ""
            rows = conn.execute("SELECT e.*, s.name AS server_name FROM events e "
                "LEFT JOIN servers s ON s.id=e.server_id " + where +
                " ORDER BY e.id DESC LIMIT ?", args + [limit]).fetchall()
            self.send_json({"events": [dict(r) for r in rows]})
            conn.close()
            return
        self.send_json({"error": "unknown endpoint"}, 404)
        conn.close()

    # ---------- POST ----------
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            body = self.read_body().decode("utf-8", "replace")
            data = urllib.parse.parse_qs(body)
            username = data.get("username", [""])[0]
            password = data.get("password", [""])[0]
            addr = self.client_address[0] if self.client_address else "unknown"
            if not login_allowed(addr):
                self.send_bytes("", 302, "text/plain", {"Location": "/login?error=2"})
                return
            conn = db()
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            conn.close()
            if not row:
                row = {"salt": DUMMY_SALT, "pw_hash": DUMMY_HASH}
            ok = hmac.compare_digest(hash_password(password, row["salt"]), row["pw_hash"])
            if ok:
                login_reset(addr)
                self.send_bytes("", 302, "text/plain", {
                    "Location": "/",
                    "Set-Cookie": "wardencok_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400%s" %
                                  (make_session(username, row["pw_hash"]), COOKIE_SECURE),
                })
            else:
                login_failed(addr)
                self.send_bytes("", 302, "text/plain", {"Location": "/login?error=1"})
            return

        if path == "/api/ingest":
            token = self.headers.get("X-Server-Token", "")
            conn = db()
            server = conn.execute("SELECT id,name FROM servers WHERE token=? AND enabled=1", (token,)).fetchone()
            if not server:
                conn.close()
                self.send_json({"error": "invalid token"}, 401)
                return
            try:
                payload = json.loads(self.read_body().decode("utf-8", "replace"))
            except Exception:
                conn.close()
                self.send_json({"error": "invalid json"}, 400)
                return
            sid = server["id"]
            # Parse and enrich before opening a write transaction so GeoIP cache
            # writes never contend with the ingest transaction.
            parsed_items = []
            for item in payload.get("lines", []):
                parsed = parse_line(item.get("file", ""), item.get("line", ""))
                if not parsed or not RE_ANY_IP.fullmatch(parsed["ip"]):
                    continue
                parsed_items.append((parsed, (item.get("line") or "")[:600]))
            geo_by_ip = {}
            for parsed, _ in parsed_items:
                if parsed["ip"] not in geo_by_ip:
                    geo_by_ip[parsed["ip"]] = geolocate(parsed["ip"])

            inserted = 0
            for parsed, raw in parsed_items:
                ip = parsed["ip"]
                geo = geo_by_ip[ip]
                message = raw[:220]
                if conn.execute("SELECT 1 FROM events WHERE server_id=? AND raw=? LIMIT 1",
                                (sid, raw)).fetchone():
                    continue
                conn.execute(
                    "INSERT INTO events(server_id,ts,ip,country,code,kind,severity,username,message,raw) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (sid, parsed["ts"], ip, geo["country"], geo["code"], parsed["kind"],
                     SEVERITY.get(parsed["kind"], "medium"), parsed["username"], message, raw),
                )
                conn.execute(
                    "INSERT INTO ip_stats(server_id,ip,country,code,city,lat,lon,count,first_seen,last_seen,kinds,last_kind) "
                    "VALUES(?,?,?,?,?,?,?,1,?,?,?,?) ON CONFLICT(server_id,ip) DO UPDATE SET "
                    "count=ip_stats.count+1, last_seen=excluded.last_seen, last_kind=excluded.last_kind, "
                    "kinds=CASE WHEN instr(ip_stats.kinds, excluded.last_kind)>0 THEN ip_stats.kinds "
                    "ELSE trim(ip_stats.kinds || ',' || excluded.last_kind, ',') END, "
                    "country=excluded.country, code=excluded.code, lat=excluded.lat, lon=excluded.lon",
                    (sid, ip, geo["country"], geo["code"], geo["city"], geo["lat"], geo["lon"],
                     parsed["ts"], parsed["ts"], parsed["kind"], parsed["kind"]),
                )
                inserted += 1
            banned = [x for x in payload.get("banned", []) if RE_ANY_IP.fullmatch(str(x))]
            if banned:
                for ip in banned:
                    conn.execute("UPDATE ip_stats SET banned=1 WHERE server_id=? AND ip=?", (sid, ip))
            known = [r[0] for r in conn.execute("SELECT ip FROM ip_stats WHERE server_id=?", (sid,)).fetchall()]
            for ip in known:
                conn.execute("UPDATE ip_stats SET banned=0 WHERE server_id=? AND ip=? AND ip NOT IN (%s)" %
                             (",".join("?" * len(banned)) if banned else "''"),
                             [sid, ip] + banned)
            conn.execute("UPDATE servers SET last_seen=? WHERE id=?", (now_str(), sid))
            conn.commit()
            conn.close()
            self.send_json({"ok": True, "inserted": inserted})
            return

        if not self.require_auth():
            return
        if path in ("/api/servers", "/api/ban", "/api/change-password") and not self.origin_ok():
            self.send_json({"error": "invalid origin"}, 403)
            return
        if path == "/api/servers":
            data = self.json_body()
            name = str(data.get("name", "")).strip()[:80]
            host = str(data.get("host", "")).strip()[:200]
            if not name:
                self.send_json({"error": "name is required"}, 400)
                return
            token = secrets.token_hex(24)
            conn = db()
            cur = conn.execute("INSERT INTO servers(name,host,token,created_at) VALUES(?,?,?,?)",
                               (name, host, token, now_str()))
            conn.commit()
            sid = cur.lastrowid
            conn.close()
            self.send_json({"ok": True, "id": sid, "token": token, "name": name})
            return
        if path == "/api/ban":
            data = self.json_body()
            ip = str(data.get("ip", ""))
            banned = 1 if data.get("banned") else 0
            sid = safe_int(data.get("server_id"))
            conn = db()
            if sid is None:
                conn.execute("UPDATE ip_stats SET banned=? WHERE ip=?", (banned, ip))
            else:
                conn.execute("UPDATE ip_stats SET banned=? WHERE ip=? AND server_id=?", (banned, ip, sid))
            conn.commit()
            conn.close()
            self.send_json({"ok": True})
            return
        if path == "/api/change-password":
            data = self.json_body()
            current = str(data.get("current_password", ""))
            new = str(data.get("new_password", ""))
            if len(new) < 10:
                self.send_json({"error": "New password must be at least 10 characters"}, 400)
                return
            user = self.user()
            conn = db()
            row = conn.execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
            if not row or not hmac.compare_digest(hash_password(current, row["salt"]), row["pw_hash"]):
                conn.close()
                self.send_json({"error": "Current password is incorrect"}, 403)
                return
            salt = secrets.token_hex(16)
            pw = hash_password(new, salt)
            conn.execute("UPDATE users SET salt=?, pw_hash=? WHERE username=?", (salt, pw, user))
            conn.commit()
            conn.close()
            self.send_json({"ok": True, "message": "Password updated successfully"})
            return
        self.send_json({"error": "unknown endpoint"}, 404)

    # ---------- DELETE ----------
    def do_DELETE(self):
        if not self.require_auth():
            return
        path = urllib.parse.urlparse(self.path).path
        m = re.match(r"^/api/servers/(\d+)$", path)
        if not m:
            self.send_json({"error": "unknown endpoint"}, 404)
            return
        conn = db()
        conn.execute("DELETE FROM servers WHERE id=?", (m.group(1),))
        conn.execute("DELETE FROM events WHERE server_id=?", (m.group(1),))
        conn.execute("DELETE FROM ip_stats WHERE server_id=?", (m.group(1),))
        conn.commit()
        conn.close()
        self.send_json({"ok": True})


if __name__ == "__main__":
    init_db()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

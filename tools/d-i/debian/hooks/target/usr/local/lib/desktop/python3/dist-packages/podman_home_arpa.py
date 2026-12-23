"""Private authenticated, bounded Podman management portal.

Only reviewed Docker-compatible API operations on the managed Unix socket.
No arbitrary API forwarding, shells, exec, secret-bearing inspect/log output,
host mount configuration, registry credentials, deployment or deletion.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import fcntl
import grp
import hashlib
import hmac
from html import escape
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import tempfile
import time
from urllib.parse import parse_qs, urlencode

SOCKET = Path("__INSTALLER_PATH_DIR_RUN__/podman-devops/podman.sock")
RUNTIME = Path("__INSTALLER_PATH_DIR_RUN__/podman-home-arpa")
CREDENTIAL = Path("__INSTALLER_PATH_DIR_RUN__/credentials/podman-home-arpa.service/auth.json")
HOST = "podman.home.arpa"
ORIGIN = "https://" + HOST
MAX_ENGINE = 2 * 1024 * 1024
MAX_RECORDS = 1024
PAGE_SIZE = 40
CSRF_SECONDS = 300
MAX_RECEIPTS = 256
ID = re.compile(r"[a-f0-9]{64}")
NONCE = re.compile(r"[a-f0-9]{32}")
ACTIONS = {"start", "stop", "restart", "pause", "unpause"}
STATE_ACTIONS = {
    "running": ("stop", "restart", "pause"),
    "paused": ("unpause",),
    "created": ("start",),
    "configured": ("start",),
    "initialized": ("start",),
    "exited": ("start",),
    "stopped": ("start",),
}
GET_PATHS = {"containers/json?all=1", "images/json?all=1", "volumes", "networks"}
NAV = (("Containers", "/containers"), ("Images", "/images"),
       ("Volumes", "/volumes"), ("Networks", "/networks"))
STATES = ("all", "running", "paused", "stopped", "other")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")

# Self-contained HTML: no scripts, external fonts, CDN, tracking or asset
# requests. A CSP hash permits exactly this stylesheet, not arbitrary styles.
STYLE = """
:root{color-scheme:dark;--bg:#10151d;--surface:#18212d;--raised:#1f2b39;--line:#354456;--text:#eef3f8;--muted:#a9bacd;--accent:#78dccc;--accent-bg:#183c3d;--good:#8de3aa;--warn:#ffd18c;--bad:#ffacaf;--shadow:0 12px 35px #0002}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--accent);outline-offset:3px}button,input,select{font:inherit}button{cursor:pointer}header{border-bottom:1px solid var(--line);background:var(--surface)}.top,.wrap{max-width:1260px;margin:auto;padding:20px 28px}.top{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.brand{display:flex;align-items:center;gap:12px;color:var(--text)}.brand:hover{text-decoration:none}.mark{width:42px;height:42px;display:grid;place-items:center;border:1px solid var(--accent);border-radius:12px;background:var(--accent-bg);color:var(--accent);font-weight:850;font-size:23px}.brand strong{display:block;font-size:19px;letter-spacing:-.03em}.brand small,.eyebrow,.muted,small{color:var(--muted)}.private{color:var(--accent);border:1px solid var(--line);padding:5px 11px;border-radius:20px;font-size:12px}.nav{max-width:1260px;margin:auto;display:flex;gap:6px;flex-wrap:wrap;padding:0 28px 12px}.nav a{padding:9px 16px;color:var(--muted);border-radius:8px;font-weight:650}.nav a[aria-current=page]{color:var(--accent);background:var(--accent-bg)}.nav a:hover{color:var(--text)}.wrap{padding-top:32px;padding-bottom:48px}.heading{display:flex;align-items:end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:24px}.eyebrow{text-transform:uppercase;letter-spacing:.11em;font-size:11px;font-weight:750;margin:0 0 4px}h1{font-size:clamp(26px,4vw,36px);line-height:1.15;letter-spacing:-.04em;margin:0 0 8px}h2{font-size:19px;letter-spacing:-.02em;margin:0 0 12px}p{margin:0 0 12px}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:0 0 22px}.metric,.panel{background:var(--surface);border:1px solid var(--line);border-radius:13px;box-shadow:var(--shadow)}.metric{padding:16px 18px}.metric strong{display:block;font-size:29px;font-weight:750;line-height:1.25;font-variant-numeric:tabular-nums}.metric span{color:var(--muted);font-size:13px}.metric.good strong{color:var(--good)}.metric.warn strong{color:var(--warn)}.panel{padding:20px;margin-bottom:18px}.toolbar{display:flex;align-items:end;flex-wrap:wrap;gap:10px;margin-bottom:18px}.toolbar label{display:grid;gap:4px;font-size:12px;font-weight:650;color:var(--muted)}.toolbar label:first-child{flex:1;min-width:190px}.toolbar input,.toolbar select{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 11px;color:var(--text);min-width:0}.toolbar input{width:100%}.btn{display:inline-flex;align-items:center;justify-content:center;gap:5px;min-height:36px;border:1px solid var(--line);border-radius:8px;color:var(--text);background:var(--raised);font-size:13px;font-weight:650;padding:7px 12px;white-space:nowrap}.btn:hover{border-color:var(--accent);text-decoration:none}.btn.primary{background:var(--accent-bg);border-color:var(--accent);color:var(--accent)}.btn.danger{color:var(--bad);border-color:var(--bad)}.actions{display:flex;gap:7px;flex-wrap:wrap}.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}table{border-collapse:collapse;width:100%;text-align:left}th{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);background:var(--raised);white-space:nowrap}th,td{padding:13px 15px;vertical-align:top;border-bottom:1px solid var(--line)}tr:last-child td{border-bottom:0}tbody tr:hover{background:var(--raised)}td{overflow-wrap:anywhere;min-width:95px}.name{font-weight:700;color:var(--text)}.mono{font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted);overflow-wrap:anywhere}.state{display:inline-block;font-size:12px;font-weight:650;padding:3px 9px;border-radius:16px;background:var(--raised);color:var(--muted);border:1px solid var(--line);white-space:nowrap}.state.running,.state.healthy{color:var(--good)}.state.paused,.state.starting{color:var(--warn)}.state.unhealthy,.state.dead{color:var(--bad)}.ports{display:grid;gap:3px;min-width:132px}.pager{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-top:16px}.empty{padding:35px;text-align:center;color:var(--muted)}.notice{border-left:3px solid var(--accent);background:var(--surface);padding:13px 16px;border-radius:6px;margin:0 0 18px}.notice.warn{border-color:var(--warn)}.notice.bad{border-color:var(--bad)}.details{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:15px;margin:0 0 18px}.details div{border-top:1px solid var(--line);padding-top:10px;overflow-wrap:anywhere}.details dt{color:var(--muted);font-size:12px}.details dd{margin:4px 0;font-weight:600}.foot{color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:17px;margin-top:27px}.skip{position:absolute;left:12px;top:-100px;background:var(--surface);padding:10px;z-index:5}.skip:focus{top:12px}.confirm{max-width:760px}.confirm form{display:flex;gap:10px;flex-wrap:wrap;margin-top:22px}
@media(prefers-color-scheme:light){:root{color-scheme:light;--bg:#f4f7fa;--surface:#fff;--raised:#edf3f7;--line:#d5e0e8;--text:#162532;--muted:#52687a;--accent:#006f66;--accent-bg:#dff3ef;--good:#176a3c;--warn:#8b5300;--bad:#a42d36;--shadow:0 10px 24px #1c3e5210}}
@media(max-width:700px){.top,.wrap{padding-left:16px;padding-right:16px}.nav{padding-left:16px;padding-right:16px}.nav a{padding:7px 11px}.wrap{padding-top:22px}.panel{padding:13px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:12px}.metric strong{font-size:25px}th,td{padding:10px}table{min-width:570px}}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode("utf-8")).digest()).decode("ascii")
HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy", "default-src 'none'; style-src 'sha256-" + STYLE_HASH +
     "'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("X-Frame-Options", "DENY"),
]
_AUTH = None
_AUTH_SUCCESS = None
_AUTH_FAILURES = []


class EngineUnavailable(RuntimeError):
    """No authoritative engine reply; never retry a mutation automatically."""


class EngineRejected(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__("Engine rejected operation")


class Conflict(ValueError):
    """A competing, repeated or stale lifecycle request."""


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def read_auth():
    global _AUTH
    if _AUTH is not None:
        return _AUTH
    fd = os.open(CREDENTIAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise ValueError("Unsafe credential metadata")
        raw = stream.read(1025)
    if not raw or len(raw) > 1024:
        raise ValueError("Credential size invalid")
    obj = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(obj, dict) or set(obj) != {"version", "salt", "digest", "csrf_key"} or type(obj["version"]) is not int or obj["version"] != 1:
        raise ValueError("Invalid credential schema")
    if any(not isinstance(obj[key], str) or re.fullmatch(r"[a-f0-9]{64}", obj[key]) is None
           for key in ("salt", "digest", "csrf_key")):
        raise ValueError("Invalid credential encoding")
    _AUTH = tuple(bytes.fromhex(obj[key]) for key in ("salt", "digest", "csrf_key"))
    return _AUTH


def authenticate(header, auth):
    if not isinstance(header, str) or not header.startswith("Basic ") or len(header) > 512:
        return False
    try:
        decoded = base64.b64decode(header[6:], validate=True)
        user, sep, password = decoded.partition(b":")
        if not sep or user != b"admin" or not 20 <= len(password) <= 256:
            return False
        digest = hashlib.scrypt(password, salt=auth[0], n=32768, r=8, p=1,
                                maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(digest, auth[1])
    except (ValueError, binascii.Error):
        return False


def auth_status(header, auth):
    # Gunicorn uses two synchronous workers. Each has a bounded failure
    # window, and one short-lived keyed digest of a successful header.
    # No plaintext password, unbounded cache, IP trust or shared web session.
    global _AUTH_SUCCESS
    if not isinstance(header, str) or not header.startswith("Basic ") or len(header) > 512:
        return 401
    try:
        fingerprint = hmac.new(auth[2], b"auth-cache:" + header.encode("ascii"), hashlib.sha256).digest()
    except UnicodeError:
        return 401
    now = time.monotonic()
    if (_AUTH_SUCCESS is not None and now < _AUTH_SUCCESS[1]
            and hmac.compare_digest(fingerprint, _AUTH_SUCCESS[0])):
        return 200
    _AUTH_FAILURES[:] = [stamp for stamp in _AUTH_FAILURES if now - stamp < 30]
    if len(_AUTH_FAILURES) >= 8:
        return 429
    if authenticate(header, auth):
        _AUTH_SUCCESS = (fingerprint, now + 45)
        _AUTH_FAILURES.clear()
        return 200
    _AUTH_FAILURES.append(now)
    return 401


def allowed_actions(state):
    return STATE_ACTIONS.get(state, ())


def csrf_token(key, bucket, cid, action, state, nonce):
    message = ":".join(("podman-lifecycle-v2", str(bucket), cid, action, state, nonce))
    return hmac.new(key, message.encode("ascii"), hashlib.sha256).hexdigest()


def valid_csrf(token, key, now, cid, action, state, nonce):
    if not isinstance(token, str) or ID.fullmatch(token) is None:
        return False
    bucket = int(now) // CSRF_SECONDS
    return any(hmac.compare_digest(token, csrf_token(key, stamp, cid, action, state, nonce))
               for stamp in (bucket, bucket - 1))


def parse_action(raw, csrf_key, now):
    if len(raw) > 1024:
        raise ValueError("Oversized action form")
    fields = parse_qs(raw.decode("ascii"), strict_parsing=True, max_num_fields=5, keep_blank_values=True,
                      encoding="ascii", errors="strict")
    keys = ("id", "action", "state", "nonce", "csrf")
    if set(fields) != set(keys) or any(len(value) != 1 for value in fields.values()):
        raise ValueError("Invalid action form")
    cid, action, state, nonce, token = (fields[key][0] for key in keys)
    if (ID.fullmatch(cid) is None or action not in ACTIONS or NONCE.fullmatch(nonce) is None
            or action not in allowed_actions(state)
            or not valid_csrf(token, csrf_key, now, cid, action, state, nonce)):
        raise ValueError("Action or CSRF token rejected")
    return cid, action, state, nonce


class Engine(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=15)

    def connect(self):
        if SOCKET.resolve(strict=True) != SOCKET:
            raise OSError("Indirect engine socket")
        gid = grp.getgrnam("devops").gr_gid
        parent, info = SOCKET.parent.lstat(), SOCKET.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or not stat.S_ISSOCK(info.st_mode)
                or (parent.st_uid, parent.st_gid, stat.S_IMODE(parent.st_mode)) != (os.getuid(), gid, 0o710)
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (os.getuid(), gid, 0o660)):
            raise OSError("Invalid engine socket identity")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(str(SOCKET))
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def allowed_endpoint(method, path):
    if method == "GET":
        return path in GET_PATHS or re.fullmatch(r"containers/[a-f0-9]{64}/stats\?stream=false", path) is not None
    if method != "POST":
        return False
    return re.fullmatch(r"containers/[a-f0-9]{64}/(?:start|pause|unpause|(?:stop|restart)\?t=10)", path) is not None


def engine_request(method, path):
    if not allowed_endpoint(method, path):
        raise ValueError("Unreviewed engine operation")
    conn = Engine()
    try:
        # Fixed version, exact local socket, no caller headers, URLs or body.
        conn.request(method, "/v1.40/" + path, headers={"Accept": "application/json", "Connection": "close"})
        response = conn.getresponse()
        if method == "POST":
            if response.status in (204, 304):
                return None
            if response.status >= 500:
                raise EngineUnavailable("Engine mutation outcome not confirmed")
            raise EngineRejected(response.status)
        if response.status != 200:
            raise EngineRejected(response.status)
        raw = response.read(MAX_ENGINE + 1)
        if len(raw) > MAX_ENGINE:
            raise EngineUnavailable("Engine response exceeded limit")
        try:
            return json.loads(raw, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError, RecursionError):
            raise EngineUnavailable("Invalid engine response") from None
    except (OSError, http.client.HTTPException, KeyError):
        raise EngineUnavailable("Managed engine unavailable") from None
    finally:
        conn.close()


def clean(value, limit=160):
    if not isinstance(value, str):
        return ""
    return CONTROL.sub(" ", value[:limit]).strip()


def joined(values, limit=320):
    if not isinstance(values, list):
        return ""
    return ", ".join(filter(None, (clean(value, 160) for value in values[:16])))[:limit]


def integer(value):
    return value if type(value) is int and 0 <= value <= (1 << 63) - 1 else None


def bytes_label(value):
    value = integer(value)
    if value is None:
        return "Unavailable"
    for divisor, unit in ((1 << 40, "TiB"), (1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")):
        if value >= divisor:
            return f"{value / divisor:.1f} {unit}"
    return f"{value} B"


def bounded_rows(value):
    if not isinstance(value, list) or len(value) > MAX_RECORDS or not all(isinstance(row, dict) for row in value):
        raise EngineUnavailable("Inventory exceeds limit or has invalid shape")
    return value


def published_ports(values):
    if not isinstance(values, list):
        return []
    result = []
    for port in values[:64]:
        if not isinstance(port, dict):
            continue
        internal, external = integer(port.get("PrivatePort")), integer(port.get("PublicPort"))
        protocol = port.get("Type")
        if (internal is None or external is None or not 1 <= internal <= 65535
                or not 1 <= external <= 65535 or protocol not in ("tcp", "udp", "sctp")):
            continue
        address_text = port.get("IP")
        if address_text in (None, ""):
            host = "Address not reported"
        else:
            if not isinstance(address_text, str):
                continue
            try:
                address = ipaddress.ip_address(address_text)
            except ValueError:
                continue
            host = f"[{address}]" if address.version == 6 else str(address)
        result.append(f"{host}:{external} → {internal}/{protocol}")
    return sorted(set(result))


def list_containers():
    rows = bounded_rows(engine_request("GET", "containers/json?all=1"))
    result, seen = [], set()
    for row in rows:
        cid = row.get("Id")
        if not isinstance(cid, str) or ID.fullmatch(cid) is None or cid in seen:
            raise EngineUnavailable("Invalid or duplicate container identity")
        seen.add(cid)
        names = row.get("Names")
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            raise EngineUnavailable("Invalid container names")
        state = clean(row.get("State"), 32).lower()
        if state not in STATE_ACTIONS and state not in ("dead", "removing", "restarting", "stopping"):
            state = "unknown"
        status = clean(row.get("Status"), 160)
        health = "Not reported"
        match = re.search(r"\((?:health:\s*)?(healthy|unhealthy|starting)\)", status, re.I)
        if match:
            health = match.group(1).lower()
        result.append({"id": cid, "name": joined([name.lstrip("/") for name in names]) or cid[:12],
                       "image": clean(row.get("Image"), 320) or "Unknown",
                       "state": state, "status": status, "health": health,
                       "ports": published_ports(row.get("Ports"))})
    return sorted(result, key=lambda row: (row["name"].casefold(), row["id"]))


def find_container(cid):
    for row in list_containers():
        if row["id"] == cid:
            return row
    raise EngineRejected(404)


def inventory(kind):
    if kind == "images":
        rows = bounded_rows(engine_request("GET", "images/json?all=1"))
        return sorted([(joined(row.get("RepoTags")) or "Untagged image",
                        clean(row.get("Id"), 80), bytes_label(row.get("Size"))) for row in rows])
    if kind == "volumes":
        reply = engine_request("GET", "volumes")
        if not isinstance(reply, dict):
            raise EngineUnavailable("Invalid volume inventory")
        volumes = reply.get("Volumes")
        rows = bounded_rows([] if volumes is None else volumes)
        return sorted([(clean(row.get("Name"), 255) or "Unnamed volume",
                        clean(row.get("Driver")) or "Unknown", clean(row.get("Scope")) or "Not reported")
                       for row in rows])
    if kind == "networks":
        rows = bounded_rows(engine_request("GET", "networks"))
        return sorted([(clean(row.get("Name"), 255) or "Unnamed network",
                        clean(row.get("Driver")) or "Unknown",
                        {True: "Internal", False: "Standard"}.get(row.get("Internal"), "Not reported")
                        if type(row.get("Internal")) is bool else "Not reported")
                       for row in rows])
    raise ValueError("Unknown inventory")


def resource_values(reply):
    # Compatibility stats are optional for a stopped container or kernels
    # without accounting. Display only explicit counters, never invent zero.
    if not isinstance(reply, dict):
        raise EngineUnavailable("Invalid resource snapshot")
    mem = reply.get("memory_stats")
    pids = reply.get("pids_stats")
    cpu, prev = reply.get("cpu_stats"), reply.get("precpu_stats")
    usage = mem.get("usage") if isinstance(mem, dict) else None
    limit = mem.get("limit") if isinstance(mem, dict) else None
    count = integer(pids.get("current")) if isinstance(pids, dict) else None
    percent = None
    if isinstance(cpu, dict) and isinstance(prev, dict):
        curr_use, prev_use = cpu.get("cpu_usage"), prev.get("cpu_usage")
        if isinstance(curr_use, dict) and isinstance(prev_use, dict):
            current, previous, system, prior_system = map(integer, (curr_use.get("total_usage"),
                prev_use.get("total_usage"), cpu.get("system_cpu_usage"), prev.get("system_cpu_usage")))
            cores = integer(cpu.get("online_cpus"))
            if not cores and isinstance(curr_use.get("percpu_usage"), list):
                cores = len(curr_use["percpu_usage"])
            if (None not in (current, previous, system, prior_system) and previous > 0
                    and prior_system > 0 and current >= previous and system > prior_system and cores):
                percent = f"{(current - previous) / (system - prior_system) * cores * 100:.1f}%"
    return (("CPU utilization", percent or "Unavailable"),
            ("Memory reported", bytes_label(usage)),
            ("Memory limit", bytes_label(limit)),
            ("Processes", str(count) if count is not None else "Unavailable"))


@contextmanager
def mutation_lock():
    # The two workers share one nonblocking lock and a bounded replay ledger.
    # Keep both under the existing service-owned runtime directory.
    info = RUNTIME.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_gid != os.getgid() or stat.S_IMODE(info.st_mode) != 0o750):
        raise EngineUnavailable("Unsafe management runtime directory")
    path = RUNTIME / "action.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600):
            raise EngineUnavailable("Unsafe management lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Conflict("Another lifecycle operation is in progress") from None
        current = path.lstat()
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino) or current.st_nlink != 1:
            raise EngineUnavailable("Management lock changed")
        yield
    finally:
        os.close(fd)


def consume_nonce(nonce, now):
    # Caller holds mutation_lock. Publish the receipt BEFORE dispatch. If the
    # API response is lost, the same confirmation cannot cause a second
    # restart. RuntimeDirectory owns the lifetime of these non-secret receipts.
    path = RUNTIME / "action-receipts.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        data = {}
    else:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise EngineUnavailable("Unsafe management receipt file")
            raw = stream.read(32769)
        if not raw or len(raw) > 32768:
            raise EngineUnavailable("Invalid management receipts")
        try:
            data = json.loads(raw, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError, RecursionError):
            raise EngineUnavailable("Invalid management receipts") from None
    if (not isinstance(data, dict) or len(data) > MAX_RECEIPTS
            or any(NONCE.fullmatch(key) is None or type(expiry) is not int for key, expiry in data.items())):
        raise EngineUnavailable("Invalid management receipts")
    data = {key: expiry for key, expiry in data.items() if expiry >= int(now)}
    if nonce in data:
        raise Conflict("This confirmation has already been submitted")
    if len(data) >= MAX_RECEIPTS:
        raise Conflict("Lifecycle receipt budget exhausted; wait for expiration")
    data[nonce] = int(now) + 2 * CSRF_SECONDS
    fd, name = tempfile.mkstemp(prefix=".action-receipt-", dir=RUNTIME)
    candidate = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps(data, separators=(",", ":")).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(candidate, path)
        directory = os.open(RUNTIME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        candidate.unlink(missing_ok=True)


def perform_action(cid, action, state, nonce):
    with mutation_lock():
        row = find_container(cid)
        if row["state"] != state or action not in allowed_actions(row["state"]):
            raise Conflict("Container state changed; open a new confirmation")
        consume_nonce(nonce, time.monotonic())
        suffix = "?t=10" if action in ("stop", "restart") else ""
        engine_request("POST", "containers/" + cid + "/" + action + suffix)


def layout(title, content, active="/containers"):
    nav = "".join(f'<a href="{path}"' + (' aria-current="page"' if path == active else "") +
                  f'>{label}</a>' for label, path in NAV)
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{escape(title)} | Podman Management</title><style>{STYLE}</style></head>"
            "<body><a class=\"skip\" href=\"#main\">Skip to content</a><header><div class=\"top\">"
            '<a class="brand" href="/containers"><span class="mark" aria-hidden="true">P</span>'
            "<span><strong>Podman Management</strong><small>Managed DevOps engine</small></span></a>"
            '<span class="private">Private · rootless · local HTTPS</span></div>'
            f'<nav class="nav" aria-label="Management sections">{nav}</nav></header>'
            f'<main id="main" class="wrap">{content}'
            '<footer class="foot">Shared DevOps engine · Live snapshots on request · '
            "No external services, automatic polling or raw engine access.</footer>"
            "</main></body></html>").encode("utf-8")


def heading(title, description, active, eyebrow="Management workspace"):
    return ('<div class="heading"><div>'
            f'<p class="eyebrow">{escape(eyebrow)}</p><h1>{escape(title)}</h1>'
            f'<p class="muted">{escape(description)}</p></div>'
            f'<a class="btn" href="{active}">Refresh / reset</a></div>')


def metric(value, label, style=""):
    return f'<div class="metric {style}"><strong>{escape(str(value))}</strong><span>{escape(label)}</span></div>'


def state_group(state):
    if state in ("running", "paused"):
        return state
    return "stopped" if state in STATE_ACTIONS else "other"


def badge(state):
    style = state if state in ("running", "paused", "healthy", "starting", "unhealthy", "dead") else ""
    return f'<span class="state {style}">{escape(state.capitalize())}</span>'


def action_links(row):
    return "".join(f'<a class="btn{" danger" if action in ("stop", "restart") else ""}" '
                   f'href="/confirm/{row["id"]}/{action}">{action.capitalize()}</a>'
                   for action in allowed_actions(row["state"])) or '<span class="muted">No safe action</span>'


def query_options(raw, kind):
    if not isinstance(raw, str) or len(raw) > 1024:
        raise ValueError("Invalid query length")
    fields = parse_qs(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=4,
                      encoding="utf-8", errors="strict")
    allowed = {"q", "page", "state"} if kind == "containers" else {"q", "page"}
    if not set(fields) <= allowed or any(len(values) != 1 for values in fields.values()):
        raise ValueError("Unknown or duplicate filter")
    query = fields.get("q", [""])[0]
    state = fields.get("state", ["all"])[0]
    page = fields.get("page", ["1"])[0]
    if len(query) > 80 or CONTROL.search(query) or state not in STATES or not re.fullmatch(r"[1-9][0-9]{0,3}", page):
        raise ValueError("Invalid filter")
    return query, state, int(page)


def toolbar(path, query, state=None):
    form = (f'<form class="toolbar" method="get" action="{path}"><label>Search'
            f'<input type="search" name="q" value="{escape(query, quote=True)}" maxlength="80" '
            'placeholder="Name or image"></label>')
    if state is not None:
        form += '<label>State<select name="state">' + "".join(
            f'<option value="{option}"' + (" selected" if state == option else "") +
            f'>{option.capitalize()}</option>' for option in STATES) + '</select></label>'
    return form + f'<button class="btn primary" type="submit">Filter</button><a class="btn" href="{path}">Clear</a></form>'


def paginate(records, page, path, query, state=None):
    count = len(records)
    pages = max(1, (count + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages)
    def link(number, label):
        args = {"q": query, "page": number}
        if state is not None:
            args["state"] = state
        return f'<a class="btn" href="{path}?{escape(urlencode(args), quote=True)}">{label}</a>'
    links = (link(page - 1, "Previous") if page > 1 else "") + (link(page + 1, "Next") if page < pages else "")
    first = (page - 1) * PAGE_SIZE
    footer = (f'<div class="pager"><small>{count} matching · Page {page} of {pages}</small>'
              f'<div class="actions">{links}</div></div>')
    return records[first:first + PAGE_SIZE], footer


def table(headers, rows, empty):
    if not rows:
        return f'<div class="empty" role="status">{escape(empty)}</div>'
    return ('<div class="tablewrap"><table><thead><tr>' +
            "".join(f'<th scope="col">{escape(title)}</th>' for title in headers) +
            '</tr></thead><tbody>' + "".join(rows) + '</tbody></table></div>')


def container_page(query, state, page):
    records = list_containers()
    totals = {group: sum(state_group(row["state"]) == group for row in records)
              for group in STATES[1:]}
    stats = '<section class="metrics" aria-label="Container overview">' + (
        metric(len(records), "Total containers") + metric(totals["running"], "Running", "good") +
        metric(totals["paused"], "Paused", "warn") + metric(totals["stopped"], "Stopped") +
        metric(totals["other"], "Other states")) + '</section>'
    matched = [row for row in records if (state == "all" or state_group(row["state"]) == state)
               and query.casefold() in (row["name"] + " " + row["image"] + " " + row["id"]).casefold()]
    visible, pager = paginate(matched, page, "/containers", query, state)
    rendered = []
    for row in visible:
        ports = "".join(f'<span class="mono">{escape(port)}</span>' for port in row["ports"][:4])
        if len(row["ports"]) > 4:
            ports += '<small>More in details</small>'
        rendered.append(f'<tr><td><a class="name" href="/container/{row["id"]}">{escape(row["name"])}</a>'
                        f'<div class="mono">{row["id"][:12]}</div></td><td>{escape(row["image"])}</td>'
                        f'<td>{badge(row["state"])}<div><small>{escape(row["status"])}</small></div></td>'
                        f'<td>{badge(row["health"])}</td><td><div class="ports">{ports or "—"}</div></td>'
                        f'<td><div class="actions">{action_links(row)}</div></td></tr>')
    body = heading("Containers", "Inspect live state and confirm changes to individual workloads.", "/containers")
    body += stats + '<section class="panel">' + toolbar("/containers", query, state)
    body += table(("Container", "Image", "State", "Health", "Published ports", "Lifecycle"), rendered,
                  "No containers match these filters.") + pager + '</section>'
    return layout("Containers", body)


def inventory_page(kind, query, page):
    records = inventory(kind)
    matched = [row for row in records if query.casefold() in " ".join(row).casefold()]
    path = "/" + kind
    visible, pager = paginate(matched, page, path, query)
    titles = {"images": ("Image tags", "Image ID", "Reported size"),
              "volumes": ("Volume", "Driver", "Scope"),
              "networks": ("Network", "Driver", "Visibility")}
    rows = ['<tr>' + "".join(f'<td>{escape(cell)}</td>' for cell in row) + '</tr>' for row in visible]
    description = {"images": "Local image inventory. Shared layers are not summed as disk usage.",
                   "volumes": "Named volumes without mount paths or driver secrets.",
                   "networks": "Managed networks without host configuration or credentials."}[kind]
    content = heading(kind.capitalize(), description, path) + '<section class="metrics">' + metric(
        len(records), "Total " + kind) + '</section><section class="panel">' + toolbar(path, query)
    content += table(titles[kind], rows, "No matching records.") + pager + '</section>'
    return layout(kind.capitalize(), content, path)


def details(values):
    return '<dl class="details">' + "".join(f'<div><dt>{escape(label)}</dt><dd>{escape(value)}</dd></div>'
                                         for label, value in values) + '</dl>'


def container_details(row, snapshot=False):
    body = heading(row["name"], "Container details and explicit resource sampling.", "/containers",
                   "Container / " + row["id"][:12])
    values = (("Container ID", row["id"]), ("Image", row["image"]), ("State", row["state"]),
              ("Health", row["health"]), ("Status", row["status"] or "Not reported"))
    body += '<section class="panel">' + details(values) + '<h2>Published ports</h2>'
    body += '<div class="ports">' + "".join(f'<span class="mono">{escape(port)}</span>' for port in row["ports"]) + '</div>' if row["ports"] else '<p class="muted">No published ports reported.</p>'
    body += '<h2>Lifecycle</h2><div class="actions">' + action_links(row) + '</div></section>'
    body += '<section class="panel"><h2>Resource snapshot</h2>'
    if snapshot and row["state"] == "running":
        try:
            values = resource_values(engine_request("GET", "containers/" + row["id"] + "/stats?stream=false"))
        except (EngineRejected, EngineUnavailable):
            body += '<p class="notice warn">Resource accounting is currently unavailable.</p>'
        else:
            body += details(values)
            body += '<p class="muted">Memory is the engine-reported usage, not adjusted working set. CPU requires two valid samples.</p>'
    elif row["state"] != "running":
        body += '<p class="muted">Resource sampling is available for running containers.</p>'
    else:
        body += '<p class="muted">Sample only this container; no background resource polling.</p>'
    if row["state"] == "running":
        body += f'<a class="btn primary" href="/container/{row["id"]}/stats">Take snapshot</a>'
    return layout("Container details", body + '</section>')


def confirmation(row, action, key, now):
    if action not in allowed_actions(row["state"]):
        raise Conflict("Action unavailable for the current container state")
    nonce = secrets.token_hex(16)
    token = csrf_token(key, int(now) // CSRF_SECONDS, row["id"], action, row["state"], nonce)
    description = {"start": "Start this existing container with its saved configuration.",
                   "stop": "Stop this container. Connected clients may lose service.",
                   "restart": "Restart this container. Active requests may be interrupted.",
                   "pause": "Suspend the running container processes until resumed.",
                   "unpause": "Resume the paused container processes."}[action]
    body = heading("Confirm " + action, description, "/containers", "Lifecycle operation")
    body += '<section class="panel confirm">' + details((("Container", row["name"]), ("Image", row["image"]),
                        ("Current state", row["state"]), ("Container ID", row["id"])))
    body += '<p class="notice warn">This operation affects the shared DevOps engine. Review the container before confirming.</p>'
    fields = {"id": row["id"], "action": action, "state": row["state"], "nonce": nonce, "csrf": token}
    body += '<form method="post" action="/action">' + "".join(
        f'<input type="hidden" name="{name}" value="{escape(value, quote=True)}">' for name, value in fields.items())
    body += f'<button class="btn {"danger" if action in ("stop", "restart") else "primary"}" type="submit">Confirm {action}</button>'
    return layout("Confirm operation", body + '<a class="btn" href="/containers">Cancel</a></form></section>')


def reply(start_response, status, body=b"", extra=()):
    start_response(status, HEADERS + list(extra) + [("Content-Length", str(len(body)))])
    return [body]


def problem(start_response, status, title, description, extra=()):
    content = heading(title, description, "/containers", "Management console")
    return reply(start_response, status, layout(title, content +
                 '<section class="panel"><a class="btn primary" href="/containers">Open container inventory</a></section>'), extra)


def action_body(environ):
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip() != "application/x-www-form-urlencoded":
        raise ValueError("Invalid form type")
    length = environ.get("CONTENT_LENGTH", "")
    if not isinstance(length, str) or not re.fullmatch(r"[0-9]{1,4}", length) or not 1 <= int(length) <= 1024:
        raise ValueError("Invalid form length")
    raw = environ["wsgi.input"].read(int(length))
    if len(raw) != int(length):
        raise ValueError("Incomplete form")
    return raw


def application(environ, start_response):
    if environ.get("HTTP_HOST") != HOST:
        return reply(start_response, "400 Bad Request", b"Invalid private authority")
    method, path = environ.get("REQUEST_METHOD"), environ.get("PATH_INFO")
    if method not in ("GET", "POST"):
        return reply(start_response, "405 Method Not Allowed", b"Unsupported method", [("Allow", "GET, POST")])
    try:
        auth = read_auth()
        status = auth_status(environ.get("HTTP_AUTHORIZATION", ""), auth)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return problem(start_response, "503 Service Unavailable", "Console unavailable",
                       "The managed credential could not be loaded. Contact the local administrator.")
    if status == 401:
        return reply(start_response, "401 Unauthorized", b"Authentication required",
                     [("WWW-Authenticate", 'Basic realm="Private Podman", charset="UTF-8"')])
    if status == 429:
        return problem(start_response, "429 Too Many Requests", "Authentication temporarily limited",
                       "Try again after the short authentication window.", [("Retry-After", "30")])
    raw_query = environ.get("QUERY_STRING", "")
    try:
        if method == "GET":
            if path in ("/", "/containers", "/images", "/volumes", "/networks"):
                kind = "containers" if path in ("/", "/containers") else path[1:]
                query, state, page = query_options(raw_query, kind)
                body = container_page(query, state, page) if kind == "containers" else inventory_page(kind, query, page)
                return reply(start_response, "200 OK", body)
            if raw_query:
                raise ValueError("Unexpected query")
            match = re.fullmatch(r"/container/([a-f0-9]{64})(/stats)?", path or "")
            if match:
                return reply(start_response, "200 OK", container_details(find_container(match[1]), bool(match[2])))
            match = re.fullmatch(r"/confirm/([a-f0-9]{64})/(start|stop|restart|pause|unpause)", path or "")
            if match:
                return reply(start_response, "200 OK",
                             confirmation(find_container(match[1]), match[2], auth[2], time.monotonic()))
        elif path == "/action" and not raw_query:
            if environ.get("HTTP_ORIGIN") != ORIGIN or environ.get("HTTP_SEC_FETCH_SITE", "same-origin") != "same-origin":
                return reply(start_response, "403 Forbidden", b"Foreign origin rejected")
            if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip() != "application/x-www-form-urlencoded":
                return reply(start_response, "415 Unsupported Media Type", b"Invalid form type")
            cid, action, state, nonce = parse_action(action_body(environ), auth[2], time.monotonic())
            perform_action(cid, action, state, nonce)
            # Post/Redirect/Get. The next page reads actual engine state;
            # never claim a container is running based only on an HTTP reply.
            return reply(start_response, "303 See Other", extra=[("Location", "/containers")])
        return problem(start_response, "404 Not Found", "Page not found", "Unknown management operation.")
    except Conflict as exc:
        return problem(start_response, "409 Conflict", "Review required", str(exc))
    except EngineRejected as exc:
        if exc.status == 404:
            return problem(start_response, "404 Not Found", "Container or inventory unavailable",
                           "The engine no longer reports this resource.")
        if exc.status in (304, 409):
            return problem(start_response, "409 Conflict", "Engine state changed",
                           "Refresh the inventory before submitting a new operation.")
        return problem(start_response, "502 Bad Gateway", "Engine rejected the operation",
                       "Review actual engine state before retrying or use the managed CLI for diagnostics.")
    except (EngineUnavailable, OSError, http.client.HTTPException):
        return problem(start_response, "503 Service Unavailable", "Managed engine unavailable",
                       "The outcome is not confirmed. Refresh before retrying; no action is retried automatically.")
    except (ValueError, KeyError, TypeError, UnicodeError, RecursionError):
        return problem(start_response, "400 Bad Request", "Request rejected",
                       "The filter, confirmation or request format was invalid. Open the inventory and try again.")

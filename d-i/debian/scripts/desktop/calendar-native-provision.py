"""Installer-only fresh native calendar provisioning. Never run on login."""
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

LIBEXEC = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__"
ETC = "__INSTALLER_PATH_DIR_ETC__"
TMP = "__INSTALLER_PATH_DIR_TMP__"

_CALIX_LOCAL_INIT = """
import os, sqlite3, sys
from pathlib import Path

os.umask(0o077)
home = Path(sys.argv[1])
calix_dir = home / ".local/share/calix"
calix_dir.mkdir(parents=True, exist_ok=True)
os.chmod(calix_dir, 0o700)
db_path = calix_dir / "calix.sqlite3"
if not db_path.exists():
    fd = os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
conn = sqlite3.connect(db_path, timeout=5)
try:
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("BEGIN IMMEDIATE")
    conn.execute('''CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY, provider TEXT NOT NULL, provider_account_id TEXT NOT NULL,
        display_name TEXT NOT NULL, token_key TEXT NOT NULL, server_url TEXT,
        last_sync_at TEXT, last_sync_error TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS calendars (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, color TEXT NOT NULL,
        account_id INTEGER REFERENCES accounts(id), google_calendar_id TEXT,
        visible INTEGER NOT NULL DEFAULT 1, icloud_calendar_id TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY, calendar_id INTEGER NOT NULL REFERENCES calendars(id),
        title TEXT NOT NULL, start_at TEXT NOT NULL, end_at TEXT NOT NULL,
        all_day INTEGER NOT NULL DEFAULT 0, location TEXT, notes TEXT,
        google_event_id TEXT, icloud_event_id TEXT, recurrence TEXT,
        reminder_minutes INTEGER, attendees TEXT, local_edit INTEGER NOT NULL DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY, value TEXT NOT NULL)''')
    conn.execute("CREATE INDEX IF NOT EXISTS events_start_at ON events(start_at)")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS accounts_identity "
        "ON accounts(provider, provider_account_id, COALESCE(server_url, ''))")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS accounts_token_key ON accounts(token_key)")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS calendars_google_account_id "
        "ON calendars(account_id, google_calendar_id) "
        "WHERE account_id IS NOT NULL AND google_calendar_id IS NOT NULL")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS events_google_calendar_id "
        "ON events(calendar_id, google_event_id) "
        "WHERE google_event_id IS NOT NULL")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS calendars_icloud_account_id "
        "ON calendars(account_id, icloud_calendar_id) "
        "WHERE account_id IS NOT NULL AND icloud_calendar_id IS NOT NULL")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS events_icloud_calendar_id "
        "ON events(calendar_id, icloud_event_id) "
        "WHERE icloud_event_id IS NOT NULL")
    if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
        conn.execute("PRAGMA user_version=1")
    if not conn.execute(
        "SELECT 1 FROM calendars "
        "WHERE account_id IS NULL AND google_calendar_id IS NULL AND icloud_calendar_id IS NULL LIMIT 1"
    ).fetchone():
        conn.execute(
            "INSERT INTO calendars (name, color, account_id, visible) VALUES ('Personal', '#3584e4', NULL, 1)"
        )
    conn.commit()
finally:
    conn.close()
"""


def initialize_calix_local_database(account, home):
    subprocess.run(
        [sys.executable, "-I", "-c", _CALIX_LOCAL_INIT, home],
        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
        cwd="/", env={"HOME": home, "LANG": "C", "PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=30, check=True,
    )


def root_directory(path):
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise ValueError("invalid native calendar provisioning path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.split("/")[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
                raise ValueError("untrusted native calendar directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def initialize(username, home):
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError("installer provisioning requires root")
    account = pwd.getpwnam(username)
    if account.pw_uid < 1000 or account.pw_gid == 0 or account.pw_dir != home:
        raise ValueError("invalid desktop account")
    if os.path.lexists(os.path.join(home, ".local/state/labwc-calendar-native")):
        raise ValueError("native calendar state already exists; refusing initialization")
    parent = root_directory(ETC + "/labwc")
    try:
        os.mkdir("calendar-native", 0o755, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)
    directory = root_directory(ETC + "/labwc/calendar-native")
    try:
        # The installer may have a restrictive umask; the non-root owner
        # must be able to traverse and read this root-owned public identity.
        os.fchmod(directory, 0o755)
        os.fsync(directory)
        candidates = root_directory(LIBEXEC + "/labwc-calendar-candidates")
        try:
            fd = os.open("provision", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         os.O_CLOEXEC, dir_fd=candidates)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                        info.st_gid != 0 or info.st_nlink != 1 or
                        stat.S_IMODE(info.st_mode) != 0o644 or
                        not 0 < info.st_size <= 64 * 1024 * 1024):
                    raise ValueError("invalid native calendar provisioner")
                store = secrets.token_hex(16)
                binding = secrets.token_hex(32)
                with tempfile.TemporaryDirectory(prefix="calendar-init.", dir=TMP) as work:
                    # Only this root-owned ephemeral copy can be executed.
                    executable = os.path.join(work, "provision")
                    with open(executable, "xb") as target:
                        shutil.copyfileobj(source, target)
                        target.flush()
                        os.fsync(target.fileno())
                    os.chmod(executable, 0o755)
                    os.chmod(work, 0o755)
                    completed = subprocess.run(
                        [executable, "--initialize", store, binding],
                        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                        cwd="/", env={"HOME": home, "LANG": "C", "PATH": "/usr/bin:/bin"},
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, timeout=30, check=True,
                    )
        finally:
            os.close(candidates)
        if not re.fullmatch(rb"[1-9][0-9]{0,3}\n", completed.stdout):
            raise ValueError("invalid native calendar provisioner response")
        initialize_calix_local_database(account, home)
        record = {"version": 1, "uid": account.pw_uid,
                  "journal_schema": int(completed.stdout), "store_id": store,
                  "installation_binding": binding}
        payload = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        # The root activation record is published last, atomically, without
        # replacing any existing record. Partial installation fails closed.
        temporary = ".provision-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as target:
                target.write(payload)
                target.flush()
                os.fchmod(target.fileno(), 0o644)
                os.fsync(target.fileno())
            os.link(temporary, str(account.pw_uid) + ".json", src_dir_fd=directory,
                    dst_dir_fd=directory, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(64)
    initialize(*sys.argv[1:])

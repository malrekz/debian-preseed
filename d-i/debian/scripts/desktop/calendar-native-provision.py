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

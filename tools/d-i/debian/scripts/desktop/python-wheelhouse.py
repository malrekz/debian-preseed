#!/usr/bin/python3 -I
"""Authenticate optional wheelhouse inputs; pip remains the dependency resolver."""
from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
from email.policy import compat32
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

METADATA_WORKERS = 4
MAX_WHEELS = 128
MAX_WHEEL = 512 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_JSON = 4 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")
WHEEL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+!-]{1,235}\.whl")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,127}")
URL = re.compile(r"https://files\.pythonhosted\.org/packages/[A-Za-z0-9_/.-]+/[A-Za-z0-9_.+!%-]+\.whl")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def open_regular(directory, name, uid, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_nlink != 1 or info.st_mode & 0o022
                or not 0 < info.st_size <= maximum):
            raise ValueError("unsafe wheelhouse input")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_json(stream):
    data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ValueError("metadata exceeds its bound")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("expected a metadata object")
    return value


def public_candidate(row):
    if row.get("is_yanked") is not False or row.get("is_direct") is not False:
        return None
    metadata = row["metadata"]
    name, version = metadata["name"], metadata["version"]
    info = row["download_info"]
    url = info["url"]
    digest = info["archive_info"]["hashes"]["sha256"]
    if not (NAME.fullmatch(name) and VERSION.fullmatch(version)
            and DIGEST.fullmatch(digest) and URL.fullmatch(url)):
        return None
    filename = urllib.parse.unquote(url.rsplit("/", 1)[1])
    if not WHEEL.fullmatch(filename) or len(filename[:-4].split("-")) not in (5, 6):
        return None
    # The disposable build account produces this untrusted proposal only.
    return name, version, digest, filename, url


def match_release(candidate, document):
    _, _, digest, filename, url = candidate
    for entry in document.get("urls", []):
        if (entry.get("filename") == filename and entry.get("url") == url
                and entry.get("packagetype") == "bdist_wheel"
                and entry.get("yanked") is False
                and entry.get("digests", {}).get("sha256") == digest):
            size = entry.get("size")
            if type(size) is int and 0 < size <= MAX_WHEEL:
                return digest, size, filename, url
    return None


def public_record(row, fetch):
    candidate = public_candidate(row)
    if candidate is None:
        return None
    return match_release(candidate, fetch(*candidate[:2]))


def current_metadata(name, version, timeout=8, *, context=None):
    endpoint = "https://pypi.org/pypi/{}/{}/json".format(
        urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe=""))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=context if context is not None else ssl.create_default_context()))
    request = urllib.request.Request(endpoint, headers={
        "Accept": "application/json", "Cache-Control": "no-cache",
        "User-Agent": "debian-installer-wheelhouse/1"})
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200 or response.geturl() != endpoint:
            raise ValueError("unexpected PyPI metadata response")
        return read_json(response)


def authenticated_records(rows):
    """Authenticate each distinct release once, with bounded parallel I/O."""
    groups = {}
    for index, row in enumerate(rows):
        try:
            candidate = public_candidate(row)
        except (KeyError, TypeError, AttributeError, ValueError):
            continue
        if candidate is not None:
            groups.setdefault(candidate[:2], []).append((index, candidate))
    if not groups:
        return []
    # The report is untrusted. Only the closed PyPI metadata endpoint can
    # authorize each candidate, and each filename/hash/size is still matched.
    # Never queue more than MAX_WHEELS groups; no background service is used.
    if len(rows) > MAX_WHEELS:
        raise ValueError("metadata candidate count exceeds bound")
    deadline = time.monotonic() + 55
    context = ssl.create_default_context()

    def fetch_group(item):
        (name, version), candidates = item
        remaining = deadline - time.monotonic()
        if remaining < 1:
            return []
        try:
            document = current_metadata(name, version, timeout=min(8, remaining),
                                        context=context)
        except (OSError, ValueError, TypeError):
            return []
        matched = []
        for index, candidate in candidates:
            try:
                record = match_release(candidate, document)
            except (KeyError, TypeError, AttributeError, ValueError):
                continue
            if record is not None:
                matched.append((index, record))
        return matched

    # A worker holds only one bounded release document; collect only small
    # matched rows. Preserve the original report order for the byte budget
    # and conflict checks regardless of lookup completion order.
    # The enclosing installer process retains its 90-second hard timeout.
    with ThreadPoolExecutor(max_workers=min(METADATA_WORKERS, len(groups))) as pool:
        records = [row for result in pool.map(fetch_group, groups.items()) for row in result]
    return sorted(records, key=lambda row: row[0])


def plan(stage, input_fd, uid):
    with open_regular(input_fd, "report.json", uid, MAX_JSON) as stream:
        report = read_json(stream)
    rows = report.get("install")
    if report.get("version") != "1" or not isinstance(rows, list) or len(rows) > MAX_WHEELS:
        raise ValueError("unsupported pip report")
    # A missing optional shared-pip report never blocks ordinary online use.
    try:
        with open_regular(input_fd, "pip-report.json", uid, MAX_JSON) as stream:
            shared = read_json(stream)
        extra = shared.get("install")
        if shared.get("version") == "1" and isinstance(extra, list) and len(rows) + len(extra) <= MAX_WHEELS:
            rows = rows + extra
    except (OSError, ValueError):
        pass
    entries = {}
    total = 0
    for _, record in authenticated_records(rows):
        digest, size, filename, url = record
        if filename in entries:
            if entries[filename] != record:
                raise ValueError("conflicting wheel records")
            continue
        if total + size > MAX_TOTAL:
            continue
        entries[filename] = record
        total += size
    with (stage / "plan").open("x", encoding="ascii") as output:
        os.fchmod(output.fileno(), 0o600)
        for record in entries.values():
            output.write("|".join(map(str, record)) + "\n")


def capture(stage, input_fd, uid):
    wheels = stage / "wheels"
    with (stage / "missing").open("r", encoding="ascii") as rows:
        with (stage / "captured").open("x", encoding="ascii") as captured:
            os.fchmod(captured.fileno(), 0o600)
            for row in rows:
                digest, size_text, filename, url = row.rstrip("\n").split("|")
                size = int(size_text)
                if (not DIGEST.fullmatch(digest) or not WHEEL.fullmatch(filename)
                        or not URL.fullmatch(url) or not 0 < size <= MAX_WHEEL):
                    raise ValueError("invalid root-owned acquisition plan")
                destination = wheels / filename
                temporary = None
                try:
                    with open_regular(input_fd, filename, uid, size) as source:
                        before = os.fstat(source.fileno())
                        if before.st_size != size:
                            continue
                        with tempfile.NamedTemporaryFile(dir=wheels, prefix=".wheel-",
                                                         delete=False) as output:
                            temporary = Path(output.name)
                            actual = hashlib.sha256()
                            remaining = size
                            while remaining:
                                block = source.read(min(1024 * 1024, remaining))
                                if not block:
                                    break
                                actual.update(block)
                                output.write(block)
                                remaining -= len(block)
                            after = os.fstat(source.fileno())
                            identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                                   st.st_ctime_ns, st.st_uid, st.st_mode, st.st_nlink)
                            if (remaining or source.read(1) or actual.hexdigest() != digest
                                    or identity(before) != identity(after)):
                                continue
                            os.fchmod(output.fileno(), 0o644)
                        # No package account has write access to this directory.
                        os.replace(temporary, destination)
                        temporary = None
                        captured.write(f"{digest}|{size}|{filename}|{url}\n")
                except (OSError, ValueError):
                    continue
                finally:
                    if temporary is not None:
                        temporary.unlink(missing_ok=True)


def check_local(stage, specifications):
    """Reject URL requirements before a local-only resolver can see them."""
    paths = sorted((stage / "wheels").iterdir())
    if not 1 <= len(paths) <= MAX_WHEELS:
        raise ValueError("invalid local wheelhouse count")
    for specification in specifications:
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9][A-Za-z0-9_.+!-]*", specification):
            continue
        path = Path(specification)
        if not path.is_absolute() or path.resolve() != path or not WHEEL.fullmatch(path.name):
            raise ValueError("offline root requirement is not pinned or local")
        paths.append(path)
    total = 0
    for path in paths:
        if not WHEEL.fullmatch(path.name):
            raise ValueError("unexpected local wheelhouse member")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o022
                    or not 0 < info.st_size <= MAX_WHEEL):
                raise ValueError("unsafe local wheel")
            total += info.st_size
            if total > MAX_TOTAL + MAX_WHEEL:
                raise ValueError("local wheelhouse exceeds byte limit")
            with zipfile.ZipFile(stream) as archive:
                metadata = [entry for entry in archive.infolist()
                            if re.fullmatch(r"[^/]+\.dist-info/METADATA", entry.filename)]
                if len(metadata) != 1 or not 0 < metadata[0].file_size <= 1024 * 1024:
                    raise ValueError("invalid wheel metadata")
                with archive.open(metadata[0]) as member:
                    raw = member.read(1024 * 1024 + 1)
                if len(raw) != metadata[0].file_size:
                    raise ValueError("wheel metadata size mismatch")
                message = BytesParser(policy=compat32).parsebytes(raw, headersonly=True)
                if message.defects:
                    raise ValueError("malformed wheel metadata")
                for requirement in message.get_all("Requires-Dist", []):
                    # Deliberately conservative. Direct references can bypass
                    # pip's --no-index, including references in extras.
                    if ("@" in requirement or "://" in requirement
                            or re.search(r"\b(?:file|git|https?|ftp):", requirement, re.I)):
                        raise ValueError("non-local wheel dependency")

def main(argv):
    if (os.geteuid() != 0 or len(argv) < 4 or argv[1] not in ("plan", "capture", "check-local")
            or (argv[1] != "check-local" and len(argv) != 4)):
        raise ValueError("expected root-owned wheelhouse operation")
    stage = Path(argv[2])
    if not stage.is_absolute() or stage.resolve() != stage or not re.fullmatch(
            r"\.installer-wheelhouse\.[A-Za-z0-9]{6}", stage.name):
        raise ValueError("invalid wheelhouse stage")
    uid = pwd.getpwnam(argv[3]).pw_uid
    if uid == 0:
        raise ValueError("wheel acquisition cannot use root")
    for path in (stage, stage / "wheels"):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise ValueError("unsafe root-owned wheelhouse")
    if argv[1] == "check-local":
        check_local(stage, argv[4:])
        return
    fd = os.open(stage / "download", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("unsafe transient download directory")
        (plan if argv[1] == "plan" else capture)(stage, fd, uid)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        print("optional Python wheelhouse:", error, file=sys.stderr)
        sys.exit(1)

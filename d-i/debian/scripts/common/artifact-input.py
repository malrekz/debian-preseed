#!/usr/bin/python3 -I
"""Optional archive handoff from authenticated installer code, not cache media.

Callers supply the profile's pinned SHA-256 or SHA-512. A retained input is accepted only
after hashing its private copy; the native consumer still validates its format.
"""
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile


def private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


class ArtifactInput:
    def __init__(self, stage):
        self.stage = Path(stage)

    def candidate(self, expected, maximum, algorithm='sha256'):
        width = {'sha256': 64, 'sha512': 128}.get(algorithm)
        if width is None or not re.fullmatch(r'[0-9a-f]{%d}' % width, expected) or maximum <= 0:
            return None
        path = self.stage / ('input-' + expected)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not private_file(info) or not 0 < info.st_size <= maximum
                        or hashlib.file_digest(stream, algorithm).hexdigest() != expected):
                    return None
            return path
        except OSError:
            return None

    def mark_used(self, expected, algorithm='sha256'):
        """Record a native-verified cache hit without copying its input."""
        width = {'sha256': 64, 'sha512': 128}.get(algorithm)
        if width is None or not re.fullmatch(r'[0-9a-f]{%d}' % width, expected):
            return
        try:
            if not private_file((self.stage / '.publish').lstat()):
                return
            marker = self.stage / ('verified-' + expected)
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.close(fd)
        except OSError:
            pass

    def retain(self, archive, expected, maximum, algorithm='sha256'):
        """Move a verified cold input into private retention; return its usable path.

        The caller may still need the archive for extraction. If publication
        is unavailable, keep its original path; cross-filesystem retention
        uses an atomic copy. Neither the cache nor its metadata is exposed.
        """
        width = {'sha256': 64, 'sha512': 128}.get(algorithm)
        if (archive.parent == self.stage or width is None
                or not re.fullmatch(r'[0-9a-f]{%d}' % width, expected)):
            return archive
        temporary = None
        try:
            if not private_file((self.stage / '.publish').lstat()):
                return archive
            info = archive.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_nlink != 1 or not 0 < info.st_size <= maximum):
                return archive
            archive.chmod(0o600)
            destination = self.stage / ('output-' + expected)
            try:
                os.replace(archive, destination)
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                # A separate /var/cache or /usr filesystem is normal. Copy
                # atomically instead of making retention depend on topology.
                fd, name = tempfile.mkstemp(prefix='.copy-', dir=self.stage)
                temporary = Path(name)
                with os.fdopen(fd, 'wb') as output, archive.open('rb') as source:
                    shutil.copyfileobj(source, output, 1024 * 1024)
                os.replace(temporary, destination)
            return destination
        except OSError:
            return archive
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass

#!/usr/bin/env python3
"""Check offline Codex publication metadata against its staging inventory.

Publication checks names, types, sizes, ownership and modes without rereading
file contents. Only named account state is mutable. No Git command, hook,
filter, config include or symlink is executed. Traversal uses NOFOLLOW.
"""
from __future__ import annotations

import argparse
import configparser
from contextlib import ExitStack
import os
from pathlib import Path, PurePosixPath
import stat
import sys
from dataclasses import dataclass

MAX_ENTRIES = 200_000
MAX_FILE = 1 << 30
MAX_TOTAL = 8 << 30
MUTABLE_TREES = frozenset({
    'home/sessions', 'home/shell_snapshots', 'home/archived_sessions', 'home/memories',
})
PRIVATE_MUTABLE_TREES = frozenset({'home/app-server-daemon'})
MUTABLE_FILES = frozenset({
    'home/history.jsonl', 'home/session_index.jsonl',
    'home/external_agent_session_imports.json',
    'home/app-server-control/app-server-startup.lock',
})
# Codex creates this opaque state after user login; a fresh publication omits it.
OPTIONAL_PRIVATE_FILES = {'home/auth.json': 0o600}
# Codex can edit its own configuration after login. Its presence and contents
# are account state, while its type, owner and permissions remain constrained.
OPTIONAL_CONFIG_FILES = {'home/config.toml': frozenset({0o600, 0o640, 0o660})}


class StateError(ValueError):
    """Unsafe or conflicting publication (messages never contain file contents)."""


@dataclass(frozen=True)
class Entry:
    kind: str
    uid: int
    gid: int
    mode: int
    size: int = 0
    link: str = ''


def snapshot(root: Path) -> dict[str, Entry]:
    """Read a bounded tree without following symlinks or accepting hard links."""
    entries: dict[str, Entry] = {}
    total = 0
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def walk(fd: int, prefix: str) -> None:
        nonlocal total
        for name in sorted(os.listdir(fd)):
            if any(ord(c) < 32 or ord(c) == 127 for c in name):
                raise StateError('control character in a managed filename')
            rel = f'{prefix}/{name}' if prefix else name
            if len(entries) >= MAX_ENTRIES:
                raise StateError('managed tree exceeds entry limit')
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                entries[rel] = Entry('link', info.st_uid, info.st_gid, mode,
                                     link=os.readlink(name, dir_fd=fd))
            elif stat.S_ISDIR(info.st_mode):
                child = os.open(name, flags, dir_fd=fd)
                try:
                    actual = os.fstat(child)
                    if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
                        raise StateError('managed directory changed during verification')
                    if actual.st_dev != root_device:
                        raise StateError('unexpected mount inside managed repository')
                    entries[rel] = Entry('dir', info.st_uid, info.st_gid, mode)
                    walk(child, rel)
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1 or info.st_size > MAX_FILE:
                    raise StateError('hard-linked or oversized managed file')
                total += info.st_size
                if total > MAX_TOTAL:
                    raise StateError('managed tree exceeds byte limit')
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    before = os.fstat(child)
                    if (info.st_dev, info.st_ino, info.st_nlink) != (before.st_dev, before.st_ino, before.st_nlink):
                        raise StateError('managed file changed during verification')
                    if (info.st_mode, info.st_uid, info.st_gid, info.st_size,
                            info.st_mtime_ns, info.st_ctime_ns) != (
                            before.st_mode, before.st_uid, before.st_gid, before.st_size,
                            before.st_mtime_ns, before.st_ctime_ns):
                        raise StateError('managed file changed during verification')
                    entries[rel] = Entry('file', info.st_uid, info.st_gid, mode, info.st_size)
                finally:
                    os.close(child)
            else:
                raise StateError('special file in managed repository')

    fd = os.open(root, flags)
    try:
        info = os.fstat(fd)
        root_device = info.st_dev
        entries['.'] = Entry('dir', info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        walk(fd, '')
    finally:
        os.close(fd)
    return entries


def read_metadata(root: Path, name: str, limit: int) -> str:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags)
    git_fd = -1
    file_fd = -1
    try:
        git_fd = os.open('.git', flags, dir_fd=fd)
        file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=git_fd)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise StateError('invalid Git metadata file')
        data = os.read(file_fd, limit + 1)
        if len(data) > limit:
            raise StateError('oversized Git metadata')
        return data.decode('utf-8')
    finally:
        for opened in (file_fd, git_fd, fd):
            if opened >= 0:
                os.close(opened)


def validate_git(root: Path, entries: dict[str, Entry], uid: int, gid: int,
                 branch: str, url: str) -> None:
    if '.git' not in entries:
        raise StateError('missing Git metadata')
    for name, entry in entries.items():
        if name != '.git' and not name.startswith('.git/'):
            continue
        expected_mode = 0o750 if entry.kind == 'dir' else 0o640
        if entry.kind not in {'dir', 'file'} or (entry.uid, entry.gid, entry.mode) != (uid, gid, expected_mode):
            raise StateError('unsafe Git metadata ownership, mode or type')
    if branch != 'mcr/main' or read_metadata(root, 'HEAD', 128).strip() != 'ref: refs/heads/mcr/main':
        raise StateError('existing repository must retain symbolic HEAD on mcr/main')
    config = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        config.read_string(read_metadata(root, 'config', 65536))
    except configparser.Error as exc:
        raise StateError('invalid Git config') from exc
    if config.defaults():
        raise StateError('unexpected Git config defaults')
    for section in config.sections():
        if section == 'core':
            allowed = {'repositoryformatversion', 'filemode', 'bare', 'logallrefupdates', 'ignorecase', 'precomposeunicode'}
        elif section == 'remote "origin"':
            allowed = {'url', 'fetch', 'tagopt'}
        elif section.startswith('branch "') and section.endswith('"'):
            allowed = {'remote', 'merge'}
            if config.get(section, 'remote', fallback='') != 'origin':
                raise StateError('unexpected Git branch remote')
        else:
            raise StateError('unexpected Git config section (includes and hooks are forbidden)')
        if set(config[section]) - allowed:
            raise StateError('unexpected Git config option')
    if config.get('remote "origin"', 'url', fallback='') != url:
        raise StateError('existing repository origin differs from policy')
    section = 'branch "mcr/main"'
    if (config.get(section, 'remote', fallback='') != 'origin' or
            config.get(section, 'merge', fallback='') != 'refs/heads/mcr/main'):
        raise StateError('mcr/main must track origin/mcr/main')
    if config.get('core', 'bare', fallback='false').lower() != 'false':
        raise StateError('bare repository is not an installed worktree')


def runtime_tree(name: str) -> bool:
    return any(name == root or name.startswith(root + '/')
               for root in MUTABLE_TREES | PRIVATE_MUTABLE_TREES)


def validate_link(name: str, target: str, codex_root: str) -> None:
    managed = {
        'home/packages': codex_root + '/packages',
        'home/app-server-control/app-server-control.sock': codex_root + '/sockets/app-server-control.sock',
    }
    if name in managed:
        if target != managed[name]:
            raise StateError('managed runtime link points outside its assigned destination')
        return
    if target.startswith('/'):
        raise StateError('absolute symlink in repository content')
    # Lexically resolve relative symlinks; no filesystem traversal is necessary.
    parts: list[str] = list(PurePosixPath(name).parent.parts)
    for part in PurePosixPath(target).parts:
        if part == '..':
            if not parts:
                raise StateError('repository symlink escapes its root')
            parts.pop()
        elif part != '.':
            parts.append(part)


def compare_trees(expected: Path, actual: Path, uid: int, gid: int, branch: str,
                  url: str, codex_root: str = '__INSTALLER_PATH_DIR_DATA__/codex') -> None:
    wanted = snapshot(expected)
    # A fresh install compares its private candidate against itself. Do not
    # walk and reopen every inode twice to obtain the same inventory.
    found = wanted if expected == actual else snapshot(actual)
    validate_git(actual, found, uid, gid, branch, url)
    if any(name in wanted for name in OPTIONAL_PRIVATE_FILES):
        raise StateError('optional authentication state must not be staged by the installer')
    for name, entry in wanted.items():
        if entry.kind == 'link':
            validate_link(name, entry.link, codex_root)
    for name, entry in found.items():
        if name == '.git' or name.startswith('.git/'):
            continue
        if name in OPTIONAL_PRIVATE_FILES:
            if (entry.kind != 'file' or
                    (entry.uid, entry.gid, entry.mode) !=
                    (uid, gid, OPTIONAL_PRIVATE_FILES[name])):
                raise StateError('optional authentication state has unsafe metadata')
            continue
        if name in OPTIONAL_CONFIG_FILES:
            if (entry.kind != 'file' or (entry.uid, entry.gid) != (uid, gid)
                    or entry.mode not in OPTIONAL_CONFIG_FILES[name]):
                raise StateError('Codex configuration has unsafe metadata')
            continue
        if runtime_tree(name):
            if (entry.uid, entry.gid) != (uid, gid):
                raise StateError('mutable state is owned by an unexpected account')
            private = any(name == root or name.startswith(root + '/')
                          for root in PRIVATE_MUTABLE_TREES)
            directory_modes = {0o700} if private else {0o700, 0o2770}
            file_modes = {0o600} if private else {0o600, 0o660}
            if entry.kind == 'dir' and entry.mode in directory_modes:
                pass
            elif entry.kind == 'file' and entry.mode in file_modes:
                pass
            else:
                raise StateError('unsafe mutable state type or permissions')
            # Named runtime root directories retain their exact policy.
            if name in wanted and name in MUTABLE_TREES | PRIVATE_MUTABLE_TREES:
                if entry != wanted[name]:
                    raise StateError('mutable state root differs from policy')
            continue
        if name not in wanted:
            raise StateError('unexpected state outside the mutable-state allowlist')
        if name in MUTABLE_FILES:
            w = wanted[name]
            if entry.kind != 'file' or (entry.uid, entry.gid, entry.mode) != (w.uid, w.gid, w.mode):
                raise StateError('private or shared runtime file has unsafe metadata')
        elif entry != wanted[name]:
            raise StateError('repository path metadata differs from its staging inventory')
    for name in wanted:
        if name == '.git' or name.startswith('.git/') or name in OPTIONAL_CONFIG_FILES:
            continue
        if name not in found:
            raise StateError('required repository or runtime path is missing')


def compare_immutable_trees(expected: Path, actual: Path) -> None:
    """Compare protected release bytes directly without creating tar snapshots."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    count = total = 0

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def metadata(info):
        return (info.st_mode, info.st_uid, info.st_gid)

    def walk(left, right, devices):
        nonlocal count, total
        before = (os.fstat(left), os.fstat(right))
        if metadata(before[0]) != metadata(before[1]):
            raise StateError('immutable directory metadata differs')
        names = sorted(os.listdir(left))
        if names != sorted(os.listdir(right)):
            raise StateError('immutable tree entries differ')
        for name in names:
            count += 1
            if count > MAX_ENTRIES:
                raise StateError('immutable tree exceeds entry limit')
            if any(ord(c) < 32 or ord(c) == 127 for c in name):
                raise StateError('invalid immutable tree filename')
            parents = (left, right)
            entries = tuple(os.stat(name, dir_fd=fd, follow_symlinks=False) for fd in parents)
            if metadata(entries[0]) != metadata(entries[1]):
                raise StateError('immutable entry metadata differs')
            if any(info.st_dev != device for info, device in zip(entries, devices)):
                raise StateError('unexpected mount inside immutable tree')
            mode = entries[0].st_mode
            if stat.S_ISLNK(mode):
                if os.readlink(name, dir_fd=left) != os.readlink(name, dir_fd=right):
                    raise StateError('immutable link differs')
            elif stat.S_ISDIR(mode) or stat.S_ISREG(mode):
                flags = directory_flags if stat.S_ISDIR(mode) else file_flags
                with ExitStack() as stack:
                    children = []
                    for parent, entry in zip(parents, entries):
                        fd = os.open(name, flags, dir_fd=parent)
                        stack.callback(os.close, fd)
                        if identity(os.fstat(fd)) != identity(entry):
                            raise StateError('immutable entry changed during comparison')
                        children.append(fd)
                    if stat.S_ISDIR(mode):
                        walk(*children, devices)
                    else:
                        size = entries[0].st_size
                        total += size
                        if (size != entries[1].st_size or total > MAX_TOTAL
                                or any(info.st_nlink != 1 for info in entries)):
                            raise StateError('immutable file size or link count differs')
                        remaining = size
                        # Buffered streams return complete requested chunks
                        # unless EOF is reached; no digest or scratch archive.
                        with os.fdopen(children[0], 'rb', closefd=False) as a, \
                                os.fdopen(children[1], 'rb', closefd=False) as b:
                            while remaining:
                                length = min(remaining, 1024 * 1024)
                                first, second = a.read(length), b.read(length)
                                if len(first) != length or first != second:
                                    raise StateError('immutable file contents differ')
                                remaining -= length
                            if a.read(1) or b.read(1):
                                raise StateError('immutable file grew during comparison')
                    if any(identity(os.fstat(fd)) != identity(entry)
                           for fd, entry in zip(children, entries)):
                        raise StateError('immutable entry changed during comparison')
            else:
                raise StateError('special file in immutable tree')
            if any(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) != identity(entry)
                   for fd, entry in zip(parents, entries)):
                raise StateError('immutable entry replaced during comparison')
        if any(identity(os.fstat(fd)) != identity(info)
               for fd, info in zip((left, right), before)):
            raise StateError('immutable directory changed during comparison')

    with ExitStack() as stack:
        roots = []
        for path in (expected, actual):
            fd = os.open(path, directory_flags)
            stack.callback(os.close, fd)
            roots.append(fd)
        devices = tuple(os.fstat(fd).st_dev for fd in roots)
        walk(*roots, devices)
        if any(identity(path.lstat()) != identity(os.fstat(fd))
               for path, fd in zip((expected, actual), roots)):
            raise StateError('immutable root replaced during comparison')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected', required=True, type=Path)
    parser.add_argument('--actual', required=True, type=Path)
    parser.add_argument('--immutable', action='store_true')
    parser.add_argument('--uid', type=int)
    parser.add_argument('--gid', type=int)
    parser.add_argument('--branch', choices=['mcr/main'])
    parser.add_argument('--url')
    parser.add_argument('--codex-root', default='__INSTALLER_PATH_DIR_DATA__/codex')
    args = parser.parse_args()
    try:
        if args.immutable:
            compare_immutable_trees(args.expected, args.actual)
        else:
            if None in (args.uid, args.gid, args.branch, args.url):
                parser.error('repository comparison requires uid, gid, branch and url')
            compare_trees(args.expected, args.actual, args.uid, args.gid, args.branch, args.url, args.codex_root)
    except (OSError, UnicodeError, StateError) as exc:
        # OSError may contain a filename, but never credential bytes or commands.
        print(f'codex-state: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Capture structural SQLite metadata from a disposable, offline Calix fixture.

No live calendar access, migrations, data-row queries or database writes.
Use only inside the repository's approved isolated validation boundary.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

MAX_DATABASE = 32 * 1024 * 1024
MAX_OBJECTS = 256
MAX_SQL = 65536
MAX_MANIFEST = 2 * 1024 * 1024
PINNED_RELEASE = "0.8.0"
PINNED_COMMIT = "56fb3aae672384af2a304f69815c3a8d601e7f35"


def schema_manifest(connection: sqlite3.Connection) -> dict:
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("PRAGMA query_only=ON")
    remaining = 10000

    def progress() -> int:
        nonlocal remaining
        remaining -= 1
        return int(remaining <= 0)

    connection.set_progress_handler(progress, 1000)
    try:
        # Only SQLite's schema catalog and scalar format metadata. Do not
        # run application SQL, triggers, sample queries or integrity checks
        # that could walk personal event or account rows.
        rows = connection.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema "
            "ORDER BY type, name, tbl_name LIMIT ?", (MAX_OBJECTS + 1,)
        ).fetchall()
        if not rows or len(rows) > MAX_OBJECTS:
            raise ValueError("unexpected schema object count")
        objects = []
        for kind, name, table, sql in rows:
            if kind not in {"table", "index", "trigger", "view"}:
                raise ValueError("unexpected SQLite schema object type")
            if not all(isinstance(value, str) and 0 < len(value) <= 1024
                       for value in (name, table)):
                raise ValueError("invalid SQLite schema identifier")
            if sql is not None and (not isinstance(sql, str) or len(sql) > MAX_SQL):
                raise ValueError("invalid SQLite schema definition")
            objects.append({"type": kind, "name": name, "table": table, "sql": sql})
        schema = {
            "application_id": connection.execute("PRAGMA application_id").fetchone()[0],
            "user_version": connection.execute("PRAGMA user_version").fetchone()[0],
            "objects": objects,
        }
        encoded = json.dumps(schema, sort_keys=True, ensure_ascii=True,
                             separators=(",", ":")).encode("ascii")
        if len(encoded) > MAX_MANIFEST:
            raise ValueError("schema manifest exceeds size limit")
        return {
            "expected_calix_release": PINNED_RELEASE,
            "expected_calix_commit": PINNED_COMMIT,
            "schema_sha256": hashlib.sha256(encoded).hexdigest(),
            "schema": schema,
        }
    finally:
        connection.set_progress_handler(None, 0)


def private_fixture_database(directory: Path) -> Path:
    # Accept an explicit canonical path under the reviewed private fixture
    # tree. Never derive a path from HOME or XDG environment variables.
    root = Path(__file__).resolve().parents[3]
    boundary = root / ".build" / "validation"
    if not directory.is_absolute() or directory != directory.resolve(strict=True):
        raise ValueError("fixture directory must be an absolute canonical path")
    if boundary != boundary.resolve(strict=True):
        raise ValueError("validation boundary may not be a symlink")
    if not directory.is_relative_to(boundary) or directory == boundary:
        raise ValueError("fixture must be inside the private validation tree")
    for parent in (directory, *directory.parents):
        if not parent.is_relative_to(boundary):
            break
        metadata = parent.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid():
            raise ValueError("fixture directory is not owned")
        if metadata.st_mode & 0o022:
            raise ValueError("fixture ancestor is writable by other users")
    if directory.lstat().st_mode & 0o077:
        raise ValueError("fixture directory must be private")
    database = directory / "calix.sqlite3"
    metadata = database.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1 or metadata.st_mode & 0o077
            or not 100 <= metadata.st_size <= MAX_DATABASE):
        raise ValueError("invalid private fixture database")
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(str(database) + suffix):
            raise ValueError("fixture has SQLite sidecars; use a closed, consolidated copy")
    with database.open("rb") as stream:
        if stream.read(16) != b"SQLite format 3\x00":
            raise ValueError("invalid SQLite header")
    return database


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        database = private_fixture_database(args.fixture_dir)
        # immutable is appropriate ONLY for the closed synthetic fixture,
        # not a live SQLite database with concurrent writes or WAL state.
        connection = sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1",
                                     uri=True, timeout=0)
        try:
            manifest = schema_manifest(connection)
        finally:
            connection.close()
        print(json.dumps(manifest, sort_keys=True, ensure_ascii=True, indent=2))
    except (OSError, sqlite3.Error, ValueError):
        # Do not echo paths, SQL or database contents on failure.
        print("Calix schema fixture rejected", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

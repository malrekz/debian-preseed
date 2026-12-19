#!/usr/bin/env python3
"""Explicit-file formatter: stdin only, no project execution or auto-discovery."""

import argparse
import ast
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import secrets

spec = importlib.util.spec_from_file_location(
    "preseed_source_check", Path(__file__).resolve().with_name("source_check.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
MAX_WRITE_FILES = 16


class FormatError(Exception):
    pass


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode, info.st_uid, info.st_gid, info.st_nlink)


def snapshot(name):
    with C.open_source(name) as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise FormatError("not a regular file")
        if before.st_size > C.MAX_BYTES:
            raise FormatError("source exceeds size limit")
        data = stream.read(C.MAX_BYTES + 1)
        if len(data) > C.MAX_BYTES or identity(os.fstat(stream.fileno())) != identity(before):
            raise FormatError("source changed or exceeds size limit")
    if b"\0" in data or b"\r" in data or data.startswith(b"\xef\xbb\xbf"):
        raise FormatError("requires UTF-8, LF text without BOM")
    try:
        data.decode("utf-8")
    except UnicodeError:
        raise FormatError("invalid UTF-8") from None
    return before, data


def format_bytes(name, data):
    if name.endswith((".tmpl", ".env")):
        raise FormatError("template or restricted environment data: formatting unsupported")
    kind = C.language(name, data.split(b"\n", 1)[0][:512])
    suffix = Path(name).suffix.lower()
    if kind in {"bash", "posix"} and (suffix in {".sh", ".bash", ".dash"} or data.startswith(b"#!")):
        if C.TOKENS.search(data):
            raise FormatError("placeholder-bearing shell source: format manually")
        tool = "shfmt"
        options = ["-ln", "bash" if kind == "bash" else "posix", "-i", "4", "-ci", "-"]
    elif suffix in {".c", ".h"}:
        tool = "clang-format"
        options = ["--Werror", "--fail-on-incomplete-format", "--sort-includes=false",
                   "--style={BasedOnStyle: LLVM, IndentWidth: 4, ColumnLimit: 0}",
                   "--assume-filename=source" + suffix]
    elif kind == "python":
        tool = "ruff"
        options = ["format", "--isolated", "--no-cache", "--quiet",
                   "--stdin-filename=source.py", "-"]
    else:
        raise FormatError("no approved formatter for this source type")
    try:
        executable = C.prepared_tool(tool)
        if executable is None:
            raise FormatError(f"{tool}: unavailable (prepare outside agent task)")
        environment = C.tool_environment()
    except ValueError as exc:
        raise FormatError(str(exc)) from None
    result = subprocess.run([executable, *options], input=data, capture_output=True,
                            env=environment, cwd=C.ROOT, timeout=C.TIMEOUT, check=False)
    if result.returncode:
        # Never expose formatter source excerpts or untrusted diagnostics.
        raise FormatError(f"{tool}: exit {result.returncode}")
    out = result.stdout
    if len(out) > C.MAX_BYTES or (data.strip() and not out.strip()) or b"\0" in out or b"\r" in out:
        raise FormatError(f"{tool}: invalid formatted output")
    try:
        out.decode("utf-8")
        if kind == "python":
            original = ast.dump(ast.parse(data, type_comments=True), include_attributes=False)
            formatted = ast.dump(ast.parse(out, type_comments=True), include_attributes=False)
            if original != formatted:
                raise FormatError("formatter changed Python AST")
    except (SyntaxError, UnicodeError, RecursionError):
        raise FormatError(f"{tool}: invalid formatted source") from None
    return out


def prepared_scratch():
    # Init/session preparation owns directory creation; no implicit fallback.
    helper = C.validation_policy()
    try:
        with C.open_validation(helper.VALIDATION_TMP):
            return (*helper.VALIDATION_ROOT, helper.VALIDATION_TMP)
    except (OSError, ValueError) as exc:
        raise FormatError("validation scratch unavailable; initialize or source session.sh") from exc


def replace(name, path, before, out, scratch):
    # Refuse special metadata rather than silently discarding it on replacement.
    if (before.st_uid != os.geteuid() or before.st_nlink != 1
            or before.st_mode & 0o7000 or os.listxattr(path, follow_symlinks=False)):
        raise FormatError("source has special ownership, links, mode or xattrs")
    helper = C.validation_policy()
    if scratch != (*helper.VALIDATION_ROOT, helper.VALIDATION_TMP):
        raise FormatError("unexpected validation scratch path")
    with C.open_validation(helper.VALIDATION_TMP) as scratch_fd:
        if os.fstat(scratch_fd).st_dev != before.st_dev:
            raise FormatError("scratch and source must share a filesystem")
        # Create beneath the already qualified descriptor, not via a second
        # pathname lookup that could create a temporary in a replaced parent.
        temporary = ".format-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=scratch_fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(out)
                stream.flush()
                if os.fstat(stream.fileno()).st_gid != before.st_gid:
                    os.fchown(stream.fileno(), -1, before.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(before.st_mode))
                os.fsync(stream.fileno())
            parts = name.split("/")
            with C.open_directory(parts[:-1]) as directory:
                if (C.safe_path(name) != path or
                        os.stat(path.parent, follow_symlinks=False) != os.fstat(directory) or
                        identity(os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)) != identity(before)):
                    raise FormatError("source changed; no replacement")
                os.replace(temporary, parts[-1],
                           src_dir_fd=scratch_fd, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=scratch_fd)
            except FileNotFoundError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="default: report formatting differences")
    mode.add_argument("--write", action="store_true", help="explicitly replace selected authored files")
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    if Path.cwd().resolve() != C.ROOT:
        parser.error("run from repository root")
    if args.write and len(args.paths) > MAX_WRITE_FILES:
        parser.error(f"--write accepts at most {MAX_WRITE_FILES} explicit files")
    try:
        names, eligible = C.explicit_paths(args.paths)
        scratch = prepared_scratch() if args.write else None
    except (FormatError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: source selection/scratch unavailable ({type(exc).__name__})", file=sys.stderr)
        return 2
    report = C.Reporter()
    failed = changed = 0
    for name in names:
        try:
            if name not in eligible or C.excluded(name):
                raise FormatError("not an eligible authored file")
            path = C.safe_path(name)
            if path is None:
                raise FormatError("not a regular repository file")
            before, data = snapshot(name)
            out = format_bytes(name, data)
            if out != data:
                if not args.write:
                    raise FormatError("formatting differs; review before explicit --write")
                replace(name, path, before, out, scratch)
                changed += 1
        except FormatError as exc:
            failed += 1
            report.issue("FAIL", name, str(exc))
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            failed += 1
            report.issue("FAIL", name, type(exc).__name__)
    report.finish()
    if failed:
        print(f"FORMAT failed={failed} written={changed} files={len(names)}", file=sys.stderr)
    elif args.summary:
        print(f"FORMAT failed=0 written={changed} files={len(names)}")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())

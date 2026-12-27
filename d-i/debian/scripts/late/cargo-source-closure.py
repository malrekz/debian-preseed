#!/usr/bin/env python3
"""Native locked online Cargo source installation, run only as the managed account."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

GITHUB = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?\Z")
HEX40 = re.compile(r"[a-f0-9]{40}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")


def run(argv, cwd, env):
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, check=True)


def identity(tool, version, repository, commit):
    if tool not in ("dotslash", "uv") or not VERSION.fullmatch(version):
        raise ValueError("invalid Cargo package identity")
    if tool == "dotslash":
        if not GITHUB.fullmatch(repository) or not HEX40.fullmatch(commit):
            raise ValueError("invalid pinned public Git source")
    elif (repository, commit) != ("-", "-"):
        raise ValueError("uv requires the exact public crates.io version")
    return {"format": 1, "tool": tool, "version": version,
            "repository": repository, "commit": commit}


def native_environment():
    env = dict(os.environ)
    for key in ("CARGO_INSTALL_ROOT", "CARGO_TARGET_DIR"):
        if not env.get(key):
            raise ValueError("missing required Cargo environment variable: " + key)
    return env


def native_online(expected, env, cwd):
    args = ["cargo", "install", "--locked", "--root", env["CARGO_INSTALL_ROOT"]]
    if expected["tool"] == "dotslash":
        args += ["--git", expected["repository"], "--rev", expected["commit"]]
    else:
        args += ["--version", "=" + expected["version"]]
    run(args + [expected["tool"]], cwd, env)


def install(args):
    if os.geteuid() == 0:
        raise ValueError("Cargo source installation requires the managed account")
    os.umask(0o077)
    expected = identity(args.tool, args.version, args.repository, args.commit)
    env = native_environment()
    parent = Path(env["CARGO_TARGET_DIR"])
    if not parent.is_absolute() or not parent.is_dir() or parent.is_symlink():
        raise ValueError("managed executable Cargo build directory unavailable")
    native_online(expected, env, parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("online",))
    parser.add_argument("tool", choices=("dotslash", "uv"))
    parser.add_argument("version")
    parser.add_argument("repository")
    parser.add_argument("commit")
    try:
        install(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print("Cargo source installation failed: " + type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

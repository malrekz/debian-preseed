#!/usr/bin/env python3
"""Domain-scoped development commands; no production code is executed."""

import argparse
from pathlib import Path
import runpy
import sys

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[3] if len(SCRIPTS.parents) > 3 else Path.cwd().resolve()


def invoke(script, args):
    path = SCRIPTS / script
    sys.argv = [str(path), *args]
    runpy.run_path(str(path), run_name="__main__")
    return 0


def main():
    if len(sys.argv) < 2:
        print("ERROR: supply --list-domains or a domain and command (paths, owners, changed, find, check, format)", file=sys.stderr)
        return 2
    domain, *argv = sys.argv[1:]
    # Load mapping only for discovery; validate the domain before dispatch.
    helper = runpy.run_path(str(SCRIPTS / "preseed.py"))
    git, owners = helper["G"], helper["OWNERS"]
    if domain in ("--list-domains", "-L"):
        for name in sorted(owners):
            groups = ", ".join(grp for grp, _ in owners[name])
            print(f"{name}: {groups}")
        return 0
    if domain not in owners:
        print("ERROR: unknown skill domain (use --list-domains)", file=sys.stderr)
        return 2
    command, *args = argv or ["--help"]
    if command not in ("paths", "-h", "--help") and Path.cwd().resolve() != ROOT:
        print("ERROR: run from repository root", file=sys.stderr)
        return 2
    if command == "check":
        if "--all" in args:
            print("ERROR: domain checks require explicit files; --all is user/CI only", file=sys.stderr)
            return 2
        return invoke("source_check.py", args)
    if command == "format":
        return invoke("source_format.py", args)
    if command in ("-h", "--help"):
        print(f"{domain}: paths [--group GROUP]; owners [--group GROUP] [--list]; changed [--group GROUP] [--list]; "
              "find SYMBOL --group GROUP [-n]; check PATH...; format [--write] PATH...")
        print("Groups: " + ", ".join(name for name, _ in owners[domain]))
        return 0 if argv else 2
    if command not in ("paths", "owners", "changed", "find"):
        print("ERROR: expected paths, owners, changed, find, check or format", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(prog=f"{domain} {command}", allow_abbrev=False)
    parser.add_argument("--group", action="append", choices=[name for name, _ in owners[domain]],
                        required=command == "find", help="explicit owner group; repeat up to three times")
    parser.add_argument("--path", help="further narrow to a repository-relative owner path")
    parser.add_argument("--limit", type=git.positive, default=24)
    parser.add_argument("--offset", type=git.nonnegative, default=0)
    parser.add_argument("--chars", type=git.char_budget, default=2400)
    if command == "find":
        parser.add_argument("-n", "--lines", action="store_true", help="include matching lines")
        parser.add_argument("symbol", help="literal symbol, identifier or text")
    else:
        parser.add_argument("--list", action="store_true", help="bounded path preview; requires --group")
    options = parser.parse_args(args)
    if options.group and len(options.group) > 3:
        parser.error("select no more than three groups")
    if command != "find" and options.list and not options.group:
        parser.error("--list requires --group")
    if command == "find" and (not options.symbol or any(c in options.symbol for c in "\0\r\n")):
        parser.error("provide a nonempty single-line literal")
    try:
        git.configure(ROOT, required=True)
        anchors = helper["owner_paths"](domain, options.group)
        anchors = [anchor for anchor in anchors if not git.protected_path(anchor.rstrip("/"))]
        scope = [path for path in helper["narrow_anchors"](anchors, options.path)
                 if not git.protected_path(path.rstrip("/"))]
        if command == "paths":
            git.output(scope, options)
            return 0
        # An empty intersection is not a request for the entire checkout.
        if not scope:
            paths = []
        elif command == "changed":
            paths = [path for path in helper["selected"](git.changed_paths(ROOT), options.path)
                     if helper["within_anchors"](path, anchors)]
        else:
            paths = git.visible_paths(ROOT, paths=scope)
        groups = helper["inventory"](paths, domain)
        if options.group:
            groups = {name: groups[name] for name in dict.fromkeys(options.group)}
        if command == "find":
            options.pattern, options.fixed, options.ignore_case = options.symbol, True, False
            options.context, options.names = 0, not options.lines
            return git.search(ROOT, options, sorted({p for items in groups.values() for p in items}))
        counts = " ".join(f"{key}={len(items)}" for key, items in groups.items())
        print(f"{command} {domain} files={len({p for items in groups.values() for p in items})} {counts}")
        if options.list:
            memberships = {}
            for key, items in groups.items():
                for path in items:
                    memberships.setdefault(path, []).append(key)
            git.output((f"{','.join(memberships[path])} {path}" for path in sorted(memberships)), options)
        return 0
    except (git.Error, OSError, RuntimeError, ValueError) as exc:
        print("ERROR " + git.diagnostic(str(exc), "", 1), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

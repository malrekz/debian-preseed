#!/usr/bin/env python3
"""Quiet, data-only lint of explicitly selected repository skill bundles."""

import argparse
import ast
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

spec = importlib.util.spec_from_file_location(
    "preseed_source_check", Path(__file__).resolve().with_name("source_check.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

SKILLS = ".agents/skills"
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
ENTRY = re.compile(r"\.agents/skills/([^/]+)/.+\Z")
LINK = re.compile(r"\[[^\]\n]+\]\(([^)\s]+)\)")
MAX_FILE = 64 * 1024
MAX_SCRIPT = 128 * 1024
MAX_BUNDLE_FILES = 64
MAX_BUNDLE_BYTES = 500 * 1024
POLICY_JSON_SKILLS = frozenset({"git-work-task", "preseed-tools"})
JUNK_NAMES = frozenset({".DS_Store", "Thumbs.db"})


class Invalid(Exception):
    pass


def read(name):
    limit = MAX_SCRIPT if name.endswith((".py", ".sh")) else MAX_FILE
    with C.open_source(name) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Invalid("skill resource exceeds size limit")
    return data.decode("utf-8")


def yaml_data(yaml, text):
    # No aliases, custom tags, constructors or executable configuration.
    for index, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
        if index >= 512 or getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise Invalid("metadata exceeds event limit or contains anchor/tag")
    def convert(node, depth=0):
        if depth > 12:
            raise Invalid("metadata nesting exceeds limit")
        if isinstance(node, yaml.ScalarNode):
            return node.value if node.tag == "tag:yaml.org,2002:str" else None
        if isinstance(node, yaml.SequenceNode):
            return [convert(child, depth + 1) for child in node.value]
        if isinstance(node, yaml.MappingNode):
            result = {}
            for key, child in node.value:
                name = convert(key, depth + 1)
                if not isinstance(name, str) or name in result:
                    raise Invalid("metadata keys must be unique strings")
                result[name] = convert(child, depth + 1)
            return result
        raise Invalid("invalid metadata node")
    return convert(yaml.compose(text, Loader=yaml.SafeLoader))


def required_string(mapping, key):
    value = mapping.get(key) if isinstance(mapping, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise Invalid(f"missing or invalid {key}")
    return value


def links(name, text, linked, bundle_root=None):
    parent = C.ROOT / Path(name).parent
    for target in LINK.findall(text):
        url = urlsplit(target)
        if url.scheme or url.netloc or not url.path:
            continue
        if url.path.startswith("/"):
            raise Invalid("absolute local resource link")
        candidate = Path(os.path.abspath(parent / unquote(url.path)))
        try:
            if (not candidate.is_relative_to(C.ROOT)
                    or candidate.resolve(strict=True) != candidate):
                raise Invalid("unsafe local resource link")
            if bundle_root is not None and not candidate.is_relative_to(bundle_root):
                raise Invalid("cross-skill local resource link breaks standalone upload: " + target[:160])
            relative = candidate.relative_to(C.ROOT).as_posix()
            if C.policy_helper().protected_path(relative) or not (candidate.is_file() or candidate.is_dir()):
                raise Invalid("protected or nonregular local resource link")
            linked.append((name, relative, candidate.is_dir()))
        except (OSError, RuntimeError):
            raise Invalid("missing local resource: " + target[:160]) from None


def inspect(yaml, skill, visible, reporter, linked, metadata_seen, policy_seen=None):
    if policy_seen is None:
        policy_seen = {}
    base = f"{SKILLS}/{skill}"
    bundle_root = Path(os.path.abspath(C.ROOT / base))
    entry = f"{base}/SKILL.md"
    metadata = f"{base}/agents/metadata.yaml"
    policy_json = f"{base}/git-work-task.json"
    files = sorted(name for name in visible if name.startswith(base + "/"))
    if len(files) > MAX_BUNDLE_FILES:
        reporter.issue("FAIL", base, "skill bundle exceeds file limit; narrow review")
        return 1, 0
    scripts = [name for name in files
               if name.startswith(base + "/scripts/") and name.endswith((".py", ".sh"))]
    tests = [name for name in files
             if name.startswith(base + "/tests/") and name.endswith(".py")]
    references = [name for name in files
                  if name.startswith(base + "/references/") and name.endswith(".md")]
    templates = [name for name in files if name.startswith(base + "/assets/templates/")
                 and name.endswith((".md", ".txt", ".snippet"))]
    policies = [policy_json] if (policy_json in visible or skill in POLICY_JSON_SKILLS) else []
    recognized = {entry, metadata, *policies, *references, *scripts, *tests, *templates}
    failures = 0
    total_bytes = 0
    for name in sorted(set(files) - recognized):
        parts = Path(name).parts
        if Path(name).name in JUNK_NAMES or "__pycache__" in parts or name.endswith((".pyc", ".pyo")):
            reporter.issue("FAIL", name, "forbidden cache or OS metadata artifact in skill bundle")
        else:
            reporter.issue("FAIL", name, "unrecognized skill resource")
        failures += 1
    for name in [entry, metadata, *policies, *references, *scripts, *tests, *templates]:
        try:
            if name not in visible:
                raise Invalid("missing Git-visible skill resource")
            text = read(name)
            total_bytes += len(text.encode("utf-8"))
            if ("\0" in text or "\r" in text or not text.endswith("\n")
                    or (name in templates and text.startswith("#!"))):
                raise Invalid("resource must be inert UTF-8 LF text with a final newline")
            if name == entry:
                lines = text.splitlines()
                if not lines or lines[0] != "---":
                    raise Invalid("missing YAML frontmatter")
                try:
                    end = lines.index("---", 1)
                except ValueError:
                    raise Invalid("unterminated YAML frontmatter") from None
                data = yaml_data(yaml, "\n".join(lines[1:end]))
                if not isinstance(data, dict) or set(data) != {"name", "description"}:
                    raise Invalid("frontmatter requires name and description")
                if required_string(data, "name") != skill:
                    raise Invalid("skill name does not match directory")
                if len(required_string(data, "description")) > 1024:
                    raise Invalid("description exceeds 1024 characters")
                if not "\n".join(lines[end + 1:]).strip():
                    raise Invalid("missing skill instructions")
                links(name, "\n".join(lines[end + 1:]), linked, bundle_root=bundle_root)
            elif name == policy_json:
                parsed = C.policy_helper().parse_policy(text.encode("utf-8"))
                prior = policy_seen.get("canonical")
                if prior is None:
                    policy_seen["canonical"] = (skill, parsed)
                elif prior[1] != parsed:
                    raise Invalid("git-work-task.json differs from " + prior[0])
            elif name == metadata:
                data = yaml_data(yaml, text)
                if not isinstance(data, dict) or set(data) != {"interface"}:
                    raise Invalid("metadata requires only the portable interface mapping")
                interface = data["interface"]
                if not isinstance(interface, dict) or set(interface) != {"display_name", "short_description"}:
                    raise Invalid("interface requires display_name and short_description")
                display = required_string(interface, "display_name")
                short = required_string(interface, "short_description")
                if not 25 <= len(short) <= 64:
                    raise Invalid("short_description requires 25–64 characters")
                for field, value in (("display_name", display), ("short_description", short)):
                    if value != value.strip() or any(char in value for char in "\r\n"):
                        raise Invalid(field + " must be single-line trimmed text")
                    key = (field, value.casefold())
                    prior = metadata_seen.setdefault(key, skill)
                    if prior != skill:
                        raise Invalid(field + " duplicates metadata in " + prior)
            elif name.endswith(".py"):
                ast.parse(text, filename="<skill-script>")
            elif name.endswith(".sh"):
                if not text.startswith("#!/bin/dash\n"):
                    raise Invalid("shell helper requires a Dash shebang")
                error = C.run_parser("dash", ["-n"], text.encode("utf-8"))
                if error:
                    raise Invalid(error)
            else:
                links(name, text, linked, bundle_root=bundle_root)
                if name in templates:
                    if not text.strip() or C.TOKENS.search(text.encode("utf-8")):
                        raise Invalid("template requires inert ordinary placeholders, not installer tokens")
        except Invalid as exc:
            reporter.issue("FAIL", name, str(exc))
            failures += 1
        except (OSError, ValueError, UnicodeError, SyntaxError, yaml.YAMLError, RecursionError) as exc:
            line = getattr(exc, "lineno", None)
            if line is None and getattr(exc, "problem_mark", None):
                line = exc.problem_mark.line + 1
            reporter.issue("FAIL", name, type(exc).__name__ + (f", line {line}" if line else ""))
            failures += 1
    if total_bytes > MAX_BUNDLE_BYTES:
        reporter.issue("FAIL", base, f"skill bundle exceeds {MAX_BUNDLE_BYTES}-byte standalone upload budget")
        failures += 1
    return failures, len(scripts)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--all", action="store_true", help="manual user/CI: all repository skills")
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("skills", nargs="*")
    args = parser.parse_args()
    if args.all == bool(args.skills):
        parser.error("provide specific skill names or --all (user/CI only)")
    if Path.cwd().resolve() != C.ROOT:
        parser.error("run from repository root")
    if any(len(name) > 64 or not NAME.fullmatch(name) for name in args.skills):
        parser.error("use skill directory names")
    if len(args.skills) > 32:
        parser.error("select no more than 32 skill names")
    try:
        import yaml
    except ImportError:
        print("ERROR: prepared YAML parser unavailable", file=sys.stderr)
        return 2
    try:
        scope = [SKILLS] if args.all else [f"{SKILLS}/{name}" for name in args.skills]
        visible = C.visible(scope)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"ERROR: skill inventory unavailable ({type(exc).__name__})", file=sys.stderr)
        return 2
    names = (sorted({match[1] for name in visible if (match := ENTRY.fullmatch(name))})
             if args.all else sorted(set(args.skills)))
    if not names:
        print("ERROR: no Git-visible skill bundles", file=sys.stderr)
        return 2
    report = C.Reporter()
    failures = scripts = 0
    linked = []
    metadata_seen = {}
    policy_seen = {}
    for name in names:
        if len(name) > 64 or not NAME.fullmatch(name):
            report.issue("FAIL", name, "invalid skill directory name")
            failures += 1
            continue
        bad, count = inspect(yaml, name, visible, report, linked, metadata_seen, policy_seen)
        failures += bad
        scripts += count
    # Resolve links outside the original scoped inventory in one bounded Git
    # query. Existing but ignored/untracked-private files are not resources.
    def present(path, directory, candidates):
        if not directory:
            return path in candidates
        prefix = path + "/"
        return any(candidate.startswith(prefix) and not C.policy_helper().protected_path(candidate)
                   for candidate in candidates)
    missing = {path for _, path, directory in linked if not present(path, directory, visible)}
    if missing:
        try:
            visible.update(C.visible(sorted(missing)))
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"ERROR: linked-resource inventory unavailable ({type(exc).__name__})", file=sys.stderr)
            return 2
    for origin, target, directory in linked:
        if not present(target, directory, visible):
            report.issue("FAIL", origin, "resource is not Git-visible: " + target[:160])
            failures += 1
    report.finish()
    if failures:
        print(f"SKILLS failed={failures} bundles={len(names)}", file=sys.stderr)
    elif args.summary:
        print(f"SKILLS bundles={len(names)} scripts={scripts} failed=0")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Read-only authored-source syntax and error-level shell lint, never acceptance."""

import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache
import json
import importlib.util
import itertools
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

_HERE = Path(__file__).resolve()
ROOT = _HERE.parents[4] if len(_HERE.parents) > 4 else Path.cwd().resolve()
MAX_BYTES = 8 * 1024 * 1024
MAX_DIAGNOSTICS = 24
MAX_REPORT_CHARS = 2400
MAX_EXPLICIT = 128
TIMEOUT = 15
TOKENS = re.compile(rb"__[A-Z][A-Z0-9_]*__")
TEMPLATE_FRAGMENT_ALLOWLIST = frozenset({
    "scripts/common/modules/files-logging.sh",
    "scripts/common/render.pl",
    "scripts/late/templates.sh",
})
TEMPLATE_PREFIX_PATTERNS = (
    ("__INSTALLER_", re.compile(r"INSTALLER_[A-Z][A-Z0-9_]*")),
    ("__THEME_", re.compile(r"THEME_[A-Z][A-Z0-9_]*")),
)
WAYBAR_STYLE_PREFIX = "d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/"
WAYBAR_STYLE_COMMON = "d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style-common.css.tmpl"
WAYBAR_BATTERY_MODULE = "d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl"
CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
CSS_NOT_RE = re.compile(r":not\([^)]*\)")
WAYBAR_CUSTOM_HOVER_RE = re.compile(
    r"(?:eventbox:hover\s*>\s*#custom-([a-z0-9-]+)|#custom-([a-z0-9-]+)(?:\.[a-z0-9-]+)*:hover\b)"
)
SUFFIXES = {".py": "python", ".sh": "posix", ".dash": "posix",
            ".bash": "bash", ".env": "posix", ".lua": "lua",
            ".json": "json", ".yaml": "yaml", ".yml": "yaml",
            ".toml": "toml", ".xml": "xml"}
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/nonexistent",
       "PYTHONDONTWRITEBYTECODE": "1"}
LUA_PARSE = 'local f,e=loadstring(io.read("*a"),"@source","t"); if not f then io.stderr:write(e,"\\n"); os.exit(1) end'


class _StandalonePolicy:
    """Data-only policy shim when preseed-tools is uploaded without git-work-task."""

    class Error(Exception):
        pass

    MAX_POLICY = 64 * 1024
    GENERIC_PRIVATE = frozenset({"git_ed25519", "git_ed25519.pub",
                                 "id_git_ed25519", "id_ed25519", "id_rsa"})
    GENERIC_PREFIXES = (".git", ".build")
    VALIDATION_ROOT = (".build", "validation")
    VALIDATION_BIN = "bin"
    VALIDATION_TMP = "tmp"

    def __init__(self, policy_path):
        self.policy_path = policy_path
        self.POLICY = self._load(policy_path)

    @classmethod
    def _unique_object(cls, pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise cls.Error("duplicate workflow policy key")
            result[key] = value
        return result

    @staticmethod
    def _normalized(name):
        return (isinstance(name, str) and bool(name) and name != "." and
                not name.startswith("/") and not any(c in name for c in "\\\0\r\n\ufffd") and
                not any(0xD800 <= ord(c) <= 0xDFFF for c in name) and
                all(part not in ("", ".", "..", ".git") for part in name.split("/")))

    def parse_policy(self, data):
        if len(data) > self.MAX_POLICY:
            raise self.Error("workflow policy exceeds size limit")
        try:
            p = json.loads(data, object_pairs_hook=self._unique_object)
        except (ValueError, RecursionError):
            raise self.Error("invalid workflow policy JSON") from None
        if not isinstance(p, dict) or set(p) != {"remote", "base", "development", "author", "protected"}:
            raise self.Error("workflow policy requires remote, base, development, author, protected")
        for key in ("remote", "base", "development"):
            value = p[key]
            if not isinstance(value, str) or not value or len(value) > 200 or value.startswith("-") or any(c.isspace() for c in value):
                raise self.Error("invalid workflow ref: " + key)
        if "/" in p["remote"] or p["base"] == p["development"]:
            raise self.Error("invalid remote or identical workflow branches")
        author = p["author"]
        if not isinstance(author, dict) or set(author) != {"name", "email"}:
            raise self.Error("workflow policy requires author name and email")
        for value in author.values():
            if not isinstance(value, str) or not value.strip() or len(value) > 256 or any(c in value for c in "\r\n\0<>"):
                raise self.Error("invalid workflow author default")
        protected = p["protected"]
        if not isinstance(protected, dict) or set(protected) != {"paths", "prefixes", "basenames"}:
            raise self.Error("invalid protected-path policy")
        for key, values in protected.items():
            if (not isinstance(values, list) or len(values) > 1024 or
                    not all(self._normalized(v) and (key != "basenames" or "/" not in v)
                            and not any(c in v for c in "*?[") for v in values) or
                    len(set(values)) != len(values)):
                raise self.Error("invalid protected-path entries: " + key)
        return p

    def _load(self, path):
        if not path.is_file() or path.resolve() != path.absolute():
            raise self.Error("missing bundled workflow policy: " + str(path))
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise self.Error("workflow policy is not a regular file")
            return self.parse_policy(stream.read(self.MAX_POLICY + 1))

    def configure(self, repo, explicit=None, required=False):
        if explicit:
            self.POLICY = self._load(Path(explicit).absolute())
        return self.POLICY

    def protected_path(self, path):
        if not self._normalized(path):
            return True
        data = self.POLICY["protected"]
        if path.split("/")[-1] in self.GENERIC_PRIVATE or path.split("/")[-1] in data["basenames"]:
            return True
        return path in data["paths"] or any(
            path == prefix or path.startswith(prefix + "/")
            for prefix in (*self.GENERIC_PREFIXES, *data["prefixes"]))

    def visible_paths(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for Git-backed inventory")

    def require_ignored_validation(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for validation storage checks")

    def validation_directory(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for validation storage checks")


@lru_cache(maxsize=1)
def policy_helper():
    skill_dir = Path(__file__).resolve().parents[1]
    path = skill_dir.parent / "git-work-task/scripts/git_work.py"
    if not path.is_file():
        bundled = skill_dir / "git-work-task.json"
        try:
            return _StandalonePolicy(bundled)
        except _StandalonePolicy.Error as exc:
            raise ValueError("standalone workflow policy unavailable: " + str(exc)) from None
    spec = importlib.util.spec_from_file_location("preseed_git_policy", path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    try:
        helper.configure(ROOT, required=True)
    except helper.Error as exc:
        raise ValueError("repository source policy unavailable: " + str(exc)) from None
    return helper


def excluded(name):
    parts = PurePosixPath(name).parts
    return (policy_helper().protected_path(name)
            or any(p in {"fixtures", "testdata", "__pycache__", ".pytest_cache"} for p in parts))


def safe_path(name):
    p = PurePosixPath(name)
    if p.is_absolute() or not p.parts or ".." in p.parts or ".git" in p.parts or str(p) != name:
        raise ValueError("use normalized repository-relative file paths")
    current = ROOT
    for part in p.parts:
        current = current / part
        if current.is_symlink():
            return None
    if not stat.S_ISREG(current.stat().st_mode):
        return None
    return current


@contextmanager
def open_directory(parts):
    """Anchor an authored source directory under the checkout without links."""
    directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for component in parts:
            if component in ("", ".", "..") or "/" in component:
                raise ValueError("invalid directory component")
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


@contextmanager
def open_source(name):
    """Open an authored path relative to the checkout without following links."""
    p = PurePosixPath(name)
    if (p.is_absolute() or not p.parts or ".." in p.parts or ".git" in p.parts
            or str(p) != name or excluded(name)):
        raise ValueError("invalid or excluded authored path")
    with open_directory(p.parts[:-1]) as directory:
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("not a regular authored file")
            yield stream


def language(name, first):
    logical = name.removesuffix(".tmpl")
    base = PurePosixPath(logical).name
    interpreter = ""
    if first.startswith(b"#!"):
        try:
            words = shlex.split(first[2:].decode("utf-8"))
            if words:
                interpreter = PurePosixPath(words[0]).name
                if interpreter == "env":
                    interpreter = next((w for w in words[1:]
                                        if not w.startswith("-") and "=" not in w), "")
        except (UnicodeError, ValueError):
            pass
    if interpreter == "bash":
        return "bash"
    if interpreter in {"sh", "dash", "ash"}:
        return "posix"
    if interpreter.startswith("python"):
        return "python"
    if interpreter in {"lua", "luajit"}:
        return "lua"
    if "/etc/apparmor.d/" in "/" + name:
        return None
    if base.startswith(".bash"):
        return "bash"
    if base == ".profile" or "/etc/default/grub.d/" in "/" + logical:
        return "posix"
    return SUFFIXES.get(PurePosixPath(logical).suffix.lower())


@lru_cache(maxsize=1)
def validation_policy():
    """Check tracked/ignored storage once per scoped checker invocation."""
    helper = policy_helper()
    try:
        helper.require_ignored_validation(ROOT)
    except helper.Error as exc:
        raise ValueError(str(exc)) from None
    return helper


@contextmanager
def open_validation(leaf):
    """Use the Git helper's single no-follow ownership/filesystem authority."""
    helper = validation_policy()
    try:
        with helper.validation_directory(ROOT, leaf) as directory:
            yield directory
    except helper.Error as exc:
        raise ValueError(str(exc)) from None


@lru_cache(maxsize=16)
def prepared_tool(name):
    # Prefer individually prepared tools in the ignored validation bin directory.
    # Do not change PATH or follow links into user or system tool directories.
    if name in {"busybox", "shellcheck", "luajit", "shfmt", "clang-format", "ruff"}:
        helper = validation_policy()
        try:
            with open_validation(helper.VALIDATION_BIN) as directory:
                try:
                    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    candidate = ROOT.joinpath(*helper.VALIDATION_ROOT, helper.VALIDATION_BIN, name)
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or info.st_mode & 0o022 or not os.access(candidate, os.X_OK)):
                        raise ValueError("unsafe prepared validation tool: " + name)
                    return str(candidate)
        except FileNotFoundError:
            pass
    return shutil.which(name, path=ENV["PATH"])


def tool_environment():
    """Give child tools qualified local scratch; never pass ambient temp paths."""
    helper = validation_policy()
    try:
        with open_validation(helper.VALIDATION_TMP):
            scratch = str(ROOT.joinpath(*helper.VALIDATION_ROOT, helper.VALIDATION_TMP))
    except (OSError, ValueError) as exc:
        raise ValueError("validation scratch unavailable; initialize or source session.sh") from exc
    return dict(ENV, TMPDIR=scratch, TEMP=scratch, TMP=scratch)


def run_parser(tool, options, data):
    try:
        executable = prepared_tool(tool)
        if executable is None:
            return f"{tool}: unavailable"
        environment = tool_environment()
        result = subprocess.run([executable, *options], input=data, capture_output=True,
                                env=environment, cwd=ROOT, timeout=TIMEOUT, check=False)
    except ValueError as exc:
        return f"{tool}: {exc}"
    except subprocess.TimeoutExpired:
        return f"{tool}: parser timed out"
    if result.returncode:
        # Source text and untrusted parser messages are not emitted.
        if tool == "shellcheck" and result.stdout:
            try:
                records = json.loads(result.stdout)
                if records:
                    records.sort(key=lambda r: (r["line"], r["column"], r["code"]))
                    details = "; ".join(f'SC{r["code"]} at {r["line"]}:{r["column"]}'
                                        for r in records[:5])
                    return "shellcheck: " + details + (f" (+{len(records)-5} more)" if len(records) > 5 else "")
            except (ValueError, KeyError, TypeError):
                pass
        if tool == "ruff" and result.stdout:
            try:
                records = json.loads(result.stdout)
                if records:
                    records.sort(key=lambda r: (r["location"]["row"], r["location"]["column"]))
                    details = []
                    for item in records[:5]:
                        code = item.get("code", "")
                        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][0-9]+|invalid-syntax", code):
                            code = "diagnostic"
                        location = item["location"]
                        details.append(f'{code} at {int(location["row"])}:{int(location["column"])}')
                    return "ruff: " + "; ".join(details) + (f" (+{len(records)-5} more)" if len(records) > 5 else "")
            except (ValueError, KeyError, TypeError, AttributeError):
                pass
        diagnostic = result.stderr + result.stdout
        line = re.search(rb"(?:line\s+|(?:^|:)\s*)([0-9]+)(?::|\b)", diagnostic)
        return f"{tool}: exit {result.returncode}" + (f", line {line[1].decode()}" if line else "")
    return None


def strict_constant(value):
    raise ValueError("non-JSON constant")


def parse_data(kind, data):
    try:
        if kind == "python":
            ast.parse(data, filename="<source>")
        elif kind == "json":
            json.loads(data, parse_constant=strict_constant)
        elif kind == "yaml":
            import yaml
            # Events only: no constructors, custom tags, alias expansion or source execution.
            for _ in yaml.parse(data, Loader=yaml.SafeLoader):
                pass
        elif kind == "toml":
            tomllib.loads(data.decode("utf-8"))
        elif kind == "xml":
            # Never expand DTDs or entities. These need operator review.
            if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", data, re.I):
                return "deferred:xml-dtd"
            ET.fromstring(data)
    except ImportError:
        return "yaml: parser unavailable"
    except Exception as exc:
        line = getattr(exc, "lineno", None)
        if line is None and getattr(exc, "position", None):
            line = exc.position[0]
        if line is None and getattr(exc, "problem_mark", None):
            line = exc.problem_mark.line + 1
        return type(exc).__name__ + (f", line {line}" if line else "")
    return None


def _check_template_placeholders(name, data):
    if not (name.startswith("d-i/debian/") and name.endswith(".tmpl")):
        return ()
    relative = name.removeprefix("d-i/debian/")
    if relative in TEMPLATE_FRAGMENT_ALLOWLIST:
        return ()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ("invalid UTF-8",)
    errors = []
    for prefix, pattern in TEMPLATE_PREFIX_PATTERNS:
        offset = 0
        while True:
            start = text.find(prefix, offset)
            if start < 0:
                break
            line_no = text.count("\n", 0, start) + 1
            close = text.find("__", start + 2)
            if close < 0:
                errors.append(f"malformed placeholder fragment at line {line_no}")
                break
            token_name = text[start + 2:close]
            if not pattern.fullmatch(token_name):
                errors.append(f"malformed placeholder fragment at line {line_no}")
            if len(errors) >= 5:
                return tuple(errors)
            offset = close + 2
    return tuple(errors)


def _is_waybar_css_template(name):
    return (name == WAYBAR_STYLE_COMMON
            or (name.startswith(WAYBAR_STYLE_PREFIX) and name.endswith(".css.tmpl")))


def _strip_css_comments_keep_lines(text):
    return CSS_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def _check_waybar_css_hover(name, data):
    if not _is_waybar_css_template(name):
        return ()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ("invalid UTF-8",)
    cleaned = _strip_css_comments_keep_lines(text)
    errors = []
    depth = 0
    header_start = 0
    i = 0
    length = len(cleaned)
    while i < length:
        ch = cleaned[i]
        if ch == "{":
            if depth == 0:
                header = cleaned[header_start:i]
                stripped = header.lstrip()
                if stripped and not stripped.startswith("@"):
                    no_not = CSS_NOT_RE.sub("", header)
                    found_mods = []
                    for match in WAYBAR_CUSTOM_HOVER_RE.finditer(no_not):
                        mod = match.group(1) or match.group(2)
                        if mod not in found_mods:
                            found_mods.append(mod)
                    if found_mods:
                        line_no = cleaned.count("\n", 0, header_start + (len(header) - len(stripped))) + 1
                        for mod in found_mods:
                            if not re.search(rf"\bbox:hover\s*>\s*#custom-{re.escape(mod)}\b", no_not):
                                errors.append(f"waybar hover selector missing box:hover > #custom-{mod} at line {line_no}")
                                if len(errors) >= 5:
                                    return tuple(errors)
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
            if depth == 0:
                header_start = i + 1
        elif ch == ";" and depth == 0:
            header_start = i + 1
        i += 1
    return tuple(errors)


def _check_waybar_battery_module(name, data):
    if name != WAYBAR_BATTERY_MODULE:
        return ()
    try:
        obj = json.loads(data, parse_constant=strict_constant)
    except Exception as exc:
        line = getattr(exc, "lineno", None)
        return (type(exc).__name__ + (f", line {line}" if line else ""),)
    battery = obj.get("custom/battery") if isinstance(obj, dict) else None
    if not isinstance(battery, dict) or battery.get("cursor") is not True:
        return ('waybar custom/battery must set "cursor": true',)
    return ()


def inspect(name, syntax_only=False, text_only=False, lint_level="error",
            text_fallback=False, python_lint=False):
    if excluded(name):
        return "excluded", ()
    try:
        path = safe_path(name)
        if path is None:
            return "non-regular", ()
        with open_source(name) as stream:
            first = stream.readline(512)
            kind = "text" if text_only else language(name, first)
            is_waybar_css = not text_only and _is_waybar_css_template(name)
            is_waybar_battery = not text_only and name == WAYBAR_BATTERY_MODULE
            is_debian_tmpl = name.startswith("d-i/debian/") and name.endswith(".tmpl")
            if kind is None and not (is_waybar_css or is_waybar_battery or is_debian_tmpl):
                if not text_fallback:
                    return "unsupported", ()
                kind = "text"
            data = first + stream.read(MAX_BYTES + 1 - len(first))
        if len(data) > MAX_BYTES:
            return kind or "template", ("source exceeds size limit",)
        if b"\0" in data:
            return kind or "template", ("NUL byte in source",)
        extra_errors = []
        if is_debian_tmpl:
            extra_errors.extend(_check_template_placeholders(name, data))
        if is_waybar_css:
            extra_errors.extend(_check_waybar_css_hover(name, data))
        if is_waybar_battery:
            extra_errors.extend(_check_waybar_battery_module(name, data))
        if kind is None:
            if is_waybar_css:
                return "waybar-css", tuple(extra_errors)
            if is_waybar_battery:
                return "waybar-module", tuple(extra_errors)
            if extra_errors:
                return "template-placeholders", tuple(extra_errors)
            if not text_fallback:
                return "unsupported", ()
            kind = "text"
        if kind == "text":
            # Explicit, language-independent text lint; never advertised as syntax.
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                return kind, ("invalid UTF-8",)
            errors = list(extra_errors)
            for number, line in enumerate(data.splitlines(), 1):
                if re.match(rb"^(?:<{7}|>{7})(?: |$)", line):
                    errors.append(f"possible merge conflict marker, line {number}")
                elif line.endswith((b" ", b"\t")):
                    errors.append(f"trailing whitespace, line {number}")
                if len(errors) >= 5:
                    break
            if data and not data.endswith(b"\n"):
                errors.append("missing final newline")
            return kind, tuple(errors)
        unresolved = name.endswith(".tmpl") and bool(TOKENS.search(data))
        if unresolved and kind not in {"bash", "posix"}:
            if extra_errors:
                return "template-placeholders", tuple(extra_errors)
            return "deferred:template", ()
        if kind in {"bash", "posix"}:
            checks = ([("bash", ["--noprofile", "--norc", "-n"])]
                      if kind == "bash" else [("dash", ["-n"]), ("busybox", ["sh", "-n"])])
            if not unresolved and not syntax_only:
                checks.append(("shellcheck", ["--norc", "--severity=" + lint_level,
                                               "--shell=" + ("bash" if kind == "bash" else "sh"), "--format=json", "-"]))
            errors = tuple(extra_errors) + tuple(error for tool, options in checks
                                                 if (error := run_parser(tool, options, data)))
            return "shell-template-syntax" if unresolved else kind, errors
        if kind == "lua":
            # The interpreter accepts a script shebang; loadstring accepts text chunks.
            if data.startswith(b"#!"):
                data = b"\n" + data.partition(b"\n")[2]
            error = run_parser("luajit", ["-E", "-e", LUA_PARSE], data)
        elif kind == "python" and python_lint:
            error = parse_data(kind, data)
            if error is None:
                error = run_parser("ruff", ["check", "--isolated", "--no-cache",
                                            "--output-format=json", "--select=F",
                                            "--stdin-filename=source.py", "-"], data)
        else:
            error = parse_data(kind, data)
        if error and error.startswith("deferred:"):
            if extra_errors:
                return "template-placeholders", tuple(extra_errors)
            return error, ()
        errors = tuple(extra_errors) + ((error,) if error else ())
        return kind, errors
    except (OSError, ValueError, UnicodeError) as exc:
        return "file-error", (type(exc).__name__,)


def visible(paths=None):
    """Use the same bounded Git-visible inventory and ignore rules as Git Work Task."""
    helper = policy_helper()  # Validate once before parallel source inspection.
    if paths is not None and not paths:
        return set()
    try:
        return set(helper.visible_paths(ROOT, tracked=paths is None, paths=paths or ()))
    except helper.Error as exc:
        raise ValueError("source inventory failed: " + str(exc)) from None


def explicit_paths(paths):
    if not paths or len(paths) > MAX_EXPLICIT:
        raise ValueError(f"provide 1–{MAX_EXPLICIT} explicit files")
    names = sorted(set(paths))
    for name in names:
        p = PurePosixPath(name)
        if p.is_absolute() or not p.parts or ".." in p.parts or ".git" in p.parts or str(p) != name:
            raise ValueError("use normalized repository-relative file paths")
    return names, visible(names)


class Reporter:
    """Bound model-visible diagnostics independently of file count."""
    def __init__(self):
        self.emitted = 0
        self.chars = 0
        self.omitted = 0

    def issue(self, label, name, message):
        line = f"{label} {json.dumps(name)}: {message}"
        if self.emitted >= MAX_DIAGNOSTICS or self.chars + len(line) + 1 > MAX_REPORT_CHARS:
            self.omitted += 1
            return
        print(line, file=sys.stderr)
        self.emitted += 1
        self.chars += len(line) + 1

    def finish(self):
        if self.omitted:
            print(f"Additional diagnostics omitted: {self.omitted}; narrow the scope.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--all", action="store_true", help="user/CI only: all tracked authored files")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--syntax-only", action="store_true", help="skip shell lint")
    modes.add_argument("--text-only", action="store_true", help="explicit files: UTF-8 and text lint, not syntax")
    parser.add_argument("--text-fallback", action="store_true", help="explicit files: text lint for unsupported types")
    parser.add_argument("--python-lint", action="store_true", help="explicit files: prepared Ruff Pyflakes checks")
    parser.add_argument("--lint-level", choices=("error", "warning", "info", "style"), default="error")
    parser.add_argument("--summary", action="store_true", help="opt in to coverage counts")
    parser.add_argument("paths", nargs="*", help="explicit affected files for optional local checks")
    args = parser.parse_args()
    if args.all == bool(args.paths):
        parser.error("provide specific paths or --all (user/CI only), not both")
    if args.all and (args.text_only or args.text_fallback or args.python_lint):
        parser.error("text lint and Python lint require explicit files")
    if args.text_only and args.text_fallback:
        parser.error("choose --text-only or --text-fallback")
    if args.python_lint and (args.syntax_only or args.text_only):
        parser.error("--python-lint requires normal source checks")
    if Path.cwd().resolve() != ROOT:
        parser.error("run from repository root")
    try:
        if args.all:
            names = sorted(visible())
            eligible = set(names)
        else:
            names, eligible = explicit_paths(args.paths)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: source selection failed ({type(exc).__name__})", file=sys.stderr)
        return 2

    def check(name):
        if name not in eligible:
            return "not-visible", ()
        return inspect(name, args.syntax_only, args.text_only, args.lint_level,
                       args.text_fallback, args.python_lint)

    counts, failed, skipped = Counter(), 0, 0
    report = Reporter()
    workers = min(4, os.cpu_count() or 1)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = iter(names)
        while batch := list(itertools.islice(pending, workers * 2)):
            for name, (kind, errors) in zip(batch, pool.map(check, batch)):
                counts[kind] += 1
                if errors:
                    failed += 1
                    for error in errors:
                        report.issue("FAIL", name, error)
                elif (kind in {"excluded", "non-regular", "unsupported", "not-visible"}
                      or kind.startswith("deferred:")):
                    skipped += 1
                    if not args.all:
                        report.issue("SKIP", name, kind)
    report.finish()
    if failed or (skipped and not args.all):
        print(f"SOURCE failed={failed} skipped={skipped} files={len(names)}", file=sys.stderr)
    if args.summary:
        print("SOURCE " + " ".join(f"{key}={counts[key]}" for key in sorted(counts))
              + f" files={len(names)} failed={failed} skipped={skipped}")
    # Whole-tree CI intentionally covers supported authored types only; explicit
    # paths must never silently claim a check that was not performed.
    return 1 if failed else 2 if skipped and not args.all else 0


if __name__ == "__main__":
    raise SystemExit(main())

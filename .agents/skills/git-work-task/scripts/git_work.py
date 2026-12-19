#!/usr/bin/env python3
"""Repository-policy Git checkpoints and bounded source inspection. Python 3.9+."""

import argparse
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import contextlib
import io
import threading
import stat


class Error(Exception):
    pass


POLICY_FILE = ".agents/skills/git-work-task/git-work-task.json"
LEGACY_POLICY_FILE = ".agents/git-work-task.json"
POLICY_CANDIDATES = (POLICY_FILE, LEGACY_POLICY_FILE)
MAX_POLICY = 64 * 1024
GENERIC_PRIVATE = frozenset({"git_ed25519", "git_ed25519.pub",
                             "id_git_ed25519", "id_ed25519", "id_rsa"})
GENERIC_PREFIXES = (".git", ".build")
REMOTE = WORK = BASE = WORK_REF = BASE_REF = UPSTREAM = BASE_UPSTREAM = None
POLICY = None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Error("duplicate workflow policy key")
        result[key] = value
    return result


def normalized(name):
    return (isinstance(name, str) and bool(name) and name != "." and
            not name.startswith("/") and not any(c in name for c in "\\\0\r\n\ufffd") and
            not any(0xD800 <= ord(c) <= 0xDFFF for c in name) and
            all(part not in ("", ".", "..", ".git") for part in name.split("/")))


def _read_policy_file(path):
    if path.resolve() != path:
        raise Error("workflow policy must be a contained regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Error("workflow policy is not a regular file")
        data = stream.read(MAX_POLICY + 1)
    return parse_policy(data)


def load_policy(repo, explicit=None, required=False):
    """Read bounded declarative policy; no executable configuration."""
    if explicit:
        return _read_policy_file(Path(explicit).absolute())
    found = []
    for rel in POLICY_CANDIDATES:
        candidate = repo / rel
        if candidate.exists() or candidate.is_symlink():
            found.append((rel, _read_policy_file(candidate)))
    if not found:
        if required or (repo.is_dir() and any(
                val(repo, "--literal-pathspecs", "ls-files", "--", rel)
                for rel in POLICY_CANDIDATES)):
            raise Error("missing repository workflow policy: " + POLICY_FILE)
        return None
    primary = found[0][1]
    for _, other in found[1:]:
        if other != primary:
            raise Error("conflicting workflow policy files: " + ", ".join(rel for rel, _ in found))
    return primary


def parse_policy(data):
    if len(data) > MAX_POLICY:
        raise Error("workflow policy exceeds size limit")
    try:
        p = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise Error("invalid workflow policy JSON") from None
    if not isinstance(p, dict) or set(p) != {"remote", "base", "development", "author", "protected"}:
        raise Error("workflow policy requires remote, base, development, author, protected")
    for key in ("remote", "base", "development"):
        value = p[key]
        if (not isinstance(value, str) or not value or len(value) > 200 or
                value.startswith("-") or any(c.isspace() for c in value) or
                git(None, "check-ref-format", "refs/heads/" + value,
                    allowed=(0, 1)).returncode):
            raise Error("invalid workflow ref: " + key)
    if "/" in p["remote"] or p["base"] == p["development"]:
        raise Error("invalid remote or identical workflow branches")
    author = p["author"]
    if not isinstance(author, dict) or set(author) != {"name", "email"}:
        raise Error("workflow policy requires author name and email")
    for value in author.values():
        if (not isinstance(value, str) or not value.strip() or len(value) > 256 or
                any(c in value for c in "\r\n\0<>")):
            raise Error("invalid workflow author default")
    protected = p["protected"]
    if not isinstance(protected, dict) or set(protected) != {"paths", "prefixes", "basenames"}:
        raise Error("invalid protected-path policy")
    for key, values in protected.items():
        if (not isinstance(values, list) or len(values) > 1024 or
                not all(normalized(v) and (key != "basenames" or "/" not in v)
                        and not any(c in v for c in "*?[") for v in values) or
                len(set(values)) != len(values)):
            raise Error("invalid protected-path entries: " + key)
    return p


def configure(repo, explicit=None, required=False):
    global POLICY, REMOTE, WORK, BASE, WORK_REF, BASE_REF, UPSTREAM, BASE_UPSTREAM
    POLICY = load_policy(repo, explicit, required)
    REMOTE = WORK = BASE = WORK_REF = BASE_REF = UPSTREAM = BASE_UPSTREAM = None
    if POLICY is not None:
        REMOTE, WORK, BASE = (POLICY[k] for k in ("remote", "development", "base"))
        WORK_REF, BASE_REF = ("refs/heads/" + name for name in (WORK, BASE))
        UPSTREAM, BASE_UPSTREAM = (f"refs/remotes/{REMOTE}/{name}" for name in (WORK, BASE))
    return POLICY


def ensure_local_identity(repo, policy):
    for key, default in (("user.name", policy["author"]["name"]),
                         ("user.email", policy["author"]["email"])):
        try:
            r = git(repo, "config", "--local", "--null", "--get-all", key, allowed=(0, 1))
            if r.returncode == 1 and r.stderr.strip():
                raise Error("local configuration read failed")
            values = r.stdout.split("\0")[:-1] if r.returncode == 0 else []
            if r.returncode == 0 and not values:
                raise Error("invalid local author configuration")
            if len(set(values)) > 1:
                raise Error("conflicting local author values")
            if not values or not values[0].strip():
                git(repo, "config", "--local", "--replace-all", key, default)
                if val(repo, "config", "--local", "--get-all", key) != default:
                    raise Error("local author configuration not retained")
        except Error:
            raise Error("cannot establish unambiguous local author field: " + key) from None
    # Inspect viability without disclosing identity or replacing effective
    # worktree/environment overrides.
    for key in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        try:
            git(repo, "var", key)
        except Error:
            raise Error("unusable effective Git identity: " + key) from None


ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat",
           GIT_OPTIONAL_LOCKS="0", GIT_MERGE_AUTOEDIT="no")
# Do not inherit overrides pointing Git at a different checkout or index.
for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS",
            "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_EXTERNAL_DIFF"):
    ENV.pop(key, None)


VALIDATION_ROOT = (".build", "validation")
VALIDATION_BIN = "bin"
VALIDATION_TMP = "tmp"


@contextlib.contextmanager
def validation_directory(repo, leaf, create=False):
    """Open qualified repo-local validation storage; never follow directory links."""
    if leaf not in (VALIDATION_BIN, VALIDATION_TMP):
        raise Error("invalid validation directory")
    directory = os.open(repo, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        device = os.fstat(directory).st_dev
        for component in (*VALIDATION_ROOT, leaf):
            if create:
                try:
                    os.mkdir(component, 0o700, dir_fd=directory)
                except FileExistsError:
                    pass
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_dev != device:
                raise Error("unsafe validation directory ownership, mode or filesystem")
        if leaf == VALIDATION_TMP and os.fstat(directory).st_mode & 0o077:
            raise Error("validation temporary directory must be private")
        yield directory
    finally:
        os.close(directory)


def require_ignored_validation(repo):
    """Qualify the common ignored-storage contract without creating directories."""
    if any(char in str(repo) for char in "\r\n"):
        raise Error("validation paths require a single-line repository path")
    if nul_records(repo, "--literal-pathspecs", "ls-files", "-z", "--", ".build"):
        raise Error("validation root contains tracked paths")
    for leaf in (VALIDATION_BIN, VALIDATION_TMP):
        relative = "/".join((*VALIDATION_ROOT, leaf)) + "/"
        if git(repo, "check-ignore", "--quiet", "--", relative, allowed=(0, 1)).returncode:
            raise Error("validation directory must be ignored: " + relative)


def prepare_environment(repo):
    """Provision only ignored validation directories, never install or run tools."""
    require_ignored_validation(repo)
    for leaf in (VALIDATION_BIN, VALIDATION_TMP):
        with validation_directory(repo, leaf, create=True):
            pass
    scratch = str(repo.joinpath(*VALIDATION_ROOT, VALIDATION_TMP))
    # Python can export to its own children but not its calling shell.
    ENV.update(TMPDIR=scratch, TEMP=scratch, TMP=scratch)
    return scratch


def redact(s):
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1[redacted]@", s)
    s = re.sub(r"(?i)(https?://[^\s'\"?]+)\?[^\s'\"]+", r"\1?[redacted]", s)
    s = re.sub(r"(?i)(authorization\s*[:=]\s*)(?:basic|bearer)\s+\S+",
               r"\1[redacted]", s)
    return s


def diagnostic(stderr, stdout, code):
    raw = stderr.strip() or stdout.strip() or f"git exit={code}"
    useful = [line for line in raw.splitlines() if not line.lstrip().startswith("hint:")]
    s = " ".join(redact(" ".join(useful) or raw).split()).removeprefix("error: ")
    return s[:1200] + (" ..." if len(s) > 1200 else "")


def argv(*args):
    return ["git", "--no-pager", "-c", "color.ui=false", *args]


def git(repo, *args, allowed=(0,)):
    timeout = 900 if any(arg in ("clone", "fetch", "push") for arg in args) else 120
    try:
        r = subprocess.run(argv(*args), cwd=repo, env=ENV, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Error("Git operation deadline expired; inspect state before retrying") from None
    if r.returncode not in allowed:
        raise Error(diagnostic(r.stderr, r.stdout, r.returncode))
    return r


def val(repo, *args, allowed=(0,)):
    return git(repo, *args, allowed=allowed).stdout.rstrip("\n")


def root(path):
    return Path(val(path, "rev-parse", "--show-toplevel")).resolve()


def head(repo):
    return val(repo, "rev-parse", "--verify", "--quiet", "HEAD", allowed=(0, 1))


def branch(repo):
    return val(repo, "symbolic-ref", "--quiet", "--short", "HEAD", allowed=(0, 1))


def guard_delegates(repo):
    """Do not disable hooks/filters to proceed with unqualified execution."""
    hooks = Path(val(repo, "rev-parse", "--git-path", "hooks"))
    if not hooks.is_absolute():
        hooks = repo / hooks
    active = ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit",
              "pre-push", "post-checkout", "post-merge", "reference-transaction",
              "post-index-change", "pre-auto-gc")
    if any(os.access(hooks / name, os.X_OK) for name in active):
        raise Error("executable Git hook requires operator qualification")
    monitor = val(repo, "config", "--get", "core.fsmonitor", allowed=(0, 1))
    if monitor and monitor.lower() not in ("true", "false"):
        raise Error("external Git fsmonitor requires operator qualification")
    guard_filters(repo)


def filter_drivers(repo):
    result = git(repo, "config", "--name-only", "--get-regexp",
                 r"^filter\..*\.(clean|smudge|process)$", allowed=(0, 1))
    if result.returncode == 1 and result.stderr.strip():
        raise Error("cannot inspect Git filter configuration")
    return {key[len("filter."):].rsplit(".", 1)[0] for key in result.stdout.splitlines()}


def guard_filters(repo, target=None):
    """Only enumerate paths when external filter drivers actually exist."""
    drivers = filter_drivers(repo)
    if not drivers:
        return
    if target:
        records = nul_records(repo, "ls-tree", "-r", "--name-only", "-z", target)
        source = ["--source=" + target]
    else:
        records = nul_records(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                              "--deduplicate")
        source = []
    if not records:
        return
    names = b"".join(os.fsencode(name) + b"\0" for name in records)
    if len(names) > 16 * 1024 * 1024:
        raise Error("cannot inspect complete filter scope")
    # --source is needed for transitions; older Git with no support refuses
    # rather than silently checking the wrong tree. No filter is executed.
    result = subprocess.run(argv("check-attr", *source, "-z", "--stdin", "filter"),
                            cwd=repo, env=ENV, input=names, capture_output=True, timeout=30)
    if result.returncode:
        raise Error("cannot qualify filters for selected checkout/tree")
    fields = result.stdout.split(b"\0")
    count = len(records)
    if (len(fields) != count * 3 + 1 or fields[-1] or
            any(os.fsdecode(fields[i * 3]) != path or fields[i * 3 + 1] != b"filter"
                for i, path in enumerate(records))):
        raise Error("incomplete Git filter inspection")
    if any(os.fsdecode(value) in drivers for value in fields[2:-1:3]):
        raise Error("active external Git filter requires operator qualification")


def require_remote(repo):
    if REMOTE not in val(repo, "remote").splitlines():
        raise Error(f"{REMOTE} remote not configured; cannot initialize/publish")


def exists(repo, ref):
    return git(repo, "show-ref", "--verify", "--quiet", ref, allowed=(0, 1)).returncode == 0


def revision(repo, ref):
    return val(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def require_work(repo):
    if branch(repo) != WORK:
        raise Error(f"{WORK} not checked out; run init")
    no_operation(repo)
    if not head(repo):
        raise Error(f"{WORK} has no commit; run init")


def no_operation(repo):
    states = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge",
              "rebase-apply", "sequencer", "BISECT_LOG")
    paths = val(repo, "rev-parse", *itertools.chain.from_iterable(
        ("--git-path", name) for name in states)).splitlines()
    if any((repo / p).exists() for p in paths):
        raise Error("Git operation in progress; resolve it explicitly")
    if val(repo, "ls-files", "--unmerged"):
        raise Error("unmerged index; resolve explicitly")


def clean(repo):
    no_operation(repo)
    if val(repo, "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
        raise Error("dirty worktree/index; synchronization stopped")


def detached_unreferenced(repo):
    return bool(not branch(repo) and head(repo) and not val(
        repo, "for-each-ref", "--contains=HEAD", "--count=1", "--format=%(refname)",
        "refs/heads", "refs/remotes", "refs/tags"))


def preserve_detached(repo):
    if detached_unreferenced(repo):
        raise Error("unreferenced detached HEAD; retain it on an explicit branch first")


def remote_refs(repo, *names):
    """An absent ref is recognized only after successful contact with the configured remote."""
    require_remote(repo)
    text = val(repo, "ls-remote", "--heads", "--", REMOTE, *names)
    refs = {}
    for line in text.splitlines():
        sha, sep, ref = line.partition("\t")
        if not sep or ref not in names or ref in refs or not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            raise Error("unexpected remote ref advertisement; cannot establish branch state")
        refs[ref] = sha
    return refs


def fetch_refs(repo, include_work, unshallow=False):
    opts = ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
            "--no-prune", "--refmap="]
    if unshallow:
        opts.append("--unshallow")
    specs = [f"+{BASE_REF}:{BASE_UPSTREAM}"]
    if include_work:
        specs.append(f"+{WORK_REF}:{UPSTREAM}")
    git(repo, *opts, "--", REMOTE, *specs)


def snapshot(repo):
    cached = revision(repo, UPSTREAM) if exists(repo, UPSTREAM) else None
    local = revision(repo, WORK_REF) if exists(repo, WORK_REF) else None
    refs = remote_refs(repo, WORK_REF, BASE_REF)
    if BASE_REF not in refs:
        raise Error(f"{REMOTE}/{BASE} absent; no changes made to local branches")
    present = WORK_REF in refs
    if present and cached and not (local and ancestor(repo, cached, local)):
        # A normal fetch can replace a unique tracking tip too. Retain it
        # before fetching, even if the advertisement changes during fetch.
        archive_cache(repo, "tracking", cached)
    fetch_refs(repo, present)
    # Use the fetched tips, not possibly older advertisement SHAs.
    return (revision(repo, UPSTREAM) if present else None,
            revision(repo, BASE_UPSTREAM), local, cached)


def shallow(repo):
    return val(repo, "rev-parse", "--is-shallow-repository") == "true"


def ancestor(repo, a, b):
    return git(repo, "merge-base", "--is-ancestor", a, b, allowed=(0, 1)).returncode == 0


def relation(repo, local, remote):
    if local == remote:
        return "equal"
    if ancestor(repo, local, remote):
        return "behind"
    if ancestor(repo, remote, local):
        return "ahead"
    return "diverged"


def switch(repo, start=None):
    if branch(repo) == WORK and start is None:
        return
    clean(repo)
    if not (start is not None and head(repo) == start):
        preserve_detached(repo)
    guard_filters(repo, start if start is not None else revision(repo, WORK_REF))
    opts = ["switch", "--quiet", "--no-guess", "--no-recurse-submodules",
            "--no-overwrite-ignore"]
    if start is not None:
        opts += ["--create", WORK, "--no-track", start]
    else:
        opts += ["--", WORK]
    git(repo, *opts)


def ff(repo, sha):
    clean(repo)
    guard_filters(repo, sha)
    git(repo, "-c", "submodule.recurse=false", "merge", "--quiet", "--ff-only",
        "--no-autostash", "--no-overwrite-ignore", sha)


def archive_cache(repo, kind, sha, move_work=False):
    """Retain a stale cache tip locally, never push it or discard its history."""
    stem = f"auto-recovery-{kind}-{sha}"
    for i in itertools.count():
        name = stem if i == 0 else f"{stem}-{i}"
        ref = f"refs/heads/{name}"
        if not exists(repo, ref):
            break
        if not move_work and revision(repo, ref) == sha:
            return
    if move_work:
        # A local work branch in another linked checkout is not our cache.
        records = val(repo, "worktree", "list", "--porcelain", "-z").split("\0\0")
        for record in records:
            fields = record.split("\0")
            if f"branch {WORK_REF}" in fields and (
                    not fields[0].startswith("worktree ") or
                    Path(fields[0][len("worktree "):]).resolve() != repo):
                raise Error("work is checked out in another worktree; cache recovery stopped")
        if revision(repo, WORK_REF) != sha:
            raise Error("local work changed during cache recovery")
        # Rename rather than delete/reset; retain its ref, config and reflog.
        git(repo, "branch", "--move", WORK, name)
    else:
        git(repo, "branch", "--no-track", name, sha)
    print(f"preserved {kind} {sha} as {name}", file=sys.stderr)


def align_cache(repo, target, base, local, cached):
    """Align a disposable clean checkout to a live target without losing refs.

    Unknown ancestry in a shallow cache is not a reason to block or to fetch
    deleted history. Retain such a tip and use the authoritative fetched target.
    """
    if branch(repo) != WORK or head(repo) != target:
        clean(repo)
    if cached and not any(ancestor(repo, cached, tip)
                          for tip in (target, base, local) if tip):
        archive_cache(repo, "tracking", cached)
    if local and not ancestor(repo, local, target):
        archive_cache(repo, "work", local, move_work=True)
        local = None
    if head(repo) != target and detached_unreferenced(repo):
        archive_cache(repo, "detached", head(repo))
    if local is None:
        switch(repo, target)
    else:
        switch(repo)
        if local != target:
            ff(repo, target)
    require_work(repo)
    if head(repo) != target:
        raise Error("cache alignment did not reach the fetched target")


def _read_tree_policy(repo, sha, rel):
    entries = nul_records(repo, "--literal-pathspecs", "ls-tree", "-z", sha, "--", rel)
    if not entries:
        return None
    if len(entries) != 1:
        raise Error("selected remote tree has ambiguous workflow policy")
    meta, sep, name = entries[0].partition("\t")
    fields = meta.split()
    if not sep or name != rel or len(fields) != 3 or fields[:2] not in (["100644", "blob"], ["100755", "blob"]):
        raise Error("selected workflow policy must be a regular blob")
    oid = fields[2]
    if int(val(repo, "cat-file", "-s", oid)) > MAX_POLICY:
        raise Error("selected workflow policy exceeds size limit")
    result = subprocess.run(argv("cat-file", "blob", oid), cwd=repo, env=ENV,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if result.returncode:
        raise Error("selected workflow policy could not be read")
    return parse_policy(result.stdout)


def require_tree_policy(repo, sha):
    found = []
    for rel in POLICY_CANDIDATES:
        parsed = _read_tree_policy(repo, sha, rel)
        if parsed is not None:
            found.append((rel, parsed))
    if not found:
        raise Error("selected remote tree lacks the trusted workflow policy")
    primary = found[0][1]
    for _, other in found[1:]:
        if other != primary:
            raise Error("selected remote tree has conflicting workflow policies")
    if primary != POLICY:
        raise Error("selected remote policy differs from trusted bootstrap; refresh bootstrap")


def sync(repo, initialize=False, recover_cache=False, explicit_policy=False):
    no_operation(repo)
    # Never switch away from dirty work, even if Git would permit carrying it.
    if branch(repo) != WORK:
        clean(repo)
    if branch(repo) == WORK and not head(repo):
        raise Error("unborn development branch; preserve any files and resolve explicitly")
    remote, base, local, cached = snapshot(repo)
    if explicit_policy:
        require_tree_policy(repo, remote or base)
    if remote is None:
        if not initialize:
            raise Error(f"{REMOTE}/{WORK} absent; run init")
        # A successfully confirmed deletion ends the remote development cycle.
        # Never resurrect old local-ahead/squashed history. Preserve it locally,
        # initialize from the current baseline, and replace the tracking ref
        # only after the new branch has been published and verified.
        clean(repo)
        align_cache(repo, base, base, local, cached)
        return push(repo, base, create=True)
    if recover_cache:
        # Explicit prepared-cache startup mode: remote work is authoritative even when
        # the cached local branch belongs to an older development cycle.
        # Retain clean local-only commits rather than publishing them blindly.
        align_cache(repo, remote, base, local, cached)
        if remote_refs(repo, WORK_REF).get(WORK_REF) != head(repo):
            raise Error(f"{REMOTE}/{WORK} changed during cache recovery; run init again")
        return head(repo)
    # Ordinary local initialization/pull preserves the existing development
    # workflow; a shallow boundary may hide a valid fast-forward or local lead.
    if shallow(repo) and ((local and relation(repo, local, remote) == "diverged")
                          or (head(repo) != remote and detached_unreferenced(repo))):
        fetch_refs(repo, True, unshallow=True)
        remote = revision(repo, UPSTREAM)
    if local is None:
        switch(repo, remote)
    else:
        state = relation(repo, local, remote)
        if state == "diverged":
            raise Error(f"local work diverged from {REMOTE}/{WORK}; retained; resolve explicitly")
        if state == "behind" and branch(repo) == WORK:
            clean(repo)
        switch(repo)
        if state == "behind":
            ff(repo, remote)
    require_work(repo)
    if initialize:
        # Publish genuine local-ahead commits in ordinary development mode.
        # Never reset local work or force a remote update.
        if head(repo) != remote:
            push(repo, head(repo))
        elif remote_refs(repo, WORK_REF).get(WORK_REF) != head(repo):
            raise Error(f"{REMOTE}/{WORK} changed during init; run init again")
    # Ordinary pull never publishes local-ahead commits.
    return head(repo)


def check_clone_template():
    """Reject active template/global hook routes before Git creates refs."""
    template = (ENV.get("GIT_TEMPLATE_DIR") or
                val(None, "config", "--path", "--get", "init.templateDir", allowed=(0, 1)))
    hooks_path = val(None, "config", "--path", "--get", "core.hooksPath", allowed=(0, 1))
    # Unqualified custom hook locations can't be inferred safe before clone.
    if hooks_path or template:
        if hooks_path:
            path = Path(hooks_path)
            if not path.is_absolute():
                raise Error("relative Git hooksPath requires operator-prepared checkout")
            if path.is_dir() and any(
                    not item.name.endswith(".sample") and os.access(item, os.X_OK)
                    for item in path.iterdir() if item.is_file()):
                raise Error("active clone hooks require operator-prepared checkout")
        if template:
            path = Path(template) / "hooks"
            if path.is_dir() and any(
                    not item.name.endswith(".sample") and os.access(item, os.X_OK)
                    for item in path.iterdir() if item.is_file()):
                raise Error("active Git template hooks require operator-prepared checkout")


def initialize(path, args):
    repo = None
    if path.is_dir():
        try:
            repo = root(path)
        except Error:
            if (path / ".git").exists():
                raise
    if repo is not None:
        configure(repo, args.policy, required=True)
        if args.url and (path != repo or val(repo, "remote", "get-url", REMOTE) != args.url):
            raise Error("existing checkout/remote differs; not changed")
        if args.depth is not None:
            raise Error("--depth is for new clones only")
    else:
        if not args.url or not args.policy:
            raise Error("not a checkout; supply --url, -C destination and --policy")
        configure(path, args.policy, required=True)
        if filter_drivers(None):
            raise Error("fresh clone with external filter drivers requires operator-prepared checkout")
        if path.exists() and (not path.is_dir() or any(path.iterdir())):
            raise Error("clone destination must be absent or empty")
        path.parent.mkdir(parents=True, exist_ok=True)
        # Delay checkout until the new repository's actual delegates are
        # inspectable; this is a fresh empty clone, not a reset of existing work.
        check_clone_template()
        opts = ["clone", "--quiet", "--no-local", "--no-tags", "--no-recurse-submodules", "--no-checkout",
                "--origin", REMOTE, "--single-branch", "--branch", BASE]
        if args.depth is not None:
            opts += ["--depth", str(args.depth)]
        git(None, *opts, "--", args.url, str(path))
        repo = root(path)
        guard_delegates(repo)
        if any(member.name != ".git" for member in repo.iterdir()):
            raise Error("fresh clone destination changed; no checkout")
        guard_filters(repo, head(repo))
        git(repo, "checkout", "--quiet", "--no-recurse-submodules", "HEAD", "--", ".")
        if load_policy(repo, required=True) != POLICY:
            raise Error("cloned workflow policy differs from explicit policy")
    guard_delegates(repo)
    prepare_environment(repo)
    ensure_local_identity(repo, POLICY)
    sync(repo, initialize=True, recover_cache=args.recover_cache,
         explicit_policy=bool(args.policy))
    prepare_environment(repo)
    return repo


def q(s):
    # Escape control characters without quoting ordinary names.
    return "".join(c if c.isprintable() or c in "\t" else f"\\x{ord(c):02x}" for c in s)


def output(lines, args):
    """Display one bounded page; return no fabricated counts."""
    used = 0
    shown = 0
    clipped = False
    it = itertools.islice(lines, args.offset, None)
    for raw in it:
        line = q(raw.rstrip("\r\n"))
        room = args.chars - used - 1
        if shown >= args.limit or room <= 0 or (shown and len(line) > room):
            print(f"... more; --offset {args.offset + shown}")
            break
        if len(line) > room:
            line = line[:max(0, room - 3)] + "..."
            clipped = True
        print(line)
        shown += 1
        used += len(line) + 1
    if clipped:
        print("... line clipped; increase --chars or narrow scope")
    if not shown:
        print("(none)")


def bounded_lines(stream, max_chars):
    """Read one bounded prefix per logical line, discarding oversized tails."""
    while True:
        line = stream.readline(max_chars + 1)
        if not line:
            return
        if not line.endswith("\n") and len(line) > max_chars:
            while True:
                tail = stream.readline(65536)
                if not tail or tail.endswith("\n"):
                    break
        yield line


@contextlib.contextmanager
def stream_deadline(proc):
    """One-shot deadline for bounded local Git evidence, without polling."""
    expired = threading.Event()

    def cancel():
        expired.set()
        proc.kill()

    timer = threading.Timer(120, cancel)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        timer.join()
        if expired.is_set():
            raise Error("Git streaming deadline expired; narrow the source scope")


def page(repo, args, *cmd, allowed=(0,), no_match=None):
    # Drain pipes with bounded previews; no temp files or host scratch fallback.
    with subprocess.Popen(argv(*cmd), cwd=repo, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          encoding="utf-8", errors="replace") as proc, stream_deadline(proc):
        errors = []

        def drain_errors():
            for chunk in iter(lambda: proc.stderr.read(4096), ""):
                if not errors:
                    errors.append(chunk)

        worker = threading.Thread(target=drain_errors, daemon=True)
        worker.start()
        preview = io.StringIO()
        try:
            with contextlib.redirect_stdout(preview):
                output(bounded_lines(proc.stdout, args.chars), args)
            for _ in iter(lambda: proc.stdout.read(65536), ""):
                pass
            code = proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            worker.join()
        err = errors[0] if errors else ""
        if code not in allowed:
            raise Error(diagnostic(err, preview.getvalue(), code))
        if no_match is not None and code == no_match:
            print("(none)")
        else:
            print(preview.getvalue(), end="")
        if code and no_match is None and err.strip():
            print(diagnostic(err, "", code), file=sys.stderr)
        return code if no_match is None else 0


def changes(repo):
    return val(repo, "status", "--porcelain=v1", "--untracked-files=normal",
               "--ignore-submodules=none").splitlines()


def nul_records(repo, *cmd):
    """Bound Git metadata, retain NUL boundaries and fail on incomplete evidence."""
    limit = 16 * 1024 * 1024
    with subprocess.Popen(argv(*cmd), cwd=repo, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc, stream_deadline(proc):
        errors = []
        def drain():
            for chunk in iter(lambda: proc.stderr.read(4096), b""):
                if not errors:
                    errors.append(chunk)
        worker = threading.Thread(target=drain)
        worker.start()
        total, pending, result = 0, b"", []
        try:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise Error("Git path evidence exceeds limit; narrow scope")
                records = (pending + chunk).split(b"\0")
                pending = records.pop()
                result.extend(os.fsdecode(record) for record in records)
                if len(result) > 250000:
                    raise Error("too many Git path records; narrow scope")
            code = proc.wait()
            if code:
                raise Error(diagnostic(errors[0].decode("utf-8", "replace") if errors else "",
                                       "", code))
            if pending:
                raise Error("incomplete Git NUL path record")
            return result
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            worker.join()


def visible_paths(repo, tracked=False, paths=()):
    opts = ["--literal-pathspecs", "ls-files", "-z", "--cached", "--deduplicate"]
    if not tracked:
        opts += ["--others", "--exclude-standard"]
    return sorted(set(nul_records(repo, *opts, *scope(paths))) - {""})


def changed_paths(repo):
    """Both rename endpoints, staged/unstaged changes and nonignored untracked."""
    # Also called directly by read-only owner-map helpers; git status can
    # invoke configured fsmonitor/filter delegates, even without staging.
    guard_delegates(repo)
    entries = iter(nul_records(repo, "status", "--porcelain=v1", "-z", "--renames", "--untracked-files=all",
                               "--ignore-submodules=none"))
    paths = set()
    for entry in entries:
        if not entry:
            continue
        if len(entry) < 4 or entry[2] != " ":
            raise Error("unrecognized Git status record")
        paths.add(entry[3:])
        if "R" in entry[:2] or "C" in entry[:2]:
            previous = next(entries, "")
            if not previous:
                raise Error("incomplete Git rename/copy record")
            paths.add(previous)
    return sorted(paths)


MAX_SEARCH_PATHSPEC_BYTES = 96 * 1024


def authored_paths(repo, paths):
    """Filter Git-visible candidates before any source-content access."""
    selected = []
    for name in paths:
        if protected_path(name) or ".git" in Path(name).parts:
            continue
        path = repo / name
        try:
            if path.resolve() == path and stat.S_ISREG(path.lstat().st_mode):
                selected.append(name)
        except (OSError, RuntimeError):
            continue
    return selected


def search_paths(repo, paths):
    names = authored_paths(repo, paths)
    if sum(len(os.fsencode(name)) + 1 for name in names) > MAX_SEARCH_PATHSPEC_BYTES:
        raise Error("search scope too broad; narrow the owner path")
    return names


def search(repo, args, candidates):
    """Single Git grep backend for direct and domain-selected candidates."""
    names = search_paths(repo, candidates)
    if not names:
        print("(none)")
        return 0
    opts = ["--literal-pathspecs", "grep", "--no-color", "--no-textconv",
            "--no-recurse-submodules", "-I", "--untracked", "--exclude-standard",
            "-n" if (args.lines or args.context) and not args.names else "-l",
            "-F" if args.fixed else "-E"]
    if args.ignore_case:
        opts.append("-i")
    if args.context and not args.names:
        opts += ["-C", str(args.context)]
    return page(repo, args, *opts, "-e", args.pattern, "--", *names,
                allowed=(0, 1), no_match=1)


def protected_path(path):
    if not normalized(path):
        return True
    data = POLICY["protected"] if POLICY else {"paths": (), "prefixes": (), "basenames": ()}
    if path.split("/")[-1] in GENERIC_PRIVATE or path.split("/")[-1] in data["basenames"]:
        return True
    return path in data["paths"] or any(
        path == prefix or path.startswith(prefix + "/")
        for prefix in (*GENERIC_PREFIXES, *data["prefixes"]))


def guard_paths(paths):
    for path in paths:
        if protected_path(path):
            raise Error("generated/private path excluded from agent publication: " + q(path))


def status(repo, args, label=""):
    name = branch(repo) or "DETACHED"
    sha = head(repo) or "unborn"
    lines = changes(repo)
    ab = ""
    if POLICY and name == WORK and sha != "unborn" and exists(repo, UPSTREAM):
        counts = val(repo, "rev-list", "--left-right", "--count", f"HEAD...{UPSTREAM}").split()
        if len(counts) == 2:
            ab = f" +{counts[0]}/-{counts[1]}" + (" cached/shallow" if shallow(repo) else " cached")
    print(f"{label}{name} {sha} dirty={len(lines)}{ab}")
    if getattr(args, "list", False) and lines:
        output(iter(lines), args)


def literal_paths(names):
    result = []
    for name in names:
        name = name.rstrip("/")
        if not normalized(name):
            raise Error("use normalized repository-relative paths")
        result.append(name)
    return list(dict.fromkeys(result))


def scope(names):
    return ["--", *literal_paths(names)]


def commit_paths(repo, args):
    names = list(args.paths)
    if args.paths_from:
        names += Path(args.paths_from).read_text(encoding="utf-8").splitlines()
    names = literal_paths(names)
    if not names or not args.message or not args.message.strip():
        raise Error("provide a message and explicit file paths")
    # Resolve index and HEAD paths literally, including already-staged deletions.
    indexed = set(val(repo, "--literal-pathspecs", "ls-files", "-z", "--", *names).split("\0")) - {""}
    previous = head(repo)
    committed = (set(val(repo, "--literal-pathspecs", "ls-tree", "-r", "--name-only", "-z",
                         previous, "--", *names).split("\0")) - {""}) if previous else set()
    if (indexed | committed) - set(names):
        raise Error("a selected path expands to a directory; enumerate its files")
    new = []
    for name in names:
        p = repo / name
        if p.is_dir() and not p.is_symlink():
            raise Error("commit explicit files, not directories")
        if p.exists() or p.is_symlink():
            if name not in indexed:
                new.append(name)
        elif name not in indexed and name not in committed:
            raise Error(f"path absent from worktree, index and HEAD: {q(name)}")
    return names, new


def guard_mutation(repo, names):
    """Preflight both commit modes before staging, including gitlinks/filters."""
    if not names:
        return
    guard_paths(names)
    if sum(len(os.fsencode(name)) + 1 for name in names) > MAX_SEARCH_PATHSPEC_BYTES:
        raise Error("mutation scope too broad; select explicit files")
    indexed = val(repo, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", *names)
    if any(record.startswith("160000 ") for record in indexed.split("\0")):
        raise Error("gitlink change; handle submodule separately")
    prior = val(repo, "--literal-pathspecs", "ls-tree", "-r", "-z", head(repo), "--", *names)
    if any(record.startswith("160000 ") for record in prior.split("\0")):
        raise Error("gitlink change; handle submodule separately")
    checked = set()
    for name in names:
        path = repo / name
        if path.resolve() != path:
            raise Error("linked mutation path: " + q(name))
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise Error("nonregular mutation path: " + q(name))
        except FileNotFoundError:
            pass  # New paths and deletions still require parent containment.
        for parent in path.parents:
            if parent == repo or parent in checked:
                break
            if (parent / ".git").exists() or (parent / ".git").is_symlink():
                raise Error("nested checkout mutation refused: " + q(name))
            checked.add(parent)
    attrs = nul_records(repo, "--literal-pathspecs", "check-attr", "-z", "filter", "--", *names)
    if (len(attrs) != 3 * len(names) or attrs[0::3] != list(names)
            or any(attr != "filter" for attr in attrs[1::3])):
        raise Error("incomplete Git filter inspection")
    if any(value not in ("unspecified", "unset") for value in attrs[2::3]):
        raise Error("configured filter needs operator qualification; mutation refused")


def commit_selected(repo, args):
    require_work(repo)
    paths, new = commit_paths(repo, args)
    # Scope authorization includes both endpoints of any selected rename/copy.
    entries = iter(nul_records(repo, "status", "--porcelain=v1", "-z", "--renames", "--untracked-files=all",
                               "--ignore-submodules=none"))
    for entry in entries:
        if entry and ("R" in entry[:2] or "C" in entry[:2]):
            other = next(entries, "")
            if not other:
                raise Error("incomplete Git rename/copy record")
            if entry[3:] in paths or other in paths:
                guard_paths([entry[3:], other])
    guard_mutation(repo, paths)
    before = head(repo)
    # --only commits selected whole files; stage only new entries first.
    if new:
        git(repo, "--literal-pathspecs", "add", "--", *new)
    try:
        git(repo, "--literal-pathspecs", "commit", "--quiet", "--only", "-m",
            args.message, "--", *paths)
    except Error as e:
        raise Error(f"commit failed; newly added paths may remain staged: {e}") from e
    sha = head(repo)
    if branch(repo) != WORK or val(repo, "rev-list", "--parents", "-n", "1", sha).split() != [sha, before]:
        raise Error(f"committed {sha}; unexpected branch/parent (inspect hooks); not pushed")
    changed = set(val(repo, "diff-tree", "--root", "--no-commit-id", "--no-renames",
                      "--name-only", "-r", "-z", sha).split("\0")) - {""}
    if not changed <= set(paths):
        raise Error(f"committed work {sha}; unexpected paths in commit (inspect hooks); not pushed")
    return sha


def commit_all(repo, message=None):
    """Checkpoint the entire Git-visible working tree, not a file manifest."""
    require_work(repo)
    if message is not None and not message.strip():
        raise Error("empty commit message")
    before = head(repo)
    pending = changed_paths(repo)
    guard_mutation(repo, pending)
    # Submodule contents cannot be saved by a superproject commit. Do not
    # silently checkpoint just their pointers, or stage embedded repositories.
    for line in val(repo, "status", "--porcelain=v2", "--untracked-files=no",
                    "--ignore-submodules=none").splitlines():
        fields = line.split(" ", 3)
        if len(fields) >= 3 and fields[0] in ("1", "2", "u"):
            sub = fields[2]
            if sub.startswith("S") and sub[2:] != "..":
                raise Error("dirty submodule; checkpoint its repository separately")
    git(repo, "add", "--all", "--", ".")
    staged_paths = val(repo, "diff", "--cached", "--name-only", "--no-renames",
                       "--no-ext-diff", "--no-textconv", "-z").split("\0")
    guard_paths(path for path in staged_paths if path)
    staged = git(repo, "diff", "--cached", "--quiet", "--exit-code",
                 "--ignore-submodules=none", "--no-ext-diff", allowed=(0, 1))
    if staged.returncode == 0:
        if changes(repo):
            raise Error("changes remain after staging; inspect status -l")
        return before, False
    raw = val(repo, "diff", "--cached", "--raw", "--no-renames", "-z",
              "--ignore-submodules=none", "--no-ext-diff").split("\0")
    for entry in raw[::2]:
        if entry.startswith(":") and "160000" in entry[1:].split(" ", 2)[:2]:
            raise Error("staged gitlink change; handle submodule/embedded repository explicitly; not pushed")
    # No --only: include existing staged changes, deletions, renames and all
    # nonignored new files. Git hooks and commit policy remain enabled.
    try:
        git(repo, "commit", "--quiet", "-m", message or "Checkpoint work")
    except Error as e:
        raise Error(f"commit failed; changes retained (may be staged): {e}") from e
    sha = head(repo)
    if branch(repo) != WORK or val(repo, "rev-list", "--parents", "-n", "1", sha).split() != [sha, before]:
        raise Error(f"committed {sha}; unexpected branch/parent (inspect hooks); not pushed")
    if changes(repo):
        raise Error(f"local commit {sha}; changes remain after commit; inspect status -l; not pushed")
    return sha, True


def commit(repo, args):
    require_work(repo)
    if args.paths or args.paths_from:
        return commit_selected(repo, args), True
    return commit_all(repo, args.message)


def guard_outgoing(repo, against, sha):
    if not ancestor(repo, against, sha):
        raise Error("remote history is not a confirmed ancestor; fetch/reconcile explicitly")
    commits = val(repo, "rev-list", "--max-count=4097", f"{against}..{sha}").splitlines()
    if len(commits) > 4096:
        raise Error("outgoing history too large to inspect safely")
    if not commits:
        return
    # Compare every outgoing commit to each parent, not only endpoint trees.
    with subprocess.Popen(argv("diff-tree", "--stdin", "--root", "-m", "-r",
                               "--no-commit-id", "--no-renames", "--raw", "-z"),
                          cwd=repo, env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc, stream_deadline(proc):
        feed_error = []

        def feed():
            try:
                with proc.stdin:
                    proc.stdin.write(("\n".join(commits) + "\n").encode("ascii"))
            except OSError:
                feed_error.append(True)
        writer = threading.Thread(target=feed)
        writer.start()
        try:
            data = proc.stdout.read(16 * 1024 * 1024 + 1)
            if len(data) > 16 * 1024 * 1024:
                raise Error("outgoing history evidence exceeds inspection limit")
            code = proc.wait()
            writer.join()
            if code or feed_error:
                raise Error("cannot inspect complete outgoing history")
            if data and not data.endswith(b"\0"):
                raise Error("incomplete outgoing history records")
            entries = data.split(b"\0")[:-1]
            if len(entries) % 2:
                raise Error("unexpected outgoing history records")
            for meta, path in zip(entries[::2], entries[1::2]):
                if not meta.startswith(b":"):
                    raise Error("unexpected outgoing change metadata")
                if b"160000" in meta[1:].split(b" ", 2)[:2]:
                    raise Error("outgoing gitlink change; publication refused")
                guard_paths([os.fsdecode(path)])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            writer.join()


def push(repo, sha=None, create=False):
    require_work(repo)
    require_remote(repo)
    sha = sha or head(repo)
    if head(repo) != sha:
        raise Error("HEAD changed; refusing to publish a different commit")
    if len(val(repo, "remote", "get-url", "--push", "--all", REMOTE).splitlines()) != 1:
        raise Error(f"{REMOTE} has multiple push URLs; publication is ambiguous")
    refs = remote_refs(repo, WORK_REF, BASE_REF) if create else remote_refs(repo, WORK_REF)
    actual = refs.get(WORK_REF)
    if create:
        if actual is not None and actual != sha:
            raise Error(f"{REMOTE}/{WORK} appeared during init; local work retained; run init again")
        if actual is None and (refs.get(BASE_REF) != sha or revision(repo, BASE_UPSTREAM) != sha):
            raise Error(f"{REMOTE}/{BASE} changed during init; local work retained; run init again")
    elif actual is None:
        raise Error(f"{REMOTE}/{WORK} absent; run init")
    sent = actual != sha
    cached = revision(repo, UPSTREAM) if exists(repo, UPSTREAM) else None
    if cached and not ancestor(repo, cached, sha):
        archive_cache(repo, "tracking", cached)
    if sent:
        # Never publish a generated/private change from an agent checkpoint,
        # including a locally committed change left by a failed prior publish.
        against = actual or revision(repo, BASE_UPSTREAM)
        guard_outgoing(repo, against, sha)
        # Only the pinned commit and only refs/heads/work. Never mirror or force.
        git(repo, "-c", f"remote.{REMOTE}.mirror=false", "push", "--quiet",
            "--no-force", "--no-follow-tags", "--recurse-submodules=no", "--", REMOTE,
            f"{sha}:{WORK_REF}")
    # Skip a redundant push if a live check already established alignment.
    # Otherwise verify at the authoritative fetch endpoint after publication.
    try:
        if sent:
            actual = remote_refs(repo, WORK_REF).get(WORK_REF)
        if actual != sha:
            raise Error(f"{REMOTE}/{WORK} now {actual or 'absent'}; run init")
        # Narrow/single-branch clones may not update the tracking ref on push.
        old = revision(repo, UPSTREAM) if exists(repo, UPSTREAM) else "0" * len(sha)
        if old != sha:
            if old != cached and old != "0" * len(sha) and not ancestor(repo, old, sha):
                archive_cache(repo, "tracking", old)
            git(repo, "update-ref", UPSTREAM, sha, old)
        if head(repo) != sha or branch(repo) != WORK:
            raise Error("local HEAD changed after push; run init")
    except (Error, OSError) as e:
        raise Error(f"work {sha}; verification failed: {e}") from e
    return sha


def publication(repo, args):
    require_work(repo)
    sha, created = commit(repo, args)
    try:
        push(repo, sha)
    except (Error, OSError) as e:
        raise Error(f"local {'commit' if created else 'HEAD'} {sha}; publication failed: {e}") from e
    publication_result(repo, sha, require_clean=not (args.paths or args.paths_from))


def publication_result(repo, sha, require_clean=False):
    # A verified remote SHA says nothing about unpublished worktree changes.
    # Count remaining status entries in the same response, not a second call.
    try:
        remaining = len(changes(repo))
        if head(repo) != sha or branch(repo) != WORK:
            raise Error("local HEAD changed; inspect status and run init")
    except (Error, OSError) as e:
        raise Error(f"remote verified {sha}; local verification failed: {e}") from e
    if require_clean and remaining:
        raise Error(f"remote verified {sha}; dirty={remaining}; new changes remain; publish again after review")
    print(f"published {sha} dirty={remaining}")


def patch_paths(repo, data, reverse=False):
    # Git apply --numstat reports a destination (or deleted source), not
    # both rename/copy endpoints. Reverse statistics expose the other path
    # without interpreting quoted Git headers or applying anything.
    opts = ["apply", "--numstat", "-z"]
    if reverse:
        opts.append("--reverse")
    parsed = subprocess.run(argv(*opts, "-"), cwd=repo, env=ENV, input=data,
                            capture_output=True, timeout=30)
    if parsed.returncode or not parsed.stdout.endswith(b"\0"):
        raise Error("cannot inspect complete patch paths")
    entries = iter(parsed.stdout[:-1].split(b"\0"))
    names = []
    for record in entries:
        fields = record.split(b"\t", 2)
        if len(fields) != 3 or not all(re.fullmatch(rb"(?:[0-9]+|-)", f) for f in fields[:2]):
            raise Error("unrecognized patch path record")
        paths = [fields[2]] if fields[2] else [next(entries, b""), next(entries, b"")]
        if not all(paths):
            raise Error("incomplete patch pathname")
        names.extend(os.fsdecode(path) for path in paths)
    return names


def apply(repo, args):
    require_work(repo)
    if args.patch == "-":
        data = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
    else:
        with Path(args.patch).open("rb") as stream:
            data = stream.read(8 * 1024 * 1024 + 1)
    opts = ["apply", "--whitespace=warn"]
    if args.index:
        opts.append("--index")
    if len(data) > 8 * 1024 * 1024:
        raise Error("patch exceeds source-edit size limit")
    if re.search(rb"(?m)^(?:(?:old mode|new mode|new file mode|deleted file mode) |index [^\r\n]+ )0*(?:120000|160000)\r?$", data):
        raise Error("nonregular patch")
    names = list(dict.fromkeys(patch_paths(repo, data) + patch_paths(repo, data, reverse=True)))
    if not names:
        raise Error("empty patch")
    guard_mutation(repo, names)
    # Tracked paths remain eligible even if a later ignore rule matches them.
    ignored = git(repo, "check-ignore", "--", *names, allowed=(0, 1))
    if ignored.returncode == 0:
        raise Error("patch touches ignored path")
    r = subprocess.run(argv(*opts, "-"), cwd=repo, env=ENV, input=data,
                       capture_output=True, timeout=30)
    if r.returncode:
        raise Error(diagnostic(r.stderr.decode("utf-8", "replace"),
                               r.stdout.decode("utf-8", "replace"), r.returncode))
    print("applied")


def diff_ref(repo, value):
    if ".." not in value:
        return revision(repo, value)
    sep = "..." if "..." in value else ".."
    left, right = value.split(sep, 1)
    if not left or not right:
        raise Error("provide both range endpoints")
    return revision(repo, left) + sep + revision(repo, right)


def diff(repo, args):
    opts = ["--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
            "--ignore-submodules=all"]
    if args.staged:
        opts.append("--cached")
    if args.base:
        opts.append(diff_ref(repo, BASE_UPSTREAM + "...HEAD"))
    elif args.ref:
        opts.append(diff_ref(repo, args.ref))
    elif not args.staged:
        opts.append(revision(repo, "HEAD"))
    if not POLICY and not args.paths:
        raise Error("without workflow policy, specify source paths")
    names = nul_records(repo, *opts, "--name-only", "-z", *scope(args.paths))
    names = [name for name in names if name and not protected_path(name)]
    if not names:
        print("(none)")
        return 0
    if sum(len(os.fsencode(name)) + 1 for name in names) > MAX_SEARCH_PATHSPEC_BYTES:
        raise Error("diff scope too broad; narrow the owner path")
    if args.stat or (not args.paths and not (args.patch or args.names)):
        opts.append("--stat")
    elif args.names:
        opts.append("--name-status")
    else:
        opts.append(f"--unified={args.context}")
    return page(repo, args, *opts, *scope(names), allowed=(0,))


def whitespace(repo, args):
    """Quiet Git diff lint for explicit tracked/staged files only."""
    paths = literal_paths(args.paths)
    if len(paths) > 128:
        raise Error("check accepts at most 128 explicit files")
    if any(protected_path(path) for path in paths):
        raise Error("check refuses private/generated paths")
    tracked = set(visible_paths(repo, tracked=True, paths=paths))
    missing = [path for path in paths if path not in tracked]
    if missing:
        with contextlib.redirect_stdout(sys.stderr):
            output((f"SKIP {path}: not tracked/staged; use source text lint" for path in missing), args)
        return 2
    # Do not let an attributed clean filter execute as a side effect of linting.
    attrs = val(repo, "check-attr", "-z", "filter", "--", *paths).split("\0")
    if not attrs or attrs[-1] != "" or len(attrs[:-1]) != 3 * len(paths):
        raise Error("incomplete Git filter attribute query")
    filtered = []
    for path, attribute, value in zip(attrs[0::3], attrs[1::3], attrs[2::3]):
        if path not in tracked or attribute != "filter":
            raise Error("unexpected Git filter attribute response")
        if value not in ("unspecified", "unset"):
            filtered.append(path)
    if filtered:
        with contextlib.redirect_stdout(sys.stderr):
            output((f"SKIP {path}: Git filter configured; use source text lint" for path in filtered), args)
        return 2
    try:
        result = subprocess.run(
            argv("--literal-pathspecs", "diff", "--check", "--no-ext-diff",
                 "--no-textconv", "--no-color", "--ignore-submodules=all",
                 revision(repo, "HEAD"), "--", *paths),
            cwd=repo, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
    except subprocess.TimeoutExpired:
        raise Error("Git whitespace check timed out") from None
    if not result.returncode:
        return 0
    # Git emits offending source lines too; expose only path and line location.
    diagnostics = []
    for line in result.stdout.splitlines():
        if line.startswith("+"):
            continue
        match = re.fullmatch(r"(.+):([0-9]+): .+", line)
        if match and match[1] in paths:
            diagnostics.append(f"FAIL {match[1]}:{match[2]}: whitespace/conflict marker")
    if diagnostics:
        with contextlib.redirect_stdout(sys.stderr):
            output(diagnostics, args)
    print(f"Git diff --check exit={result.returncode} findings={len(diagnostics)}", file=sys.stderr)
    return 1


@contextlib.contextmanager
def open_authored(repo, name):
    if protected_path(name):
        raise Error("protected or invalid source path")
    directory = os.open(repo, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parts = name.split("/")
        for component in parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise Error("expected regular source file")
            yield stream
    finally:
        os.close(directory)


def read_file(repo, args):
    name = literal_paths([args.path])[0]
    if protected_path(name) or name not in visible_paths(repo, paths=[name]):
        raise Error("expected a regular authored file inside the checkout")
    if args.end is not None and args.end < args.start:
        raise Error("END precedes START")
    with open_authored(repo, name) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Error("expected a regular authored file")
        lines = itertools.islice(bounded_lines(f, args.chars), args.start - 1, args.end)
        output((f"{i}:{s.rstrip(chr(10))}" for i, s in enumerate(lines, args.start)), args)


def positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def nonnegative(value):
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return n


def char_budget(value):
    n = positive(value)
    if n < 128:
        raise argparse.ArgumentTypeError("minimum 128 characters")
    return n


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-C", default=".", dest="repo")
    p.add_argument("--policy", help="explicit trusted policy (fresh bootstrap/clone)")
    p.add_argument("--limit", type=positive, default=32, help="max displayed lines")
    p.add_argument("--offset", type=nonnegative, default=0, help="skip displayed-result lines")
    p.add_argument("--chars", type=char_budget, default=2400, help="display character budget")
    sub = p.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="resume work or initialize a new cycle from the live baseline")
    init.add_argument("--recover-cache", action="store_true",
                      help="prepared disposable-checkout startup: archive clean stale local history; adopt live work")
    init.add_argument("--url")
    init.add_argument("--depth", type=positive)
    sub.add_parser("prepare-env", help="prepare ignored validation storage and print its temporary directory")
    st = sub.add_parser("status")
    st.add_argument("-l", "--list", action="store_true", help="list changed paths")
    for cmd in ("fetch", "pull", "push"):
        sub.add_parser(cmd)
    for cmd in ("commit", "publish"):
        c = sub.add_parser(cmd, help="checkpoint all changes" + (" and push" if cmd == "publish" else ""))
        c.add_argument("--paths-from", help="optional scoped UTF-8 newline-separated paths")
        c.add_argument("message", nargs="?", help="optional commit message (default: Checkpoint work)")
        c.add_argument("paths", nargs="*", help="optional explicit files; default: entire working tree")
    files = sub.add_parser("files")
    files.add_argument("--tracked", action="store_true")
    files.add_argument("paths", nargs="*")
    search = sub.add_parser("search")
    search.add_argument("-F", "--fixed", action="store_true")
    search.add_argument("-i", "--ignore-case", action="store_true")
    match = search.add_mutually_exclusive_group()
    match.add_argument("-n", "--lines", action="store_true")
    match.add_argument("-l", "--names", action="store_true")
    search.add_argument("--context", type=nonnegative, default=0)
    search.add_argument("pattern")
    search.add_argument("paths", nargs="+", help="required affected owner path(s)")
    d = sub.add_parser("diff")
    mode = d.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--base", action="store_true", help="committed changes from configured baseline")
    mode.add_argument("--ref")
    fmt = d.add_mutually_exclusive_group()
    fmt.add_argument("--stat", action="store_true")
    fmt.add_argument("--patch", action="store_true")
    fmt.add_argument("--names", action="store_true")
    d.add_argument("--context", type=nonnegative, default=2)
    d.add_argument("paths", nargs="*")
    c = sub.add_parser("check", help="quiet whitespace/conflict-marker lint of explicit tracked files")
    c.add_argument("paths", nargs="+")
    a = sub.add_parser("apply")
    a.add_argument("--index", action="store_true")
    a.add_argument("patch", nargs="?", default="-")
    r = sub.add_parser("read")
    r.add_argument("path")
    r.add_argument("start", type=positive, nargs="?", default=1)
    r.add_argument("end", type=positive, nargs="?")
    log = sub.add_parser("log")
    log.add_argument("-n", type=positive, default=5)
    log.add_argument("--ref", default="HEAD")
    log.add_argument("paths", nargs="*")
    show = sub.add_parser("show")
    show.add_argument("ref")
    show.add_argument("path", nargs="?")
    sub.add_parser("branches")
    return p


def main():
    args = parser().parse_args()
    try:
        path = Path(args.repo).resolve()
        cmd = args.command
        if args.policy and cmd != "init":
            raise Error("--policy is only for trusted init bootstrap/clone")
        if cmd == "init":
            repo = initialize(path, args)
            print(f"ready {head(repo)} base={revision(repo, BASE_UPSTREAM)} dirty={len(changes(repo))}")
            return 0
        repo = root(path)
        if cmd == "prepare-env":
            guard_delegates(repo)
            print(prepare_environment(repo))
            return 0
        configure(repo, args.policy, required=(cmd in {"fetch", "pull", "commit", "push", "publish", "apply"} or
                                              (cmd == "diff" and args.base)))
        if cmd in {"status", "fetch", "pull", "commit", "push", "publish", "diff", "apply", "check"}:
            guard_delegates(repo)
        if cmd == "status":
            status(repo, args)
        elif cmd == "fetch":
            no_operation(repo)
            remote, base, _, _ = snapshot(repo)
            print(f"work {remote or 'absent'} base {base}")
        elif cmd == "pull":
            require_work(repo)
            sync(repo)
            status(repo, args, label="pulled ")
        elif cmd == "commit":
            sha, created = commit(repo, args)
            print(f"{'committed' if created else 'unchanged'} {sha} dirty={len(changes(repo))}")
        elif cmd == "push":
            publication_result(repo, push(repo))
        elif cmd == "publish":
            publication(repo, args)
        elif cmd == "files":
            if not POLICY and not args.paths:
                raise Error("without workflow policy, specify source paths")
            names = visible_paths(repo, tracked=args.tracked, paths=args.paths)
            output((name for name in names if not protected_path(name)), args)
        elif cmd == "search":
            return search(repo, args, visible_paths(repo, paths=args.paths))
        elif cmd == "diff":
            return diff(repo, args)
        elif cmd == "check":
            return whitespace(repo, args)
        elif cmd == "apply":
            apply(repo, args)
        elif cmd == "read":
            read_file(repo, args)
        elif cmd == "log":
            return page(repo, args, "--literal-pathspecs", "log", "--oneline", "--no-decorate",
                        "--no-show-signature", "-n", str(args.n), revision(repo, args.ref), *scope(args.paths))
        elif cmd == "show":
            sha = revision(repo, args.ref)
            if args.path:
                name = literal_paths([args.path])[0]
                if protected_path(name):
                    raise Error("refuses private/generated paths")
                entries = nul_records(repo, "--literal-pathspecs", "ls-tree", "-z", sha, "--", name)
                if (len(entries) != 1 or entries[0].partition("\t")[2] != name
                        or entries[0].split(" ", 2)[0] not in ("100644", "100755")):
                    raise Error("show requires one regular source blob at the selected ref")
                return page(repo, args, "show", f"{sha}:{name}")
            if not POLICY:
                raise Error("without workflow policy, specify a source file")
            names = nul_records(repo, "diff-tree", "--root", "-m", "-r", "--no-commit-id",
                                "--no-renames", "--name-only", "-z", sha)
            names = sorted({name for name in names if name and not protected_path(name)})
            if not names:
                return page(repo, args, "show", "--no-patch", "--oneline", "--no-show-signature", sha)
            if sum(len(os.fsencode(name)) + 1 for name in names) > MAX_SEARCH_PATHSPEC_BYTES:
                raise Error("show scope too broad; specify a file")
            return page(repo, args, "--literal-pathspecs", "show", "--stat", "--oneline",
                        "--no-show-signature", "--no-ext-diff", "--no-textconv", sha, "--", *names)
        elif cmd == "branches":
            return page(repo, args, "for-each-ref", "--format=%(refname:lstrip=2) %(objectname:short)",
                        "refs/heads", "refs/remotes")
        return 0
    except (Error, OSError, ValueError, RuntimeError) as e:
        print("error: " + diagnostic(str(e), "", 1), file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("error: Git operation deadline expired; inspect state before retrying", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted; inspect state before retrying", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

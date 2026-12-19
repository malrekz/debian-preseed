#!/usr/bin/env python3
"""Operator-only regression fixtures for clean Git cache rollover.

Uses disposable repositories beneath a prepared TMPDIR, never a project
remote or the actual checkout. Not an agent command or an automatic CI job.
"""

import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[1] / "scripts/git_work.py"
WORK = "refs/heads/work"
BASE = "refs/heads/mcr/main"
TRACKING = "refs/remotes/origin/work"


class CacheRecovery(unittest.TestCase):
    def setUp(self):
        scratch = Path(os.environ["TMPDIR"]).resolve(strict=True)
        self.temp = tempfile.TemporaryDirectory(prefix="git-work-cache-", dir=scratch)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        template = self.root / "empty-template"
        template.mkdir()
        # Isolate fixture Git configuration and identity from real projects.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_TEMPLATE_DIR=str(template), GIT_TERMINAL_PROMPT="0")
        self.remote = self.root / "remote.git"
        self.seed = self.root / "seed"
        self.cache = self.root / "cache"
        self.git(self.root, "init", "--bare", "--quiet", str(self.remote))
        self.git(self.root, "init", "--quiet", "--initial-branch=mcr/main", str(self.seed))
        self.git(self.seed, "config", "--local", "user.name", "Fixture")
        self.git(self.seed, "config", "--local", "user.email", "fixture@example.invalid")
        self.policy = {"remote": "origin", "base": "mcr/main", "development": "work",
                       "author": {"name": "Matyas", "email": "git+commit@nullroute.sbs"},
                       "protected": {"paths": ["private.txt"], "prefixes": ["products"],
                                     "basenames": ["secret.txt"]}}
        (self.seed / ".agents/skills/git-work-task").mkdir(parents=True)
        self.commit(self.seed, ".agents/skills/git-work-task/git-work-task.json", json.dumps(self.policy), "Policy")
        self.commit(self.seed, ".gitignore", ".build/\n", "Ignore validation scratch")
        self.base = self.commit(self.seed, "source.txt", "base\n", "Base")
        self.git(self.seed, "remote", "add", "origin", str(self.remote))
        self.git(self.seed, "push", "--quiet", "origin", BASE)
        self.clone(self.cache, "mcr/main")
        self.helper("init")
        self.old = self.commit(self.cache, "source.txt", "old work\n", "Old work")
        self.helper("push")

    def run_command(self, cwd, *argv, ok=True):
        result = subprocess.run(argv, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60, check=False)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result

    def git(self, cwd, *args):
        return self.run_command(cwd, "git", *args).stdout.strip()

    def helper(self, *args, repo=None, ok=True):
        return self.run_command(repo or self.cache, sys.executable, "-I", "-B",
                                str(HELPER), *args, ok=ok)

    def clone(self, path, branch, depth=None):
        opts = ["clone", "--quiet", "--no-local", "--single-branch", "--branch", branch]
        if depth:
            opts += ["--depth", str(depth)]
        self.git(self.root, *opts, str(self.remote), str(path))

    def commit(self, repo, path, content, message):
        (repo / path).write_text(content, encoding="utf-8")
        self.git(repo, "add", "--", path)
        self.git(repo, "commit", "--quiet", "-m", message)
        return self.git(repo, "rev-parse", "HEAD")

    def delete_work(self):
        # Simulate the operator's server-side source branch deletion.
        self.git(self.seed, "push", "--quiet", "origin", ":" + WORK)

    def squash_and_delete(self):
        self.commit(self.seed, "source.txt", "old work\n", "Squashed work")
        new = self.commit(self.seed, "plan.txt", "new plan\n", "New plan")
        self.git(self.seed, "push", "--quiet", "origin", BASE)
        self.delete_work()
        return new

    def assert_aligned(self, target, repo=None):
        repo = repo or self.cache
        self.assertEqual(self.git(repo, "symbolic-ref", "HEAD"), WORK)
        self.assertEqual(self.git(repo, "rev-parse", "HEAD"), target)
        self.assertEqual(self.git(repo, "rev-parse", TRACKING), target)
        self.assertEqual(self.git(self.remote, "rev-parse", WORK), target)
        self.assertEqual(self.git(repo, "status", "--porcelain"), "")

    def assert_archived(self, tip, kind, repo=None):
        repo = repo or self.cache
        self.assertEqual(self.git(repo, "rev-parse",
                                  f"refs/heads/auto-recovery-{kind}-{tip}"), tip)

    def assert_remote_absent(self):
        result = self.run_command(self.remote, "git", "show-ref", "--verify", "--quiet",
                                  WORK, ok=False)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_deleted_after_normal_merge_fast_forwards(self):
        self.git(self.seed, "fetch", "--quiet", "origin", WORK)
        self.git(self.seed, "merge", "--quiet", "--no-ff", "-m", "Merge work", "FETCH_HEAD")
        target = self.commit(self.seed, "plan.txt", "new plan\n", "New plan")
        self.git(self.seed, "push", "--quiet", "origin", BASE)
        self.delete_work()
        self.helper("init")
        self.assert_aligned(target)
        self.assertEqual(self.git(self.cache, "branch", "--list", "auto-recovery-*"), "")

    def test_deleted_after_squash_archives_unique_work(self):
        target = self.squash_and_delete()
        self.helper("init")
        self.assert_aligned(target)
        self.assert_archived(self.old, "work")
        # A second ordinary init neither restores the old branch nor creates
        # another recovery copy.
        before = self.git(self.cache, "branch", "--list", "auto-recovery-*")
        self.helper("init")
        self.assert_aligned(target)
        self.assertEqual(self.git(self.cache, "branch", "--list", "auto-recovery-*"), before)

    def test_tracking_only_cache_is_retained(self):
        other = self.root / "tracking-only"
        self.clone(other, "mcr/main")
        self.git(other, "fetch", "--quiet", "--refmap=", "origin", WORK + ":" + TRACKING)
        target = self.squash_and_delete()
        self.helper("init", repo=other)
        self.assert_aligned(target, other)
        self.assert_archived(self.old, "tracking", other)

    def test_shallow_deleted_work_does_not_require_old_history(self):
        other = self.root / "shallow"
        self.clone(other, "work", depth=1)
        self.assertEqual(self.git(other, "rev-parse", "--is-shallow-repository"), "true")
        target = self.squash_and_delete()
        self.helper("init", repo=other)
        self.assert_aligned(target, other)
        self.assert_archived(self.old, "work", other)

    def test_existing_new_cycle_cache_mode_does_not_republish_old_work(self):
        target = self.squash_and_delete()
        self.git(self.seed, "push", "--quiet", "origin", target + ":" + WORK)
        result = self.helper("init", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git(self.cache, "rev-parse", "HEAD"), self.old)
        self.helper("init", "--recover-cache")
        self.assert_aligned(target)
        self.assert_archived(self.old, "work")

    def test_dirty_deleted_work_is_not_discarded(self):
        self.squash_and_delete()
        path = self.cache / "source.txt"
        path.write_text("uncommitted\n", encoding="utf-8")
        result = self.helper("init", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dirty worktree/index", result.stderr)
        self.assertEqual(path.read_text(encoding="utf-8"), "uncommitted\n")
        self.assertEqual(self.git(self.cache, "rev-parse", "HEAD"), self.old)
        self.assert_remote_absent()

    def test_ordinary_init_publishes_legitimate_local_ahead(self):
        target = self.commit(self.cache, "next.txt", "next\n", "Local increment")
        self.helper("init")
        self.assert_aligned(target)

    def test_cache_mode_archives_local_ahead_without_publishing(self):
        local = self.commit(self.cache, "next.txt", "next\n", "Local increment")
        self.helper("init", "--recover-cache")
        self.assert_aligned(self.old)
        self.assert_archived(local, "work")

    def local_identity(self, repo):
        return tuple(self.git(repo, "config", "--local", "--get", key)
                     for key in ("user.name", "user.email"))

    def test_init_prepares_ignored_validation_storage(self):
        validation = self.cache / ".build/validation"
        for leaf in ("bin", "tmp"):
            self.assertTrue((validation / leaf).is_dir())
            self.assertEqual((validation / leaf).stat().st_mode & 0o077, 0)
        self.assertEqual(self.helper("prepare-env").stdout.strip(), str(validation / "tmp"))
        (validation / "bin" / "prepared-tool").write_text("keep")
        self.helper("init")
        self.assertEqual((validation / "bin" / "prepared-tool").read_text(), "keep")
        self.assertEqual(self.git(self.cache, "status", "--porcelain"), "")

    def test_sourced_session_exports_to_child_process(self):
        scripts = self.cache / ".agents/skills/git-work-task/scripts"
        scripts.mkdir(parents=True)
        for name in ("git_work.py", "session.sh"):
            (scripts / name).write_bytes((HELPER.parent / name).read_bytes())
        result = self.run_command(
            self.cache, "/bin/dash", "-c",
            '. .agents/skills/git-work-task/scripts/session.sh && '
            'test "$TMPDIR" = "$TEMP" && test "$TMPDIR" = "$TMP" && '
            '/usr/bin/python3 -I -B -c "import os; print(os.environ[\'TMPDIR\'])"')
        self.assertEqual(result.stdout.strip(), str(self.cache / ".build/validation/tmp"))
        result = self.run_command(
            self.cache, "/bin/dash", "-c",
            'readonly TMPDIR; . .agents/skills/git-work-task/scripts/session.sh',
            ok=False)
        self.assertNotEqual(result.returncode, 0)

    def test_prepare_env_refuses_linked_or_public_tmp(self):
        validation = self.cache / ".build/validation"
        temp = validation / "tmp"
        temp.rmdir()
        temp.symlink_to(self.root, target_is_directory=True)
        self.assertNotEqual(self.helper("prepare-env", ok=False).returncode, 0)
        temp.unlink()
        temp.mkdir(mode=0o755)
        self.assertNotEqual(self.helper("prepare-env", ok=False).returncode, 0)

    def test_prepare_env_refuses_unignored_storage(self):
        (self.cache / ".gitignore").write_text("")
        result = self.helper("prepare-env", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be ignored", result.stderr)

    def test_prepare_env_refuses_tracked_storage(self):
        path = self.cache / ".build/validation/bin/tracked"
        path.write_text("fixture only")
        self.git(self.cache, "add", "-f", "--", ".build/validation/bin/tracked")
        result = self.helper("prepare-env", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("validation root contains tracked paths", result.stderr)

    def test_default_identity_without_environment(self):
        self.assertEqual(self.local_identity(self.cache), ("Matyas", "git+commit@nullroute.sbs"))
        self.helper("init")
        self.assertEqual(self.local_identity(self.cache), ("Matyas", "git+commit@nullroute.sbs"))

    def test_independent_and_existing_identity_fields(self):
        for key, value in (("user.name", "Existing"), ("user.email", "")):
            self.git(self.cache, "config", "--local", key, value)
        self.helper("init", "--recover-cache")
        self.assertEqual(self.local_identity(self.cache), ("Existing", "git+commit@nullroute.sbs"))
        self.git(self.cache, "config", "--local", "user.email", "other@example.invalid")
        self.git(self.cache, "config", "--local", "--unset-all", "user.name")
        self.helper("init")
        self.assertEqual(self.local_identity(self.cache), ("Matyas", "other@example.invalid"))
        self.helper("init")
        self.assertEqual(self.local_identity(self.cache), ("Matyas", "other@example.invalid"))
        self.git(self.cache, "config", "--local", "user.name", "Different")
        self.helper("init")
        self.assertEqual(self.local_identity(self.cache), ("Different", "other@example.invalid"))

    def test_duplicate_identity_refused(self):
        self.git(self.cache, "config", "--local", "--add", "user.name", "Conflicting")
        result = self.helper("init", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("user.name", result.stderr)
        self.assertEqual(self.git(self.cache, "config", "--local", "--get-all", "user.name"),
                         "Matyas\nConflicting")

    def test_global_identity_does_not_replace_local_defaults(self):
        global_cfg = self.root / "global-config"
        self.env["GIT_CONFIG_GLOBAL"] = str(global_cfg)
        self.git(self.root, "config", "--global", "user.name", "Global")
        self.git(self.root, "config", "--global", "user.email", "global@example.invalid")
        for key in ("user.name", "user.email"):
            self.git(self.cache, "config", "--local", "--unset-all", key)
        self.helper("status")
        self.assertNotEqual(self.run_command(self.cache, "git", "config", "--local", "--get",
                                             "user.name", ok=False).returncode, 0)
        self.helper("init")
        self.assertEqual(self.local_identity(self.cache), ("Matyas", "git+commit@nullroute.sbs"))
        self.assertEqual(self.git(self.root, "config", "--global", "--get", "user.name"), "Global")

    def test_identity_write_failure_blocks_init(self):
        self.git(self.cache, "config", "--local", "--unset-all", "user.name")
        (self.cache / ".git/config.lock").touch()
        result = self.helper("init", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("user.name", result.stderr)

    def test_protected_selected_and_intermediate_history(self):
        (self.cache / "private.txt").write_text("private\n")
        self.assertNotEqual(self.helper("publish", "Blocked", "private.txt", ok=False).returncode, 0)
        self.assertEqual(self.git(self.cache, "diff", "--cached", "--name-only"), "")
        self.commit(self.cache, "private.txt", "private\n", "Introduce protected")
        self.git(self.cache, "rm", "private.txt")
        self.git(self.cache, "commit", "--quiet", "-m", "Remove protected")
        self.assertNotEqual(self.helper("push", ok=False).returncode, 0)
        self.assertEqual(self.git(self.remote, "rev-parse", WORK), self.old)

    def test_fresh_clone_and_nondefault_workflow(self):
        other = self.root / "portable.git"
        seed = self.root / "portable-seed"
        self.git(self.root, "init", "--bare", str(other))
        self.git(self.root, "init", "--initial-branch=release", str(seed))
        self.git(seed, "config", "--local", "user.name", "Fixture")
        self.git(seed, "config", "--local", "user.email", "fixture@example.invalid")
        policy = dict(self.policy, remote="upstream", base="release", development="develop")
        (seed / ".agents/skills/git-work-task").mkdir(parents=True)
        policy_path = seed / ".agents/skills/git-work-task/git-work-task.json"
        self.commit(seed, ".agents/skills/git-work-task/git-work-task.json", json.dumps(policy), "Portable policy")
        self.commit(seed, ".gitignore", ".build/\n", "Ignore validation scratch")
        self.git(seed, "remote", "add", "upstream", str(other))
        self.git(seed, "push", "upstream", "release")
        dest = self.root / "portable-clone"
        self.helper("--policy", str(policy_path), "-C", str(dest), "init",
                    "--url", str(other), repo=self.root)
        self.assertEqual(self.git(dest, "branch", "--show-current"), "develop")
        self.assertEqual(self.local_identity(dest), ("Matyas", "git+commit@nullroute.sbs"))
        (dest / "hello.txt").write_text("portable\n")
        self.helper("publish", "Portable", repo=dest)
        self.assertEqual(self.git(other, "rev-parse", "develop"), self.git(dest, "rev-parse", "HEAD"))

    def test_read_only_protection_and_invalid_policy(self):
        (self.cache / "private.txt").write_text("private\n")
        self.assertNotEqual(self.helper("read", "private.txt", ok=False).returncode, 0)
        self.assertNotIn("private.txt", self.helper("files").stdout)
        policy = self.cache / ".agents/skills/git-work-task/git-work-task.json"
        saved = policy.read_text()
        policy.write_text('{"remote":"origin","remote":"other"}')
        self.assertNotEqual(self.helper("files", "source.txt", ok=False).returncode, 0)
        policy.write_text(saved)
        self.assertEqual(self.git(self.remote, "rev-parse", WORK), self.old)

    def test_protected_rename_refused_before_commit(self):
        # Create a private path in the disposable repository to check a
        # rename out of protected scope, not a bypass through selected commit.
        self.commit(self.cache, "private.txt", "secret\n", "Seed protected")
        self.git(self.cache, "mv", "private.txt", "renamed.txt")
        prior = self.git(self.cache, "rev-parse", "HEAD")
        result = self.helper("commit", "Blocked", "renamed.txt", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git(self.cache, "rev-parse", "HEAD"), prior)

    def test_apply_protects_both_rename_and_copy_endpoints(self):
        self.commit(self.cache, "private.txt", "secret\n", "Fixture protected")
        for kind in ("rename", "copy"):
            patch = self.root / (kind + ".patch")
            patch.write_text(
                "diff --git a/private.txt b/public name.txt\n"
                "similarity index 100%\n"
                f"{kind} from private.txt\n"
                f"{kind} to public name.txt\n", encoding="utf-8")
            result = self.helper("apply", str(patch), ok=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("generated/private", result.stderr)
            self.assertTrue((self.cache / "private.txt").is_file())
            self.assertFalse((self.cache / "public name.txt").exists())
            self.assertEqual(self.git(self.cache, "status", "--porcelain"), "")

    def test_apply_regular_rename_and_directory_show(self):
        patch = self.root / "source.patch"
        patch.write_text("diff --git a/source.txt b/renamed.txt\n"
                         "similarity index 100%\n"
                         "rename from source.txt\n"
                         "rename to renamed.txt\n", encoding="utf-8")
        self.helper("apply", str(patch))
        self.assertFalse((self.cache / "source.txt").exists())
        self.assertEqual((self.cache / "renamed.txt").read_text(), "old work\n")
        self.assertNotEqual(self.helper("show", "HEAD", ".agents", ok=False).returncode, 0)
        self.assertEqual(self.helper("show", "HEAD", "source.txt").returncode, 0)

    def test_explicit_bootstrap_rejects_different_live_policy(self):
        policy = dict(self.policy, author={"name": "Other", "email": "other@example.invalid"})
        explicit = self.root / "wrong-policy.json"
        explicit.write_text(json.dumps(policy), encoding="utf-8")
        result = self.helper("--policy", str(explicit), "init", "--recover-cache", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from trusted bootstrap", result.stderr)
        self.assert_aligned(self.old)

    def test_fetch_retains_unique_cached_tracking_history(self):
        # A regular fetch must keep tracking-only history when local work
        # does not contain it, even outside the disposable cache mode.
        tracking = self.old
        self.git(self.cache, "switch", "--detach", self.base)
        self.git(self.cache, "branch", "-m", "work", "retained-local")
        # Remove the other anchor in this disposable fixture only.
        self.git(self.cache, "branch", "-D", "retained-local")
        self.helper("fetch")
        self.assert_archived(tracking, "tracking")

    def test_remote_failure_is_not_branch_absence(self):
        self.git(self.cache, "remote", "set-url", "origin", str(self.root / "absent.git"))
        result = self.helper("init", "--recover-cache", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git(self.cache, "rev-parse", "HEAD"), self.old)
        self.assertEqual(self.git(self.remote, "rev-parse", WORK), self.old)


    def test_legacy_policy_only_supported(self):
        legacy_dir = self.cache / ".agents"
        new_policy = legacy_dir / "skills/git-work-task/git-work-task.json"
        legacy_policy = legacy_dir / "git-work-task.json"
        saved = new_policy.read_text(encoding="utf-8")
        new_policy.unlink()
        legacy_policy.write_text(saved, encoding="utf-8")
        try:
            self.assertIn("source.txt", self.helper("files").stdout)
        finally:
            legacy_policy.unlink()
            new_policy.write_text(saved, encoding="utf-8")

    def test_conflicting_dual_policy_rejected(self):
        legacy_policy = self.cache / ".agents/git-work-task.json"
        conflict = dict(self.policy, development="other-work")
        legacy_policy.write_text(json.dumps(conflict), encoding="utf-8")
        try:
            result = self.helper("files", "source.txt", ok=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("conflicting workflow policy files", result.stderr)
        finally:
            legacy_policy.unlink()


if __name__ == "__main__":
    unittest.main()

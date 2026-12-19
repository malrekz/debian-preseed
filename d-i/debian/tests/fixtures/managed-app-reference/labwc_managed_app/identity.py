"""Writable Codex project installation ID launch copies."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import os
import stat
from typing import NoReturn


MANAGED_CODEX_HOME = "__INSTALLER_PATH_DIR_DATA__/codex/usr/home"
MANAGED_CODEX_INSTALLATION_ID = f"{MANAGED_CODEX_HOME}/installation_id"


@dataclass(frozen=True)
class IdentityRuntime:
    """The remaining writable Codex project-copy contract."""
    fail: Callable[[str], NoReturn]
    validate_absolute_path: Callable[[str, str], str]


def create_project_installation_id(temp_root: str, project_directory: str, *,
                                   runtime: IdentityRuntime) -> str:
    """Only Codex's writable project UUID copy remains in this adapter.

    Synthetic machine, boot, account and hostname data are owned by the
    native sandbox supervisor. Preserve the native default when no override
    is configured; never create or rotate a project record on ordinary launch.
    """
    from .project_identity import ProjectIdentityError, select_project_uuid
    try:
        installation_id = select_project_uuid(project_directory)
        if installation_id is None:
            return MANAGED_CODEX_INSTALLATION_ID
        path = os.path.join(temp_root, "installation_id")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(installation_id + "\n")
            os.fchmod(handle.fileno(), 0o644)
        return path
    except (OSError, ProjectIdentityError) as exc:
        runtime.fail(str(exc))


def add_synthetic_codex_installation_id_mount(
    command: list[str],
    installation_id_path: str,
    *,
    runtime: IdentityRuntime,
) -> None:
    from .project_identity import ProjectIdentityError, ensure_installation_id_target
    runtime.validate_absolute_path(
        "synthetic Codex installation id",
        installation_id_path,
    )
    if installation_id_path == MANAGED_CODEX_INSTALLATION_ID:
        return  # No project override: preserve native read/write initialization.
    try:
        ensure_installation_id_target(MANAGED_CODEX_INSTALLATION_ID)
    except ProjectIdentityError as exc:
        runtime.fail(str(exc))
    try:
        installation_id_stat = os.lstat(installation_id_path)
    except OSError as exc:
        runtime.fail(f"cannot inspect synthetic Codex installation id: {exc}")
    if (
        stat.S_ISLNK(installation_id_stat.st_mode)
        or not stat.S_ISREG(installation_id_stat.st_mode)
        or os.path.realpath(installation_id_path) != installation_id_path
        or installation_id_stat.st_nlink > 1
        or installation_id_stat.st_uid != os.getuid()
        or stat.S_IMODE(installation_id_stat.st_mode) != 0o644
    ):
        runtime.fail(
            "synthetic Codex installation id must be a current-user-owned "
            f"regular file without hard links and with a safe mode: {installation_id_path}"
        )
    # Preserve the native default while selecting an optional project override.
    try:
        target_stat = os.lstat(MANAGED_CODEX_INSTALLATION_ID)
    except OSError as exc:
        runtime.fail(f"cannot inspect managed Codex installation ID mount target: {exc}")
    if (
        not stat.S_ISREG(target_stat.st_mode)
        or os.path.realpath(MANAGED_CODEX_INSTALLATION_ID) != MANAGED_CODEX_INSTALLATION_ID
        or target_stat.st_nlink > 1
        or target_stat.st_uid != os.getuid()
        or stat.S_IMODE(target_stat.st_mode) not in {0o600, 0o644}
    ):
        runtime.fail(
            "managed Codex installation ID mount target must be a direct, "
            "current-user-owned mode 0600 or 0644 file without hard links"
        )
    command.extend(
        [
            # Native Codex requires a writable file, including for valid IDs.
            # Only this disposable launch copy is exposed, not the project record.
            "--bind",
            installation_id_path,
            MANAGED_CODEX_INSTALLATION_ID,
        ]
    )

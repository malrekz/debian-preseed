"""Shared invariants for every package-owned Bubblewrap command."""

from __future__ import annotations

import fcntl
import os

from .runtime import fail


PRIVATE_PROCFS_ARGUMENTS = ("--proc", "__INSTALLER_PATH_DIR_PROC__")
PID_NAMESPACE_ARGUMENTS = frozenset(("--unshare-all", "--unshare-pid"))


def add_private_procfs(command: list[str]) -> None:
    if "--proc" in command:
        fail("Bubblewrap command already contains a procfs mount")
    command.extend(PRIVATE_PROCFS_ARGUMENTS)


def validate_private_procfs(command: list[str]) -> None:
    indexes = [index for index, argument in enumerate(command) if argument == "--proc"]
    if len(indexes) != 1:
        fail("Bubblewrap command must contain exactly one private procfs mount")
    index = indexes[0]
    if index + 1 >= len(command) or command[index + 1] != "__INSTALLER_PATH_DIR_PROC__":
        fail("Bubblewrap private procfs must be mounted at __INSTALLER_PATH_DIR_PROC__")
    if PID_NAMESPACE_ARGUMENTS.isdisjoint(command):
        fail("Bubblewrap private procfs requires a private PID namespace")


def seal_named_arguments(command: list[str], suffix: list[str]) -> tuple[int, list[str]]:
    """Pack a named command without exposing values in the helper's argv.

    Only the fixed constructor prefixes are separated here; the native gate
    independently admits the sealed option grammar and payload contract.
    The caller owns the returned descriptor through child startup.
    """
    bwrap = "__INSTALLER_PATH_DIR_USR__/bin/bwrap"
    aa_exec = "__INSTALLER_PATH_DIR_USR__/bin/aa-exec"
    if command[:1] == [bwrap]:
        split = 1
    elif (len(command) >= 4 and command[0] == aa_exec
          and command[1] in ("--profile=labwc-app//code-bwrap", "--profile=labwc-app//tor-bwrap")
          and command[2:4] == ["--", bwrap]):
        split = 4
    else:
        raise ValueError("invalid named Bubblewrap prefix")
    return seal_argument_block([*command[split:], *suffix]), command[:split]


def seal_argument_block(arguments: list[str]) -> int:
    """One bounded private immutable vector; caller owns the returned FD."""
    if not 0 < len(arguments) <= 8192:
        raise ValueError("invalid sandbox argument count")
    data = bytearray()
    for argument in arguments:
        raw = os.fsencode(argument)
        if b"\0" in raw or len(raw) > 131071 or len(data) + len(raw) + 1 > 1024 * 1024:
            raise ValueError("invalid sandbox argument size")
        data.extend(raw)
        data.append(0)
    fd = os.memfd_create("labwc-sandbox-args", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        # Keep the original descriptor non-inheritable in the parent; Popen
        # passes it only to the intended helper, not to unrelated children.
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(data)
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK |
                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        return fd
    except BaseException:
        os.close(fd)
        raise

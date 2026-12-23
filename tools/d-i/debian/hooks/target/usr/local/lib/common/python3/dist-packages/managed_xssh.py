"""Shared, shell-free XSSH argument, key and SCP transfer handling."""

import argparse
import os
import pwd
import re
import stat
import subprocess
import sys

SCP = "__INSTALLER_PATH_DIR_USR__/bin/scp"


def checked_path(value, label, remote=False):
    if not value or len(value) > 4096 or not value.isprintable():
        raise ValueError(f"{label} is empty, too long or contains control characters")
    if remote and value.startswith("-"):
        raise ValueError(f"{label} must not start with -")
    return value


def validate_identity(identity, uid):
    checked_path(identity, "private-key identity", remote=True)
    metadata = os.lstat(identity)
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("private-key identity must be a regular, non-symlink file")
    if metadata.st_uid != uid:
        raise ValueError("private-key identity must be owned by the current user")
    if stat.S_IMODE(metadata.st_mode) not in (0o400, 0o600):
        raise ValueError("private-key identity must have mode 0400 or 0600")
    if metadata.st_nlink != 1:
        raise ValueError("private-key identity must not have hard links")


def transfer_argv(direction, identity, host, port, user, local, remote):
    if direction not in ("send", "retrieve"):
        raise ValueError("invalid transfer direction")
    if not re.fullmatch(r"[A-Za-z0-9:.%\-]+", host) or host.startswith("-"):
        raise ValueError("host contains unsupported characters")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("port must be in range 1..65535")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*", user):
        raise ValueError("remote user is invalid")
    checked_path(local, "local path")
    checked_path(remote, "remote path", remote=True)
    validate_identity(identity, os.getuid())
    # A slash before a colon unambiguously identifies a local SCP operand.
    if not local.startswith(("/", "./", "../")):
        local = "./" + local
    if ":" in host:
        host = "[" + host + "]"
    remote_operand = f"{user}@{host}:{remote}"
    operands = [local, remote_operand] if direction == "send" else [remote_operand, local]
    return [SCP, "-r", "-i", identity, "-P", port, "--", *operands]


def read_required(prompt):
    value = input(prompt + ": ")
    if not value:
        raise ValueError(prompt + " must not be empty")
    return value


def interactive_args(direction, default_user):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("--menu requires an interactive terminal")
    identity = read_required("Private key path")
    host = read_required("Remote host or IP")
    port = read_required("SSH port")
    user = input(f"Remote user [{default_user}]: ") or default_user
    if direction == "send":
        source = read_required("Local path")
        destination = input("Remote path [.]: ") or "."
    else:
        source = read_required("Remote path")
        destination = input("Local path [.]: ") or "."
    return ["--identity", identity, "--dest-ip" if direction == "send" else "--remote-ip",
            host, "--port", port, "--user", user, "--", source, destination]


def main(direction, argv=None):
    if argv is None:
        argv = sys.argv[1:]
    parser = argparse.ArgumentParser(prog="xssh-" + direction, allow_abbrev=False)
    parser.add_argument("--menu", action="store_true", help="prompt interactively for transfer details")
    parser.add_argument("-i", "--identity", help="private-key identity file")
    parser.add_argument("--dest-ip" if direction == "send" else "--remote-ip", dest="host")
    parser.add_argument("--port")
    parser.add_argument("--user")
    parser.add_argument("source", nargs="?")
    parser.add_argument("destination", nargs="?")
    try:
        # Keep help independent of account lookup and all network activity.
        if argv == ["--menu"]:
            argv = interactive_args(direction, pwd.getpwuid(os.getuid()).pw_name)
        args = parser.parse_args(argv)
        if args.menu:
            parser.error("--menu takes no additional arguments")
        if not all((args.identity, args.host, args.port, args.source)):
            parser.error("identity, host, port and source are required")
        user = args.user if args.user is not None else pwd.getpwuid(os.getuid()).pw_name
        if direction == "send":
            local, remote = args.source, args.destination if args.destination is not None else "."
        else:
            remote, local = args.source, args.destination if args.destination is not None else "."
        command = transfer_argv(direction, args.identity, args.host, args.port, user, local, remote)
        # SCP itself owns source accessibility checks and its terminal, SFTP
        # protocol, host-key checks and interactive authentication. No shell,
        # proxy protocol substitution or arbitrary option forwarding.
        print(f"xssh-{direction}: {command[-2]} -> {command[-1]}", file=sys.stderr)
        result = subprocess.run(command, check=False)
        if result.returncode == 0:
            print(f"xssh-{direction}: transfer completed", file=sys.stderr)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except EOFError:
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, KeyError) as exc:
        print(f"xssh-{direction}: {exc}", file=sys.stderr)
        return 1

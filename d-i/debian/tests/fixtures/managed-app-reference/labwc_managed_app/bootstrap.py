"""Trusted dispatch after the entrypoint has validated the bootstrap files."""

from __future__ import annotations

import sys
import syslog
from typing import NoReturn

from .integrity import IntegrityError, PackageScope, validate_package


_IDENTIFIER = "labwc-app"


def _fatal(scope: PackageScope, message: str) -> NoReturn:
    rendered = f"managed application bootstrap failed: scope={scope.value} detail={message}"
    # ChatGPT stderr is captured by its private rsyslog transport.
    use_syslog = not (scope is PackageScope.NATIVE
                      and (sys.argv[1:2] == ["--chatgpt-capture"]
                           or sys.argv[1:3] == ["--session-reentry", "--application=chatgpt"]))
    if use_syslog:
        try:
            syslog.openlog(
                _IDENTIFIER,
                syslog.LOG_PID | syslog.LOG_NDELAY,
                syslog.LOG_USER,
            )
            syslog.syslog(syslog.LOG_ERR, rendered)
        except (OSError, ValueError):
            pass
        finally:
            try:
                syslog.closelog()
            except (OSError, ValueError):
                pass
    print(f"fatal: {rendered}", file=sys.stderr)
    raise SystemExit(1)


def run(scope: PackageScope | str) -> int:
    try:
        selected_scope = PackageScope(scope)
    except ValueError:
        print(f"fatal: unknown managed application entrypoint scope: {scope}", file=sys.stderr)
        return 1

    try:
        if selected_scope is not PackageScope.NATIVE:
            _fatal(selected_scope, "retired application entrypoint")
        validate_package(selected_scope)
        if selected_scope is PackageScope.NATIVE:
            from .cli import main
            from .runtime import executable_status

            return executable_status(main())
        _fatal(selected_scope, "unhandled managed application entrypoint scope")
    except IntegrityError as exc:
        _fatal(selected_scope, str(exc))
    except ImportError as exc:
        _fatal(selected_scope, f"validated module import failed: {exc}")

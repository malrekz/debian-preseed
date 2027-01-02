#!/usr/bin/env python3
"""Guarded source-only hardware tuning wiring review; no native integration.

Do not execute this runner or create an execution environment for it. The
changed-file audit covers syntax. Native unit and AppArmor acceptance remains
unverified; this source checks only declarations and physical asset ownership.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[1] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()


import argparse
from pathlib import Path
import sys

from source_layout import SHARED, profile_paths, profile_values, target_source


def check(seed: Path = SHARED) -> dict[str, int]:
    module_root = seed / 'scripts/native/hardware'
    modules = sorted(module_root.glob('*.nim'))
    owners = {
        'hardware-config': 'installer_main.nim',
        'hardware-broker': 'broker_main.nim',
        'hardware-worker': 'privileged_main.nim',
        'hardware-policy': 'privileged_main.nim',
        'hardware-nvidia': 'privileged_main.nim',
        'hardware-client': 'client_main.nim',
    }
    publication = (seed / 'scripts/common/modules/target-publication.sh').read_text(encoding='utf-8')
    install = (seed / 'scripts/common/hardware-tuning.sh').read_text(encoding='utf-8')
    for owner, source in owners.items():
        if (not (module_root / source).is_file()
                or owner + ')' not in publication
                or 'native_source=scripts/native/hardware/' + source not in publication
                or owner not in install):
            raise ValueError('native hardware owner not wired: ' + owner)
    if any(token in install for token in ('hardware-tuning-config.py', 'hardware_tuning/', 'python3')):
        raise ValueError('interpreted hardware runtime selected by installer')
    profiles = profile_paths(seed)
    for profile in profiles:
        values = profile_values(seed, profile)
        if values['HARDWARE_TUNING_AUTOSTART_ENABLE'] not in {'true', 'false'}:
            raise ValueError('invalid tuning activation policy')
    for family in ('desktop', 'server'):
        for relative in ('etc/apparmor.d/hardware-tuning',
                         'etc/systemd/system/hardware-tuning.service'):
            path = target_source(seed, relative, family)
            if relative.endswith('hardware-tuning.service'):
                unit = path.read_text(encoding='utf-8')
                if 'WatchdogSec=120s' not in unit.splitlines():
                    raise ValueError('hardware-tuning.service missing WatchdogSec=120s')
    return {'native_sources': len(modules), 'native_owners': len(owners),
            'profile_declarations': len(profiles), 'native_checks_executed': 0}


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        print(check())
        return 0
    except (OSError, ValueError, SyntaxError) as error:
        print('hardware source review failed: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

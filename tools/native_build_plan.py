"""Shared source projection for native compilation inventories.

This module only parses source data and prepares a staging projection. It does
not execute commands, install packages, import runtime code or admit a test
environment. The isolated matrix and explicit manual compiler own execution.
"""
from __future__ import annotations

import re

PUBLISHER = 'scripts/common/modules/target-publication.sh'
LIFECYCLE = 'scripts/common/lifecycle.sh'
RECIPE = 'scripts/native/build-waybar-run.py'
VARS = ('DIR_USR_LOCAL_LIBEXEC', 'DIR_USR_LOCAL_BIN', 'DIR_PERL5_SITE_PERL', 'DIR_DATA',
        'FILE_ZRAM_WRITEBACK_HELPER', 'FILE_ZRAM_SETUP_HELPER')
ZRAM = ('zram-config', 'zram-storage', 'zram-device-setup', 'zram-controller',
        'zram-writeback')
WEBAPP_FEATURE_OWNERS = frozenset((
    'managed-network-validate', 'managed-network-ctl', 'managed-veth-broker',
    'app-launcher', 'session-discover', 'session-dispatch',
    'sandbox-supervisor', 'payload-gate', 'waybar', 'waybar-status',
))
SHELL_PREFIX = r'''
umask 077
native_kind=$1
BOOTSTRAP_PREPARED_SOURCE_ROOT=$2
INSTALLER_HOST_VARIANT=desktop
native_stage=/fixture-native-stage
. "$BOOTSTRAP_PREPARED_SOURCE_ROOT/scripts/common/lifecycle.sh"
installer_fatal() { printf '%s\n' "$*" >&2; exit 93; }
installer_repo_file_value() {
    case "$1" in
      scripts/native/labwc-help/build-inputs.tsv|scripts/native/labwc-appearance/build-inputs.tsv|scripts/native/calendar/build-inputs.tsv|scripts/native/web-apps/build-inputs.tsv)
        printf '%s\n' "$1" ;;
      *) installer_fatal 'unexpected native inventory selector' ;;
    esac
}
installer_apt_safe_path() {
    case "$1" in
      "$BOOTSTRAP_PREPARED_SOURCE_ROOT/"*) [ -f "$1" ] && [ ! -L "$1" ] ;;
      *) return 1 ;;
    esac
}
# Record only staging requests; no installer publication is invoked.
installer_asset_batch_add() {
    [ "$#" -eq 4 ] && [ "$1" = plain ] && [ "$4" = 0600 ] ||
        installer_fatal 'unexpected native staging operation'
    case "$3" in
      "$native_stage/"*) printf '%s\t%s\n' "$2" "${3#"$native_stage/"}" ;;
      *) installer_fatal 'native staging escaped fixture' ;;
    esac
}
'''

def unique_section(text: str, start: str, end: str) -> str:
    if text.count(start) != 1:
        raise ValueError('native publisher start boundary changed: ' + start.strip())
    suffix = text.split(start, 1)[1]
    if end not in suffix:
        raise ValueError('native publisher end boundary changed: ' + end.strip())
    return suffix.split(end, 1)[0]


def publisher_projection(text: str, *, lifecycle: str | None = None,
                         manual_identity: tuple[int, int] | None = None,
                         suite: str | None = None) -> tuple[list[str], str]:
    # Reuse the production predicate as data in the isolated projection,
    # rather than duplicating the accepted target rule in the shell fixture.
    target_predicate = 'installer_webapp_target_enabled() {\n' + unique_section(
        text, 'installer_webapp_target_enabled() {\n',
        '\n# Compile authenticated project helpers after pkgsel,')
    body = unique_section(text, 'installer_compile_native_helper() (\n',
                          '\ninstaller_primary_default_path() (')
    selection = unique_section(body, '  native_kind=$1\n',
                               '  native_parent="$TARGET_ROOT$DIR_TMP"\n')
    staging = unique_section(body, '  installer_asset_batch_begin native-helper || exit $?\n',
                             '  installer_asset_batch_flush || exit $?\n')
    # Enumerate the closed first case, not a second hand-maintained inventory.
    first_case = '  case "$native_kind" in\n'
    unknown = "    *) installer_fatal 'unknown native helper build owner'; exit 1 ;;"
    if not selection.startswith(first_case) or selection.count(unknown) != 1:
        raise ValueError('native owner dispatch boundary changed')
    dispatch = selection[len(first_case):].split(unknown, 1)[0]
    # The greeter client/session share a case arm. Include every alternative;
    # later reference/inventory cases are not owner declarations.
    arms = re.findall(r'^    (.+)\)$', dispatch, re.M)
    if not arms or any(not re.fullmatch(r'[a-z0-9-]+(?:\|[a-z0-9-]+)*', arm) for arm in arms):
        raise ValueError('unsupported native owner dispatch arm')
    owners = [owner for arm in arms for owner in arm.split('|')]
    if len(set(owners)) != len(owners):
        raise ValueError('duplicate native owner dispatch')
    if not set(ZRAM).issubset(owners):
        raise ValueError('native ZRAM owner inventory is incomplete')
    # These are disposable compile-only desktop projections, not runtime
    # installation authorization. Non-Forky matrices must not compile WPE owners.
    if suite not in (None, 'forky', 'trixie'):
        raise ValueError('unsupported native projection suite')
    if suite != 'forky':
        owners = [owner for owner in owners if not owner.startswith('webapp-')]
    prefix = SHELL_PREFIX + (
        'INSTALLER_SUITE=' + (suite or 'trixie') + '\nINSTALLER_DESKTOP_ROLE=desktop/base\n')
    if manual_identity is not None:
        uid, gid = manual_identity
        if uid <= 0 or gid < 0 or lifecycle is None:
            raise ValueError('manual projection requires non-root identity')
        # Execute only the metadata reader from the reviewed lifecycle source,
        # not the installer lifecycle itself. The projection stages no assets.
        metadata = unique_section(lifecycle, 'installer_metadata_value() (\n', '\n);\n')
        prefix = prefix.replace(
            '. "$BOOTSTRAP_PREPARED_SOURCE_ROOT/scripts/common/lifecycle.sh"',
            'installer_metadata_value() (\n' + metadata + '\n)')
        # Only the inventory metadata gate in this nonpublishing projection
        # changes identity. The real target publisher still demands root.
        original = '0:0:600:1|0:0:644:1'
        if selection.count(original) != 3:
            raise ValueError('native inventory metadata contract changed')
        selection = selection.replace(original, f'{uid}:{gid}:600:1|{uid}:{gid}:644:1')
    elif lifecycle is not None:
        raise ValueError('unexpected manual lifecycle source')
    return owners, prefix + target_predicate + '\n' + selection + staging + 'printf "OUTPUT\\t%s\\n" "$native_output"\n'


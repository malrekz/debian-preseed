#!/usr/bin/env python3
"""Static ownership checks; the isolated target must still verify runtime behavior."""
from pathlib import Path

SEED = Path(__file__).resolve().parents[1] / 'd-i/debian'
NATIVE = SEED / 'scripts/native'
TARGET = SEED / 'hooks/target'


def main():
    proxy = (NATIVE / 'ipc/dbus_proxy.nim').read_text()
    lifecycle = (NATIVE / 'ipc/dbus_lifecycle.nim').read_text()
    supervisor = (NATIVE / 'application/supervisor.nim').read_text()
    scope = (NATIVE / 'application/configured_scope.nim').read_text()
    gate = (NATIVE / 'entrypoints/payload_gate.nim').read_text()
    torrent = (NATIVE / 'application/torrent_session.nim').read_text()
    codex = (TARGET / 'data/codex/lib/codex.tmpl').read_text()
    profiles = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
    broker = (NATIVE / 'networking/managed_veth_broker.nim').read_text()
    assert 'proc filteredBusBindings*' in proxy and 'proc temporaryBusMounts*' in proxy
    assert 'result.add(filteredBusBindings(' in proxy
    assert 'verifyReady(proxy, uid)' in lifecycle
    assert 'DBUS_SESSION_BUS_ADDRESS' not in torrent and 'DBUS_SYSTEM_BUS_ADDRESS' not in torrent
    assert 'torrentRecipeDescriptors(parts.options, payload, account.runtime, account.name)' in gate
    torrent_gate = gate.split('if args.len > 0 and args[0] == "--prepare-torrent-sandbox":', 1)[1]
    assert torrent_gate.index('armOwnerDeath(expectedParent)') < torrent_gate.index('startTemporaryBuses(')
    assert torrent_gate.index('filteredBusBindings(') < torrent_gate.index('spawnOwned(')
    assert torrent_gate.index('superviseTemporaryPayload(') < torrent_gate.index('stopTemporaryBuses(')
    assert 'configuredBuses=startTemporaryBuses(' in supervisor
    assert 'owner.proxies=takeProxies(configuredBuses)' in supervisor
    assert 'temporaryBusMounts(plan.runtime, sessionEndpoint, systemEndpoint)' in scope
    assert 'filteredConfiguredEnvironment(plan,systemEndpoint)' in scope
    assert 'if name.startswith("DBUS_"):' in codex
    assert 'unix:path=/run/codex-no-session-bus' in codex
    assert 'rCx -> named-dbus-proxy' in profiles and 'rCx -> torrent-dbus-proxy' in profiles
    assert 'rCx -> configured-dbus-proxy' in profiles and 'rCx -> configured-bwrap' in profiles
    assert 'mb_owned_index_until(host,tag,deadline)' in broker and 'sender.nl_pid!=0' in broker
    # Schema-2 administrator-owned tri-state policy is applied at every filtered
    # owner, not interpreted as an authorization to bind an unfiltered bus.
    preferences = (NATIVE / 'application/preferences.nim').read_text()
    evaluator = (NATIVE / 'application/preferences_eval.c').read_text()
    generic = (NATIVE / 'application/generic_prepare.nim').read_text()
    resources = (NATIVE / 'application/persistent_resources.nim').read_text()
    builder = (NATIVE / 'build-waybar-run.py').read_text()
    publication = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
    assert 'restrictedDbus*, enabledDbus*' in preferences
    assert '#define OFF_DBUS ' in evaluator and '#define DBUS_COUNT 7U' in evaluator
    assert 'st->header[OFF_DBUS + 1U + i] = parse_gate(s);' in evaluator
    assert 'configuredDbusRules(policy.sessionRules,preferences,profile.id,false,allowed)' in supervisor
    assert 'configuredDbusRules(policy.systemRules,preferences,profile.id,true,allowed)' in supervisor
    assert 'preferences.restrictedDbus + effectiveEnabled' in lifecycle
    assert 'grantDbusRules(permission, application, preferences)' in lifecycle
    assert 'dbusPermissionSelfTest()' in gate
    assert 'let allowDocPortal = documentPortalAllowed(preferences)' in supervisor
    assert 'if not documentPortal and mount.path.split' in resources
    assert 'if hasDbusOverrides(preferences): reject()' in generic
    assert 'if preferences.dbusExplicitInOverlay: quit(1)' in gate
    assert "'configured-supervisor': ('glib-2.0', 'luajit')" in builder
    assert "NATIVE_OWNER_INPUTS['payload-gate'] += ('native_app_preferences.nim', 'native_app_preferences_eval.c'" in builder
    assert 'native_configured_scope.nim native_environment.nim native_app_preferences.nim native_app_preferences_eval.c' in publication
    assert '--filter' in proxy
    template = (TARGET / 'etc/labwc/managed-apps/applications.d/app.lua.template').read_text()
    assert 'portals = true' in template
    for service in ('org.freedesktop.Notifications', 'org.freedesktop.secrets',
                    'org.kde.StatusNotifierWatcher', 'org.freedesktop.UPower',
                    'org.freedesktop.login1', 'org.mpris.MediaPlayer2'):
        assert f'["{service}"]' in template
        assert f'"{service}"' in evaluator
    print('PASS: filtered bus source ownership, torrent descriptor handoff, configured session masking, headless bus denial, broker guard')


if __name__ == '__main__':
    main()

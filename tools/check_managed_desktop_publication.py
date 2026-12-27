#!/usr/bin/env python3
"""Pure desktop-entry transformation checks, no host/installer operations.

Load only the audited data constants and pure functions from the reconciler.
No filesystem publication, subprocess, package lookup or native worker is run.
"""
import ast
from pathlib import Path
import re
import shlex

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'd-i/debian/hooks/target'
SOURCE = TARGET / 'usr/local/libexec/desktop/labwc-wrap-desktop-files'


def main():
    tree = ast.parse(SOURCE.read_text())
    constants = {'OUTPUT_DIR', 'GENERIC_WORKER', 'MANAGED_WRAPPER', 'MANAGED', 'RETIRED_DESKTOP_IDS',
                 'PINNED_WAYLAND_IDS', 'TERMINAL_WRAPPER',
                 'MULLVAD_LAUNCHER', 'APP_CONFIG',
                 'ACTION_SPECS', 'NAMED_ACTION_SPECS', '_EXEC_WORD', '_LOCALIZED_KEY'}
    functions = {'named_actions', 'managed_exec', 'action_allowed',
                 'managed_exec_recognized', 'dock_projection',
                 'mullvad_desktop_exec', 'application_config', 'named_vendor_tail',
                 'extract_existing_action_exec', 'resolve_normal_exec',
                 'strip_localized_metadata', 'acceleration_actions', 'vendor_action_groups',
                 'rewrite_desktop', 'related_desktop_names', 'set_alias_nodisplay'}
    nodes = [node for node in tree.body if (
        isinstance(node, ast.Assign) and all(isinstance(t, ast.Name) and t.id in constants for t in node.targets)
        or isinstance(node, ast.FunctionDef) and node.name in functions
        or isinstance(node, ast.ClassDef) and node.name == 'InvalidDesktop')]
    namespace = {'re': re, 'shlex': shlex, 'Path': Path}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), 'exec'), namespace)
    rewrite = namespace['rewrite_desktop']
    wrapper = namespace['MANAGED_WRAPPER']
    for suffix in ('%U', '%u', '%f', '%F', '', '--open-url %U', '"quoted value" %F', '-- %u', '%% %i %c'):
        original = ('[Desktop Entry]\nType=Application\nName=Code\nName[sv]=Kod\n'
                    'Comment=Edit files\nComment[ar]=Arabic\nKeywords[de]=Editor;\n'
                    'GenericName[ca]=Editor\nIcon=code\nMimeType=text/plain;\n'
                    'DBusActivatable=true\nExec=/usr/bin/code' + (' ' + suffix if suffix else '') + '\n')
        output = rewrite(original, name='code.desktop', allowed_actions=frozenset({'Launch'}))
        expected = f'Exec={wrapper} %k --' + (' ' + suffix if suffix else '')
        assert expected in output.splitlines(), (suffix, output)
        assert f'Exec={wrapper} %k --action=Launch --' + (' ' + suffix if suffix else '') in output.splitlines()
        assert 'Actions=Launch;' in output and 'DBusActivatable=false' in output
        assert 'MimeType=text/plain;' in output and 'Icon=code' in output and 'Comment=Edit files' in output
        assert not re.search(r'^(Name|Comment|Keywords|GenericName)\[', output, re.M)
        assert 'X-Labwc-ManagedExec' not in output and '--desktop-id=' not in output
        assert rewrite(output, name='code.desktop', allowed_actions=frozenset({'Launch'})) == output
        assert '[Desktop Action Normal]' not in output
        normal_out = rewrite(original, name='code.desktop', allowed_actions=frozenset({'Launch', 'Normal'}))
        assert 'Actions=Launch;Normal;' in normal_out
        assert '[Desktop Action Normal]\nName=Normal\nExec=/usr/bin/code' + (' ' + suffix if suffix else '') + '\n' in normal_out
        assert rewrite(normal_out, name='code.desktop', allowed_actions=frozenset({'Launch', 'Normal'})) == normal_out
        assert rewrite(original, name='unregistered.desktop', allowed_actions=None) == original
    chatgpt_fallback = (
        '[Desktop Entry]\nType=Application\nName=ChatGPT\n'
        f'Exec={wrapper} %k -- %U\n'
    )
    chatgpt_out = rewrite(chatgpt_fallback, name='chatgpt.desktop', allowed_actions=frozenset({'Launch', 'Normal'}))
    assert '[Desktop Action Normal]\nName=Normal\nExec=__INSTALLER_PATH_DIR_USR__/lib/chatgpt/ChatGPT %U\n' in chatgpt_out
    assert rewrite(chatgpt_out, name='chatgpt.desktop', allowed_actions=frozenset({'Launch', 'Normal'})) == chatgpt_out
    for bad in (f'{wrapper} -- %F', f'{wrapper} --desktop-id=code.desktop %k -- %F',
                f'{wrapper} code.desktop -- %F', f'{wrapper} %k extra -- %F'):
        try:
            namespace['named_vendor_tail'](bad, {})
        except namespace['InvalidDesktop']:
            pass
        else:
            raise AssertionError(f'noncanonical managed identity accepted: {bad}')
    with_actions = ('[Desktop Entry]\nType=Application\nName=Code\nExec=/usr/bin/code %F\n'
                    'Actions=NewWindow;OtherExecutable;NvidiaAccelerated;\n'
                    '[Desktop Action NewWindow]\nName=New Window\nIcon=code\nExec=/usr/bin/code --new-window %f\n'
                    '[Desktop Action OtherExecutable]\nName=Other\nExec=/usr/bin/other %U\n'
                    '[Desktop Action NvidiaAccelerated]\nName=Fake\nExec=/usr/bin/code %U\n')
    output = rewrite(with_actions, name='code.desktop', allowed_actions=frozenset({'Launch'}))
    assert 'Actions=NewWindow;Launch;' in output
    assert f'Exec={wrapper} %k -- --new-window %f' in output and 'Icon=code' in output
    assert '[Desktop Action OtherExecutable]' not in output and '[Desktop Action NvidiaAccelerated]' not in output
    assert rewrite(output, name='code.desktop', allowed_actions=frozenset({'Launch'})) == output
    original = '[Desktop Entry]\nType=Application\nName=Test\nExec=/usr/bin/code %F\nTerminal=true\n'
    assert rewrite(original, name='code.desktop') == original
    original = original.replace('Terminal=true', 'Hidden=true')
    assert rewrite(original, name='code.desktop') == original
    assert 'com.microsoft.VSCode.desktop' in namespace['related_desktop_names']({'code.desktop'})
    generic_entry = '[Desktop Entry]\nType=Application\nName=Thunar\nExec=/usr/bin/thunar %F\n'
    generic_output = rewrite(generic_entry, name='thunar.desktop')
    assert f'Exec={wrapper} %k -- %F' in generic_output.splitlines()
    assert f'Exec={wrapper} %k --action=IntelAccelerated -- %F' in generic_output.splitlines()
    assert '[Desktop Action Normal]\nName=Normal\nExec=/usr/bin/thunar %F\n' in generic_output
    assert rewrite(generic_output, name='thunar.desktop') == generic_output
    # Crystal Dock's actual command filter removes everything at first '%'.
    # Its GIO projection must preserve the correct canonical desktop path and
    # forward only the vendor-declared file/URL operand for GIO consumers.
    project = namespace['dock_projection']
    for suffix in ('%U', '%u', '%f', '%F', '', '--new-window %F', '%% %i %c'):
        raw = '[Desktop Entry]\nType=Application\nName=Code\nExec=/usr/bin/code' + (' ' + suffix if suffix else '') + '\n'
        canonical = rewrite(raw, name='code.desktop')
        projected = project('code.desktop', canonical)
        command = next(line[5:] for line in projected.splitlines() if line.startswith('Exec='))
        expected = '__INSTALLER_PATH_DIR_USR__/bin/gio launch __INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/applications/code.desktop'
        assert command.split('%', 1)[0].strip() == expected
        field = [code for code in re.findall(r'%[%A-Za-z]', suffix) if code in ('%F','%f','%u','%U')]
        assert command == expected + (' ' + field[0] if field else '')
        assert 'Name=Code' in projected and 'DBusActivatable=false' in projected
    assert project('../code.desktop', canonical) is None
    assert project('unmanaged.desktop', raw) is None
    assert rewrite(generic_entry, name='thunar.desktop', allowed_actions=frozenset({'Launch'})).count('Exec=') == 2
    for token in ('env A=B thunar', 'sh -c thunar', '../thunar', '/usr/../bin/thunar'):
        try: rewrite(generic_entry.replace('/usr/bin/thunar', token), name='thunar.desktop')
        except namespace['InvalidDesktop']: pass
        else: raise AssertionError('unsafe generic desktop source accepted')
    facts = 'LABWC_INTEL_ACCELERATION_AVAILABLE=true\nLABWC_NVIDIA_ACCELERATION_AVAILABLE=false\n'
    assert namespace['acceleration_actions'](text=facts) == ('TemporaryProfile', 'IntelAccelerated')
    # The simplified account helper may modify only account MIME/autostart state.
    helper = (TARGET / 'usr/local/libexec/desktop/labwc-sync-application-launchers.tmpl').read_text()
    ast.parse(helper)
    assert '.local/share/applications' not in helper and 'synchronize_catalog' not in helper
    assert '--bitwarden-autostart' in helper and '--tuta-mime' in helper
    for name in ('tutanota-desktop', 'micro', 'waypaper'):
        assert (TARGET / f'usr/local/share/desktop/applications/{name}.desktop.tmpl').is_file()
        assert not (TARGET / f'etc/skel-desktop/.local/share/applications/{name}.desktop.tmpl').exists()
    native = ROOT / 'd-i/debian/scripts/native'
    entry = (native / 'entrypoints/application_launcher.nim').read_text()
    dispatch = (native / 'session/dispatch.nim').read_text()
    assets = (ROOT / 'd-i/debian/scripts/desktop/components/target-assets.sh').read_text()
    publisher = (ROOT / 'd-i/debian/scripts/common/modules/target-publication.sh').read_text()
    recipe = (native / 'build-waybar-run.py').read_text()
    assert 'application_launcher.nim' in publisher and 'installer_compile_native_helper app-launcher' in assets
    assert "NATIVE_OWNER_INPUTS['app-launcher'] = NATIVE_OWNER_INPUTS['session-dispatch']" in recipe
    assert 'labwc-app-prepare' not in assets and 'labwc-app-prepare' not in entry and not (TARGET / 'usr/local/bin/desktop/labwc-app').exists()
    assert not (TARGET / 'usr/local/libexec/desktop/labwc-app-prepare').exists()
    assert 'runChatgptCapture(args)' in entry and 'submitPublicNamed("chatgpt",mode' in dispatch
    assert 'result.id = desktopId(args[0])' in entry and 'execInherited' in entry
    assert 'GIO_LAUNCHED_DESKTOP_FILE' not in entry
    assert 'startsWith("--desktop-id=")' not in entry
    assert '--desktop-id=' not in SOURCE.read_text()
    assert 'runPublicLaunch*' in dispatch and 'publicDesktopDispatchLabel()' in dispatch
    assert 'publicSubmission=true,publicFields=fields' in dispatch
    generic_worker = (native / 'application/generic_prepare.nim').read_text()
    assert not (TARGET / 'usr/local/libexec/desktop/labwc-app-generic').exists()
    assert not (TARGET / 'usr/local/libexec/desktop/labwc-app-temporary').exists()
    assert 'generic_prepare.nim' in publisher and 'installer_compile_native_helper app-generic' not in assets
    assert 'native_generic_prepare' in entry and 'runGenericPreparation(args[1..^1])' in entry
    assert 'case extractFilename(paramStr(0))' not in entry and 'calendar_alias' not in assets
    assert 'labwc-app-generic' not in assets and 'labwc-app-generic' not in publisher
    for alias in ('labwc-calendar', 'labwc-agenda'):
        assert f'__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/{alias}"' not in (TARGET / 'etc/skel-desktop/.config/waybar/modules/clock.tmpl').read_text()
    assert '"--generic-reentry"' in dispatch and 'replace(launcher,@["--generic-reentry"]' in entry
    assert 'genericRequest' not in entry and '--generic=' not in entry
    assert "NATIVE_OWNER_INPUTS['app-generic']" not in recipe
    assert 'native_named_prepare.nim' in recipe and 'native_named_prepare.nim' in publisher
    named = (native / 'application/named_prepare.nim').read_text()
    assert 'nativeNamedRequest(args): runNamedPreparation(args)' in entry
    assert all(fragment in named for fragment in ('requireNamedDispatchConfinement(request.app)', 'requireManagedSession(request.app)', 'credentialTransaction(credentialPaths', 'createSealedArguments(packet)', 'retireChildUntil', 'O_NOFOLLOW', 'LABWC_PAYLOAD_'))
    for module in ('native_sandbox_process.nim', 'native_veth_policy.nim', 'native_credential_gate.nim', 'native_child_process.nim', 'native_deadlines.nim'):
        assert module in recipe and module in publisher
    assert '--dispatch-generic' not in (native / 'entrypoints/session_dispatch.nim').read_text()
    assert '--dispatch-generic' not in generic_worker and 'proc submitGeneric*' in dispatch
    assert 'registeredApplication(actual)' in generic_worker and 'profile.privacyCandidates' in generic_worker
    assert 'configuredApplication(actual)' in generic_worker and 'admitted.mode=="temporary"' in generic_worker
    assert 'credentialTransaction(credentialPaths,uint32(getuid()),cancel)' in generic_worker
    assert 'spawnOwned(argv,environment,[],false,stdio=addr streams)' in generic_worker
    assert 'pollUntil([cancel,child.monitor],-1)' in generic_worker
    assert 'retireChildUntil(child,deadlineAfter(timeout)' in generic_worker
    assert all(flag in generic_worker for flag in ('"--die-with-parent"','"--unshare-pid"','"--unshare-user"','"--clearenv"','"--cap-drop","ALL"'))
    package = TARGET / 'usr/local/lib/desktop/python3/dist-packages/labwc_managed_app'
    manifest = (ROOT / 'd-i/debian/scripts/desktop/components/apps.sh').read_text()
    assert '\ngeneric.py\n' not in manifest
    assert 'ALL_MODULES = CORE_MODULES' in (package / 'integrity.py').read_text()
    assert not (package / 'bootstrap.py').exists() and not (package / 'generic.py').exists()
    print('PASS: native generic preparation owner, bounded discovery and temporary lifecycle, no installed Python generic entrypoint')
    assert all(not (TARGET / f'usr/local/bin/desktop/labwc-{kind}-app').exists() for kind in ('wayland','electron'))
    assert 'app.lua.template' not in (native / 'application/preferences.nim').read_text()
    policy_inputs = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'action_policy_inputs')
    assert 'app.lua.template' not in ast.unparse(policy_inputs)
    print('PASS: native owner build wiring, private entrypoint boundary, explicit environment submission and documentation-only template')
    profiles = ROOT / 'd-i/debian/hosts/profiles'
    defaults = (TARGET / 'etc/labwc/managed-apps/defaults.lua').read_text()
    assert 'mode = "intel"' in defaults and 'cpu_weight = 100' in defaults and 'timeout_stop_sec = 20' in defaults
    discovery = (native / 'session/discovery.nim').read_text()
    assert 'optionalApplicationFromDesktop' in discovery and 'genericDesktopCommand' in discovery
    assert 'genericPreferences' in discovery and 'genericLaunchMode(preferences,requested)' in dispatch
    assert 'preferences.transient)' in dispatch
    assert 'reconcile_dock_projection()' in SOURCE.read_text()
    dock_unit = (TARGET / 'etc/skel-desktop/.config/systemd/user/crystal-dock.service').read_text()
    assert 'Environment=XDG_DATA_DIRS=__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/labwc-dock:' in dock_unit
    for directory in (TARGET, ROOT / 'd-i/debian/scripts', profiles):
        for path in directory.rglob('*'):
            if not path.is_file() or path.is_symlink() or path.suffix in {'.md', '.tsv'}:
                continue
            try:
                text = path.read_text()
            except UnicodeError:
                continue
            assert not re.search(r'labwc-(?:wayland|electron)-app\b|LABWC_[A-Z]+_APP_DEFAULT_(?:EXEC|MODE)\b|--generic=(?:wayland|electron)', text), path
    print('PASS: unified Lua defaults, native identity and generic scheduling contract, retired settings and public flags absent')
    print('PASS: seven Crystal Dock projection field-code cases and unsafe desktop path rejection')
    print('PASS: nine literal Exec operand cases, metadata, idempotence, policy actions, unmanaged/hidden/terminal entries, aliases, and account publication separation')

    # Audited remediation contracts (A01-A06: D01-D17, P01-P07)
    sandbox_adm = (native / 'application/sandbox_admission.nim').read_text()
    assert 'networkDirect' not in sandbox_adm and 'networkDelegated' in sandbox_adm
    fam_args = (native / 'adapters/family_arguments.nim').read_text()
    assert 'of familyWpe:' in fam_args
    pgate = (native / 'entrypoints/payload_gate.nim').read_text()
    assert 'discard posix.close(authFd)' not in pgate
    gen_adapter = (native / 'adapters/generic.nim').read_text()
    assert '--use-vulkan=native' in gen_adapter and '--use-webgpu-adapter=vulkan' in gen_adapter
    wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text()
    assert 'deny @{HOME}/** rwk,' not in wa_aa
    assert wa_aa.count('#include <abstractions/bwrap-common>') == 1
    assert 'profile labwc-app//' not in wa_aa and 'profile labwc-webapp-bwrap ' in wa_aa
    assert not any(
        re.search(r'\bunix\b', ln) and 'peer=' in ln and
        re.search(r'\b(create|shutdown|setattr|getattr|bind|listen|setopt|getopt)\b', ln)
        for ln in wa_aa.splitlines()
    )
    assert 'owner @{HOME}/** r,\n  owner @{HOME}/.config/labwc-webapp-manager/' not in wa_aa
    dw_aa = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
    assert 'webapp-profiles.json r,' in dw_aa
    wa_sup = (native / 'application/webapp_supervisor.nim').read_text()
    assert '"--bind", stateDir,' not in wa_sup
    assert 'webkitDataDir' in wa_sup and 'ws_is_owned_socket' in wa_sup and 'purgeChildDirExact' in wa_sup
    assert 'removeDir(ephemeralDir)' not in wa_sup
    for no_sleep_path in (
        native / 'web-apps/manager_control.c',
        native / 'application/preferences_eval.c',
        native / 'application/persistent_resources.nim',
    ):
        assert 'nanosleep(' not in no_sleep_path.read_text(), no_sleep_path
    wa_unit = (TARGET / 'etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service').read_text()
    assert 'Type=notify' in wa_unit and 'NoNewPrivileges=no' in wa_unit
    assert 'NoNewPrivileges=yes' not in wa_unit and 'ReadWritePaths=%h %t' not in wa_unit
    user_cfg = (ROOT / 'd-i/debian/scripts/desktop/components/user-config.sh').read_text()
    assert '.local/share/icons/hicolor/128x128/apps' in user_cfg
    assert 'reconcile single-connector Waybar config includes' in user_cfg
    print('PASS: audited managed-apps and web-apps remediation contracts (A01-A06)')

    # Managed-stack audit remediation contracts (R01-R06: F01-F18)
    disp = (native / 'session/dispatch.nim').read_text()
    assert 'eff.hasKey(memoryMax)' in disp and 'eff.hasKey(startTimeout)' in disp and 'eff.hasKey(stopTimeout)' in disp
    assert 'eff.hasKey(memoryMaxBytes)' not in disp and 'eff.hasKey(startTimeoutSec)' not in disp and 'eff.hasKey(stopTimeoutSec)' not in disp
    tpub = (ROOT / 'd-i/debian/scripts/common/modules/target-publication.sh').read_text()
    assert 'native_inventory_label=web-apps' in tpub
    assert 'installer_target_ownership_forget "$native_stage/native_webapp_prepare.nim"' in tpub
    assert 'native_webapp_runtime_policy.nim native_webapp_control_ipc.nim native_webapp_supervisor.nim' in tpub
    av_aa = (TARGET / 'etc/apparmor.d/desktop/app-veth.tmpl').read_text()
    assert 'webapp-profiles.json' in av_aa and '.webapp-profiles.json.tmp.*' in av_aa and 'labwc-webapp-manager' in av_aa
    assert 'resolved.conf.d/90-labwc-managed-network.conf rwl,' in av_aa
    assert 'resolved.conf.d/#*{, (deleted)}" rwl,' in av_aa
    broker = (native / 'networking/managed_veth_broker.nim').read_text()
    assert 'discard schemaGeneration.writeWebAppNetworkProjection' not in broker
    assert 'owner @{HOME}/.config/labwc/web-apps/applications.d/*.lua r,' in dw_aa
    assert 'owner @{HOME}/.local/state/labwc/web-apps/pending r,' in dw_aa
    assert 'owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}exec w,' in wa_aa
    assert wa_aa.count('deny @{HOME}/.{ssh,gnupg,password-store,aws,kube}/** rwk,') >= 2
    gpu_sel = (native / 'hardware/gpu_selection.nim').read_text()
    assert 'proc resolveVulkanIcd*' in gpu_sel and '"VK_DRIVER_FILES"' in gpu_sel and '"VK_ICD_FILENAMES"' in gpu_sel
    mng = (native / 'networking/managed_network_generation.nim').read_text()
    assert 'proc firewallAllowsLan*' in mng and 'p.firewall == "browser_lan"' not in mng
    pod = (native / 'app-veth-podman.nim').read_text()
    assert 'nanosleep(' not in pod and 'SYS_pidfd_send_signal' in pod
    eng = (native / 'web-apps/engine_wpe.c').read_text()
    assert 'webkit_settings_set_enable_media(settings, TRUE)' in eng and 'file_chooser_ctx_unref' in eng and 'download_ctx_unref' in eng
    assert 'if mutating: r.recover()' in (native / 'web-apps/manager_model.nim').read_text()
    assert 'if mutating: r.recover()' in (native / 'web-apps/cli_main.nim').read_text()
    mmain = (native / 'web-apps/manager_main.nim').read_text()
    assert 'jobsCond' in mmain and 'repliesSpaceCond' in mmain and 'replies.trySend' not in mmain
    assert 'curState == "closing"' in (native / 'web-apps/manager_control.nim').read_text()
    gtk_c = (native / 'web-apps/manager_gtk.c').read_text()
    assert 'm->clone_dlg' in gtk_c and '"explicit_permissions"' in gtk_c and '"administrator_denied"' in gtk_c
    print('PASS: managed-stack audit remediation contracts (R01-R06: F01-F18)')

    # Forky install-readiness & Waybar remediation contracts (W01-W05: D01-D12)
    fb = (ROOT / 'd-i/debian/scripts/firstboot/04-validation.sh.tmpl').read_text()
    assert '"__THEME_|__INSTALLER_"' not in fb and '[_][_]THEME_|[_][_]INSTALLER_' in fb
    tassets = (ROOT / 'd-i/debian/scripts/desktop/components/target-assets.sh').read_text()
    assert "grep -qE '__THEME_|__INSTALLER_'" not in tassets
    assert 'unresolved theme token in labwc-webapp-manager/style.css' in tassets
    assert 'peer=(label=labwc)' not in wa_aa and wa_aa.count('peer=(label=labwc-compositor)') >= 3
    assert wa_aa.count('pipewire-0.3/** mr,') >= 2 and wa_aa.count('spa-0.2/** mr,') >= 2
    assert wa_aa.count('deny __INSTALLER_PATH_DIR_DEV__/snd/{,**} rwklm,') >= 2
    assert '__INSTALLER_PATH_DIR_ETC__/pipewire' in wa_sup and '("GST_REGISTRY_FORK", "no")' in wa_sup
    assert 'matchesConfinementBase(lbl, "labwc-app")' in disp
    assert 'resolveVulkanIcd(' in generic_worker and 'gpuEnvironment(' in generic_worker
    for core_p in (native / 'core/child_process.nim', native / 'core/sandbox_process.nim'):
        assert 'sleep(int(' not in core_p.read_text() and 'signalfd(' in core_p.read_text(), core_p
    wa_css = (TARGET / 'etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl').read_text()
    assert '__THEME_CALENDAR_POPUP_' not in wa_css and '__THEME_WEBAPP_MANAGER_ROOT_BACKGROUND_COLOR__' in wa_css
    app_aa = (TARGET / 'etc/apparmor.d/desktop/labwc-appearance').read_text()
    assert 'labwc-webapp-manager/style.css' in app_aa
    print('PASS: Forky install-readiness & Waybar remediation contracts (W01-W05: D01-D12)')


if __name__ == '__main__':
    main()

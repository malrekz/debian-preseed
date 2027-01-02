"""W01-W09 Web Apps Manager source-contract regression suite (Forky desktop only).

Verifies packaging/suite isolation, ELF/link-order rules, signal-driven zero-polling
invariants, fail-closed admission/supervision/network/D-Bus/AppArmor contracts,
WPE 2.54+ ABI hygiene, GTK4 Layer Shell UX, and Waybar right-release gating
without executing compilers, target binaries, or network operations.
"""
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

NATIVE = ROOT / 'd-i/debian/scripts/native'
WEBAPPS = NATIVE / 'web-apps'
TARGET = ROOT / 'd-i/debian/hooks/target'
SCRIPTS = ROOT / 'd-i/debian/scripts'


class WebAppContractRegression(unittest.TestCase):
    def test_w01_build_inventory_and_dependency_hygiene(self):
        tsv = (WEBAPPS / 'build-inputs.tsv').read_text(encoding='utf-8').splitlines()
        by_owner = {}
        for line in tsv:
            owner, src, dst = line.split('\t')
            by_owner.setdefault(owner, set()).add(dst)
        self.assertEqual(set(by_owner), {'webapp-cli', 'webapp-manager', 'webapp-runtime'})
        self.assertIn('web-apps/icon_store.c', by_owner['webapp-cli'])
        self.assertIn('web-apps/icon_store.c', by_owner['webapp-manager'])
        self.assertIn('web-apps/predefined.nim', by_owner['webapp-cli'])
        self.assertIn('web-apps/predefined.nim', by_owner['webapp-manager'])
        self.assertIn('web-apps/manager_control.c', by_owner['webapp-manager'])
        # Runtime must never include GTK, LuaJIT literal evaluator, icon store, or predefined catalog.
        self.assertNotIn('web-apps/icon_store.c', by_owner['webapp-runtime'])
        self.assertNotIn('web-apps/predefined.nim', by_owner['webapp-runtime'])
        self.assertNotIn('web-apps/literal.nim', by_owner['webapp-runtime'])
        self.assertNotIn('web-apps/manager_gtk.c', by_owner['webapp-runtime'])

        recipe = (NATIVE / 'build-waybar-run.py').read_text(encoding='utf-8')
        # GTK4 layer-shell must be linked before GTK4 and Wayland client.
        self.assertIn("'webapp-manager': ('web-apps/manager_main.nim', 'labwc-webapp-manager', ('gtk4-layer-shell-0', 'gtk4'", recipe)
        self.assertIn("needed.index(layer) > needed.index(name)", recipe)
        self.assertIn("libWPEWebKit-2.0.so.1", recipe)

    def test_w02_icon_pipeline_and_cli_fail_closed(self):
        icon_c = (WEBAPPS / 'icon_store.c').read_text(encoding='utf-8')
        self.assertIn('ICON_MAX_DIM    2048U', icon_c)
        self.assertIn('ICON_OUT_DIM    128U', icon_c)
        self.assertIn('RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS', icon_c)
        self.assertIn('png_set_user_limits(png_ptr, ICON_MAX_DIM, ICON_MAX_DIM)', icon_c)
        self.assertIn('cinfo.image_width > ICON_MAX_DIM', icon_c)
        self.assertIn('WebPGetInfo', icon_c)
        self.assertIn('WebPDecodeRGBAInto', icon_c)
        self.assertNotIn('WebPDecodeRGBA(', icon_c)
        self.assertNotIn('gdk_pixbuf', icon_c)
        self.assertNotIn('rsvg', icon_c)

        cli = (WEBAPPS / 'cli_main.nim').read_text(encoding='utf-8')
        for verb in ('"launch"', '"status"', '"stop"', '"restart"', '"remove"',
                     '"seed-defaults"', '"clear-cache"', '"clear-cookies"',
                     '"reset-permissions"', '"clear-site-data"', '"update-icon"', '"logs"'):
            self.assertIn(verb, cli)
        predef = (WEBAPPS / 'predefined.nim').read_text(encoding='utf-8')
        for slug in ('gemini-business', 'gemini-personal', 'antigravity', 'google-cloud',
                     'google-workspace', 'google-gmail', 'chatgpt', 'gitlab', 'github', 'linkedin'):
            self.assertIn(f'id: "{slug}"', predef)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app', cli)
        self.assertNotIn('labwc-webapp-runtime', cli)
        self.assertIn('inotify_init1', cli)
        self.assertIn('SYS_pidfd_open', cli)
        self.assertIn('--confirm-purge', cli)

    def test_w03_w04_w05_supervision_network_portals_and_apparmor(self):
        sup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('writer.lock', sup)
        self.assertIn('webapp-session-bus', sup)
        self.assertIn('aaExecBin, "--profile=labwc-webapp-bwrap", "--", bwrapBin', sup)
        self.assertIn('labwc-webapp-bwrap//&labwc-webapp-runtime', sup)
        self.assertIn('ws_acquire_writer_lock', sup)
        self.assertIn('"XDG_SESSION_TYPE=wayland"', sup)
        self.assertIn('closeOwned(ctrlPair[0])', sup)

        gate = (NATIVE / 'entrypoints/payload_gate.nim').read_text(encoding='utf-8')
        self.assertIn('matchesConfinementBase(wlbl, "labwc-webapp-bwrap")', gate)
        self.assertNotIn('--profile=labwc-app//webapp-runtime', gate)
        self.assertNotIn('aaExecPath', gate)
        self.assertIn('WEBKIT_', gate)
        self.assertIn('WPE_', gate)

        webapp_lua = (TARGET / 'etc/labwc/managed-apps/applications.d/webapp.lua').read_text(encoding='utf-8')
        self.assertIn('profile = "browser"', webapp_lua)
        self.assertIn('allowed_profiles', webapp_lua)
        self.assertNotIn('profile = "direct"', webapp_lua)
        self.assertNotIn('profile = "browser_lan"', webapp_lua)

        aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        for profile in ('profile labwc-webapp-supervisor ',
                        'profile labwc-webapp-dbus-proxy ',
                        'profile labwc-webapp-bwrap ',
                        'profile labwc-webapp-runtime ',
                        'profile labwc-webapp-wpe-aux ',
                        'profile labwc-webapp ',
                        'profile labwc-webapp-manager '):
            self.assertIn(profile, aa)
        # All web-apps profiles are top-level in web-apps.tmpl (no cross-file parent race)
        # and stack cleanly under Bubblewrap no_new_privs.
        self.assertNotIn('profile labwc-app//', aa)
        self.assertNotIn('webapp-wpe-bwrap', aa)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor mrix,', aa)
        self.assertIn('owner "/memfd:labwc-sandbox-args{, (deleted)}" rw,', aa)
        self.assertIn('rPx -> "labwc-webapp-bwrap//&labwc-webapp-runtime",', aa)
        self.assertIn('rPx -> "labwc-webapp-bwrap//&labwc-webapp-runtime//&labwc-webapp-wpe-aux",', aa)
        self.assertIn('deny __INSTALLER_PATH_DIR_USR__/bin/bwrap x,', aa)
        for line in aa.splitlines():
            if re.search(r'\bunix\b', line) and 'peer=' in line:
                self.assertNotRegex(
                    line,
                    r'\b(create|shutdown|setattr|getattr|bind|listen|setopt|getopt)\b',
                    f'invalid local-only unix access with peer conditional: {line}',
                )
        self.assertIn('deny network inet,', aa)
        self.assertIn('.webapp-write-*', aa)

        modes = (TARGET / 'etc/apparmor/desktop/modes.conf.tmpl').read_text(encoding='utf-8')
        self.assertIn('enforce if-executable web-apps __INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime', modes)

    def test_w06_wpe_254_abi_and_security_invariants(self):
        wpe = (WEBAPPS / 'engine_wpe.c').read_text(encoding='utf-8')
        self.assertIn('WEBKIT_CHECK_VERSION(2, 54, 0)', wpe)
        self.assertIn('wpe_display_wayland_new', wpe)
        self.assertIn('WPE_IS_TOPLEVEL_WAYLAND', wpe)
        self.assertIn('WEBKIT_TLS_ERRORS_POLICY_FAIL', wpe)
        self.assertIn('WPE_SETTING_DARK_MODE', wpe)
        self.assertIn('wpe_display_get_preferred_buffer_formats', wpe)
        self.assertIn('wpe_buffer_formats_get_n_groups', wpe)
        self.assertIn('#ifdef WEBKIT_IS_CLIPBOARD_PERMISSION_REQUEST', wpe)
        self.assertNotIn('wpe_display_get_preferred_dma_buf_formats', wpe)
        self.assertIn('webkit_website_data_manager_clear', wpe)
        self.assertIn('labwc-webapp-bwrap//&labwc-webapp-runtime (enforce)', wpe)
        self.assertIn('labwc-webapp-supervisor (enforce)', wpe)
        # WPEPlatform 2.54+ signals live on WPEView, not WPEToplevel; async download copy; error-page loop guard.
        self.assertIn('g_signal_connect(platform_view, "resized"', wpe)
        self.assertIn('g_signal_connect(platform_view, "toplevel-state-changed"', wpe)
        self.assertNotIn('g_signal_connect(top, "resized"', wpe)
        self.assertNotIn('g_signal_connect(top, "state-changed"', wpe)
        self.assertIn('g_file_copy_async', wpe)
        self.assertIn('showing_error_page', wpe)
        self.assertIn('g_object_ref(popup)', wpe)
        self.assertIn('webkit_settings_set_enable_html5_local_storage', wpe)
        # Zero GTK, WebKitGTK, Cog, or legacy WPE 1.0/fdo.
        for forbidden in ('gtk/gtk.h', 'webkitgtk', 'wpebackend-fdo', 'libwpe-1.0'):
            self.assertNotIn(forbidden, wpe.lower())

        reg = (WEBAPPS / 'registry.nim').read_text(encoding='utf-8')
        self.assertIn('revisionBytes("labwc-webapp-icon"', reg)
        self.assertIn('ownedIconRevision', reg)

    def test_w07_gtk4_layer_shell_overlay_and_zero_polling(self):
        gtk_c = (WEBAPPS / 'manager_gtk.c').read_text(encoding='utf-8')
        self.assertIn('GTK_LAYER_SHELL_LAYER_OVERLAY', gtk_c)
        self.assertIn('GTK_LAYER_SHELL_EDGE_TOP', gtk_c)
        self.assertIn('GTK_LAYER_SHELL_EDGE_RIGHT', gtk_c)
        self.assertIn('gtk_layer_set_exclusive_zone(GTK_WINDOW(w), -1)', gtk_c)
        self.assertIn('full_input_on_map', gtk_c)
        self.assertIn('gtk_widget_compute_bounds(m->panel, widget, &bounds)', gtk_c)
        self.assertIn('com.labwc.WebAppManager', gtk_c)
        self.assertIn('gtk_window_set_focus(m->window, NULL)', gtk_c)
        self.assertIn('set_dismiss_paused', gtk_c)
        self.assertIn('webapp_manager_run_consent', gtk_c)
        self.assertIn('explicit_bzero', gtk_c)
        self.assertNotIn('Typed JSON value', gtk_c)
        self.assertNotIn('adw_', gtk_c)
        # Verify GTK4 form schema keys and consent IPC align 1:1 with preferences.nim and webapp_supervisor.nim.
        for key in ('"screen_capture"', '"fullscreen"', '"gamepad"', '"upload"', '"download"',
                    '"start_timeout_sec"', '"stop_timeout_sec"', '"user-gesture"', '"remember"'):
            self.assertIn(key, gtk_c)
        for stale in ('"screen_share"', '"autoplay_media"', '"media_keys"', '"file_upload"',
                      '"downloads"', '"startup_timeout_seconds"', '"shutdown_timeout_seconds"',
                      '"download_limit_bytes"', '"allow_once"', '"allow_origin"'):
            self.assertNotIn(stale, gtk_c)

        self.assertIn('gtk_overlay_set_measure_overlay(GTK_OVERLAY(overlay), shell, FALSE);', gtk_c)
        self.assertIn('gtk_overlay_set_clip_overlay(GTK_OVERLAY(overlay), shell, TRUE);', gtk_c)

        ctrl_c = (WEBAPPS / 'manager_control.c').read_text(encoding='utf-8')
        self.assertIn('org.freedesktop.systemd1', ctrl_c)
        self.assertIn('StartUnit', ctrl_c)
        self.assertIn('JobRemoved', ctrl_c)
        self.assertIn('inotify_init1', ctrl_c)
        self.assertIn('SIGEV_THREAD_ID', ctrl_c)
        self.assertIn('pthread_sigmask', ctrl_c)
        self.assertIn('sigtimedwait', ctrl_c)
        self.assertIn('POLLERR | POLLHUP | POLLNVAL', ctrl_c)

        unit = (TARGET / 'etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service').read_text(encoding='utf-8')
        self.assertIn('Restart=no', unit)
        self.assertIn('Type=notify', unit)
        self.assertIn('NoNewPrivileges=no', unit)
        self.assertIn('Environment=GIO_USE_VFS=local', unit)
        self.assertIn('LimitCORE=0', unit)
        self.assertIn('UnsetEnvironment=', unit)
        self.assertNotIn('NoNewPrivileges=yes', unit)

    def test_w08_w09_waybar_forky_gating_and_trixie_unchanged(self):
        sys_tmpl = (TARGET / 'etc/skel-desktop/.config/waybar/modules/system.tmpl').read_text(encoding='utf-8')
        # Base template stays untouched so Trixie rendered JSON is byte-identical.
        self.assertNotIn('labwc-webapp-manager', sys_tmpl)

        renderers = (SCRIPTS / 'desktop/components/core-renderers.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('desktop_enable_waybar_webapps_route()', renderers)
        self.assertIn('installer_webapp_target_enabled || return 0', renderers)
        self.assertIn('on-click-right-release', renderers)

        wb_exec = (NATIVE / 'labwc-waybar-exec.nim').read_text(encoding='utf-8')
        self.assertIn('when defined(webappEnabled):', wb_exec)
        self.assertIn('isWebAppToggle', wb_exec)

        assets = (SCRIPTS / 'desktop/components/target-assets.sh').read_text(encoding='utf-8')
        self.assertIn('if installer_webapp_target_enabled; then', assets)
        self.assertIn('installer_compile_native_helper webapp-cli', assets)
        self.assertIn('installer_compile_native_helper webapp-manager', assets)
        self.assertIn('installer_compile_native_helper webapp-runtime', assets)
        self.assertLess(assets.index('desktop_enable_waybar_webapps_route'),
                        assets.index('installer_compile_native_helper waybar '))

        fb = (SCRIPTS / 'firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('desktop-webapps-native-runtime', fb)

    def test_w10_local_html_fixtures_present(self):
        fixtures = ROOT / 'd-i/debian/tests/fixtures/web-apps'
        for name in ('index.html', 'oauth-popup.html', 'mixed-content.html'):
            path = fixtures / name
            self.assertTrue(path.is_file(), f'missing local HTML fixture: {name}')
            self.assertGreater(path.stat().st_size, 64)

    def test_w11_audit_remediation_a01_through_a06(self):
        # A01: build/ABI & generic Vulkan/WebGPU parity
        sandbox_adm = (NATIVE / 'application/sandbox_admission.nim').read_text(encoding='utf-8')
        self.assertNotIn('networkDirect', sandbox_adm)
        self.assertIn('networkDelegated', sandbox_adm)
        fam_args = (NATIVE / 'adapters/family_arguments.nim').read_text(encoding='utf-8')
        self.assertIn('of familyWpe:', fam_args)
        pgate = (NATIVE / 'entrypoints/payload_gate.nim').read_text(encoding='utf-8')
        self.assertNotIn('discard posix.close(authFd)', pgate)
        gen = (NATIVE / 'adapters/generic.nim').read_text(encoding='utf-8')
        self.assertIn('--use-vulkan=native', gen)
        self.assertIn('--use-webgpu-adapter=vulkan', gen)

        # A02: AppArmor confinement, stateDir isolation, PipeWire S_ISSOCK, SO_PEERSEC, read-only snapshot
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        self.assertNotIn('deny @{HOME}/** rwk,', wa_aa)
        self.assertEqual(wa_aa.count('#include <abstractions/bwrap-common>'), 1)
        self.assertIn('systemd/notify w,', wa_aa)
        dw_aa = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text(encoding='utf-8')
        self.assertIn('webapp-profiles.json r,', dw_aa)
        sup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertNotIn('"--bind", stateDir,', sup)
        self.assertIn('webkitDataDir', sup)
        self.assertIn('ws_is_owned_socket', sup)
        self.assertIn('purgeChildDirExact', sup)
        self.assertNotIn('removeDir(ephemeralDir)', sup)
        self.assertIn('drainRuntimeNonBlocking', sup)
        reg = (WEBAPPS / 'registry.nim').read_text(encoding='utf-8')
        self.assertIn('recoverIfWritable = false', reg)
        ctrl_ipc = (WEBAPPS / 'control_ipc.nim').read_text(encoding='utf-8')
        self.assertIn('wc_peer_label_allowed', ctrl_ipc)
        self.assertIn('wc_probe_batch', ctrl_ipc)
        self.assertIn('wc_remaining_ms', ctrl_ipc)
        self.assertIn('sdevs[WC_PROBE_BATCH_MAX]', ctrl_ipc)
        self.assertIn('matchesPrefixCI', ctrl_ipc)
        self.assertIn('SYS_pidfd_send_signal', ctrl_ipc)

        # A03: WPE 2.54 maintenance, resource limits, popups=ask, strict JSON, async cleanup
        eng = (WEBAPPS / 'engine_wpe.c').read_text(encoding='utf-8')
        self.assertIn('PENDING_POPUP', eng)
        self.assertIn('json_find_value', eng)
        self.assertIn('extract_json_bool', eng)
        self.assertIn('on_live_clear_done', eng)
        self.assertIn('active_choosers', eng)
        self.assertIn('active_downloads', eng)
        self.assertIn('active_maint', eng)
        self.assertIn('explicit_bzero(pass, sizeof pass)', eng)
        self.assertIn('MSG_DONTWAIT | MSG_CMSG_CLOEXEC', eng)
        self.assertIn('if (engine.peer_id) { g_source_remove(engine.peer_id); engine.peer_id = 0; }', eng)
        self.assertIn('g_dbus_connection_flush_sync', eng)
        self.assertIn('WPE_TOPLEVEL_STATE_ACTIVE', eng)
        self.assertGreaterEqual(eng.count('cookies.sqlite'), 2)
        self.assertGreaterEqual(eng.count('block-all-mixed-content'), 2)
        disp = (NATIVE / 'session/dispatch.nim').read_text(encoding='utf-8')
        self.assertIn('TimeoutStartSec=', disp)
        prefs = (WEBAPPS / 'preferences.nim').read_text(encoding='utf-8')
        self.assertIn('unavailableRuntimeSettings', prefs)

        # A04: zero nanosleep polling, Type=notify, async GTK4 control peers, stat cache
        for p in (WEBAPPS / 'manager_control.c', NATIVE / 'application/preferences_eval.c',
                  NATIVE / 'application/persistent_resources.nim'):
            self.assertNotIn('nanosleep(', p.read_text(encoding='utf-8'), str(p))
        unit = (TARGET / 'etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service').read_text(encoding='utf-8')
        self.assertIn('Type=notify', unit)
        self.assertNotIn('ReadWritePaths=%h %t', unit)
        gtk_c = (WEBAPPS / 'manager_gtk.c').read_text(encoding='utf-8')
        self.assertIn('webapp_mgr_sd_notify', gtk_c)
        self.assertIn('peer_verify_seqpacket', gtk_c)
        self.assertIn('on_control_peer_io', gtk_c)
        self.assertIn('on_consent_fd_hup', gtk_c)
        app_prefs = (NATIVE / 'application/preferences.nim').read_text(encoding='utf-8')
        self.assertIn('prefStatKeyRaw', app_prefs)

        # A05: form inheritance, null clear, Clone modal, icon cache in-place replacement
        self.assertIn('should_emit_pref', gtk_c)
        self.assertIn('"user_agent":null', gtk_c)
        self.assertIn('on_clone_clicked', gtk_c)
        self.assertIn('existing_id_slot', gtk_c)

        # A06: theme render guard, user-config icon prune & reconciliation, firstboot checks
        assets = (SCRIPTS / 'desktop/components/target-assets.sh').read_text(encoding='utf-8')
        self.assertIn('unresolved theme token in labwc-webapp-manager/style.css', assets)
        user_cfg = (SCRIPTS / 'desktop/components/user-config.sh').read_text(encoding='utf-8')
        self.assertIn('.local/share/icons/hicolor/128x128/apps', user_cfg)
        fb = (SCRIPTS / 'firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('desktop-webapp-style-rendered', fb)
        self.assertIn('desktop-webapp-manager-notify', fb)

    def test_w12_managed_stack_audit_f01_through_f18(self):
        # F01: exact WebSetting enum members in dispatch.nim
        disp = (NATIVE / 'session/dispatch.nim').read_text(encoding='utf-8')
        for good in ('eff.hasKey(memoryMax)', 'eff.hasKey(startTimeout)', 'eff.hasKey(stopTimeout)'):
            self.assertIn(good, disp)
        for bad in ('eff.hasKey(memoryMaxBytes)', 'eff.hasKey(startTimeoutSec)', 'eff.hasKey(stopTimeoutSec)'):
            self.assertNotIn(bad, disp)

        # F02: target-publication.sh forgets all staged native_webapp_* inputs and fixes inventory label
        tpub = (SCRIPTS / 'common/modules/target-publication.sh').read_text(encoding='utf-8')
        self.assertIn('native_inventory_label=web-apps', tpub)
        self.assertIn('installer_target_ownership_forget "$native_stage/native_webapp_prepare.nim"', tpub)
        self.assertIn('native_webapp_runtime_policy.nim native_webapp_control_ipc.nim native_webapp_supervisor.nim', tpub)

        # F04: app-veth.tmpl projection write + manager peer; broker fail-closed
        av_aa = (TARGET / 'etc/apparmor.d/desktop/app-veth.tmpl').read_text(encoding='utf-8')
        self.assertIn('webapp-profiles.json', av_aa)
        self.assertIn('.webapp-profiles.json.tmp.*', av_aa)
        self.assertIn('labwc-webapp-manager', av_aa)
        self.assertIn('resolved.conf.d/90-labwc-managed-network.conf rwl,', av_aa)
        self.assertIn('resolved.conf.d/#*{, (deleted)}" rwl,', av_aa)
        broker = (NATIVE / 'networking/managed_veth_broker.nim').read_text(encoding='utf-8')
        self.assertNotIn('discard schemaGeneration.writeWebAppNetworkProjection', broker)

        # F05/F06/F07/F08: AppArmor openat2 traversal, openRegistrySnapshot, signal/ptrace peers, secret denials
        dw_aa = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text(encoding='utf-8')
        self.assertIn('owner @{HOME}/.config/labwc/web-apps/applications.d/*.lua r,', dw_aa)
        self.assertIn('owner @{HOME}/.local/state/labwc/web-apps/pending r,', dw_aa)
        self.assertIn('labwc-webapp,labwc-webapp-manager', dw_aa)
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        self.assertIn('owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}exec w,', wa_aa)
        self.assertIn('owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}current r,', wa_aa)
        self.assertIn('ptrace (readby) peer=app-veth-native,', wa_aa)
        self.assertGreaterEqual(wa_aa.count('deny @{HOME}/.{ssh,gnupg,password-store,aws,kube}/** rwk,'), 2)
        reg = (WEBAPPS / 'registry.nim').read_text(encoding='utf-8')
        self.assertIn('proc openRegistrySnapshot*(account: DesktopAccount): Registry =', reg)
        for caller in (NATIVE / 'session/dispatch.nim', NATIVE / 'application/webapp_prepare.nim',
                       NATIVE / 'application/webapp_supervisor.nim'):
            self.assertIn('openRegistrySnapshot(account)', caller.read_text(encoding='utf-8'), str(caller))

        # F09: Vulkan ICD validation & pinning + AppArmor abstraction
        gpu = (NATIVE / 'hardware/gpu_selection.nim').read_text(encoding='utf-8')
        self.assertIn('proc resolveVulkanIcd*', gpu)
        self.assertIn('"VK_DRIVER_FILES"', gpu)
        self.assertIn('"VK_ICD_FILENAMES"', gpu)
        gpu_aa = (TARGET / 'etc/apparmor.d/desktop/abstractions/native-gpu-selection').read_text(encoding='utf-8')
        self.assertIn('__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d/{,*.json} r,', gpu_aa)

        # F10: Schema 2 LAN access derivation without hardcoded firewall name
        mng = (NATIVE / 'networking/managed_network_generation.nim').read_text(encoding='utf-8')
        self.assertIn('proc firewallAllowsLan*', mng)
        self.assertNotIn('p.firewall == "browser_lan"', mng)

        # F11: app-veth-podman.nim zero nanosleep + pidfd_send_signal
        pod = (NATIVE / 'app-veth-podman.nim').read_text(encoding='utf-8')
        self.assertNotIn('nanosleep(', pod)
        self.assertIn('SYS_pidfd_send_signal', pod)

        # F12/F13: WPE autoplay media enabled, refcounted async portal contexts, popup focus audio
        eng = (WEBAPPS / 'engine_wpe.c').read_text(encoding='utf-8')
        self.assertIn('webkit_settings_set_enable_media(settings, TRUE)', eng)
        self.assertNotIn('g_strcmp0(cfg->autoplay, "deny") != 0', eng)
        self.assertIn('file_chooser_ctx_unref', eng)
        self.assertIn('download_ctx_unref', eng)
        self.assertIn('g_signal_connect(pv, "toplevel-state-changed"', eng)

        # F15: read-only registry calls never recover()
        for src in (WEBAPPS / 'manager_model.nim', WEBAPPS / 'cli_main.nim'):
            text = src.read_text(encoding='utf-8')
            self.assertIn('if mutating: r.recover()', text, str(src))

        # F16: Lock+Cond worker queues and closing-state toggle wait
        mmain = (WEBAPPS / 'manager_main.nim').read_text(encoding='utf-8')
        self.assertIn('jobsCond', mmain)
        self.assertIn('repliesSpaceCond', mmain)
        self.assertNotIn('replies.trySend', mmain)
        mctrl = (WEBAPPS / 'manager_control.nim').read_text(encoding='utf-8')
        self.assertIn('curState == "closing"', mctrl)

        # F17: GTK4 Clone dialog tracking, permission inheritance/admin_denied, guarded GSource teardown
        gtk_c = (WEBAPPS / 'manager_gtk.c').read_text(encoding='utf-8')
        self.assertIn('m->clone_dlg', gtk_c)
        self.assertIn('"explicit_permissions"', gtk_c)
        self.assertIn('"administrator_denied"', gtk_c)
        self.assertIn('j_array_has_str', gtk_c)
        self.assertIn('if (m.s_comp) { g_source_remove(m.s_comp); m.s_comp = 0; }', gtk_c)
        self.assertIn('if (ctx.c_hup) { g_source_remove(ctx.c_hup); ctx.c_hup = 0; }', gtk_c)

        # F18: Waybar config reconciliation and firstboot validation checks
        ucfg = (SCRIPTS / 'desktop/components/user-config.sh').read_text(encoding='utf-8')
        fb = (SCRIPTS / 'firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('reconcile single-connector Waybar config includes', ucfg)
        self.assertIn('desktop-webapp-network-projection', fb)
        self.assertIn('desktop-webapp-gst-pipewire', fb)
        self.assertIn('NoNewPrivileges=no', fb)

    def test_forky_install_readiness_d01_through_d12(self):
        # D01 & D05: zero malformed placeholder fragments in 04-validation.sh.tmpl, post-flush style check in target-assets.sh
        fb = (SCRIPTS / 'firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertNotIn('"__THEME_|__INSTALLER_"', fb)
        self.assertIn('[_][_]THEME_|[_][_]INSTALLER_', fb)
        self.assertIn('desktop-webapp-apparmor-compositor-pipewire', fb)
        self.assertIn('desktop-waybar-battery-cursor', fb)
        self.assertIn('desktop-waybar-box-hover-css', fb)
        assets = (SCRIPTS / 'desktop/components/target-assets.sh').read_text(encoding='utf-8')
        self.assertNotIn("grep -qE '__THEME_|__INSTALLER_'", assets)
        self.assertNotIn('apply_placeholder_map_to_target "$TARGET_ROOT', assets)
        flush_idx = assets.index('desktop_render_waybar_style')
        check_idx = assets.index('unresolved theme token in labwc-webapp-manager/style.css')
        self.assertGreater(check_idx, flush_idx)

        # D03 & D04: Waybar 0.16.0 box:hover > selectors and battery cursor
        wb = TARGET / 'etc/skel-desktop/.config/waybar'
        self.assertIn('"cursor": true', (wb / 'modules/battery.tmpl').read_text(encoding='utf-8'))
        for css_rel in ('style-common.css.tmpl', 'style/menu.css.tmpl', 'style/tomat.css.tmpl',
                        'style/wayscriber.css.tmpl', 'style/taskview.css.tmpl', 'style/apps.css.tmpl',
                        'style/battery.css.tmpl', 'style/system.css.tmpl', 'style/notifications.css.tmpl',
                        'style/lock.css.tmpl', 'style/power.css.tmpl'):
            self.assertIn('box:hover >', (wb / css_rel).read_text(encoding='utf-8'), css_rel)

        # D06, D07, D08: web-apps AppArmor compositor peer, PipeWire/SPA rules, /etc/pipewire mount, GST_REGISTRY_FORK, dispatch confinement
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        self.assertNotIn('peer=(label=labwc)', wa_aa)
        self.assertGreaterEqual(wa_aa.count('peer=(label=labwc-compositor)'), 3)
        self.assertGreaterEqual(wa_aa.count('pipewire-0.3/** mr,'), 2)
        self.assertGreaterEqual(wa_aa.count('spa-0.2/** mr,'), 2)
        self.assertGreaterEqual(wa_aa.count('deny __INSTALLER_PATH_DIR_DEV__/snd/{,**} rwklm,'), 2)
        self.assertGreaterEqual(wa_aa.count('deny __INSTALLER_PATH_DIR_DEV__/sound/{,**} rwklm,'), 2)
        self.assertIn('__INSTALLER_PATH_DIR_PROC__/[0-9]*/ns/{mnt,user,ipc,uts} r,', wa_aa)
        self.assertIn('/{mnt,user,ipc,uts}:\\[[0-9]*\\] r,', wa_aa)
        dw_aa = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text(encoding='utf-8')
        qb_profile = dw_aa.split('profile labwc-qbittorrent ', 1)[1].split('\n}', 1)[0]
        self.assertIn('@{PROC}/[0-9]*/ns/{mnt,user,ipc,uts} r,', qb_profile)
        self.assertIn('/{mnt,user,ipc,uts}:\\[[0-9]*\\] r,', qb_profile)
        sup_nim = (NATIVE / 'application/supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('selected.brokerDns = "-"', sup_nim)
        self.assertIn('selected.brokerDnsMode = "none"', sup_nim)
        self.assertIn('"--unshare-ipc", "--unshare-uts"', sup_nim)
        pref_c = (NATIVE / 'application/preferences_eval.c').read_text(encoding='utf-8')
        self.assertIn('#define SCAN_STRING_LIMIT ARG_LIMIT', pref_c)
        sup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/pipewire', sup)
        self.assertIn('("GST_REGISTRY_FORK", "no")', sup)
        disp = (NATIVE / 'session/dispatch.nim').read_text(encoding='utf-8')
        self.assertIn('matchesConfinementBase(lbl, "labwc-app")', disp)

        # D09 & D10: generic_prepare.nim Vulkan ICD pinning; core process helpers zero sleep()
        gprep = (NATIVE / 'application/generic_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('resolveVulkanIcd(', gprep)
        self.assertIn('gpuEnvironment(', gprep)
        for core_p in (NATIVE / 'core/child_process.nim', NATIVE / 'core/sandbox_process.nim'):
            text = core_p.read_text(encoding='utf-8')
            self.assertNotIn('sleep(int(', text, str(core_p))
            self.assertIn('signalfd(', text, str(core_p))

        # D12: dedicated WEBAPP_MANAGER_* tokens (zero CALENDAR_POPUP_* in webapp style) & labwc-appearance registration
        wa_css = (TARGET / 'etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl').read_text(encoding='utf-8')
        self.assertNotIn('__THEME_CALENDAR_POPUP_', wa_css)
        self.assertIn('__THEME_WEBAPP_MANAGER_ROOT_BACKGROUND_COLOR__', wa_css)
        app_dir = NATIVE / 'labwc-appearance'
        self.assertIn('labwc-webapp-manager/style.css', (app_dir / 'registry.nim').read_text(encoding='utf-8'))
        self.assertIn('labwc-webapp-manager/style.css', (app_dir / 'journal.nim').read_text(encoding='utf-8'))
        self.assertIn('labwc-webapp-manager/style.css', (app_dir / 'anchor-sources.tsv').read_text(encoding='utf-8'))
        self.assertIn('webappManagerUnit', (app_dir / 'bounded_transport.nim').read_text(encoding='utf-8'))
        self.assertIn('webappManagerUnit', (app_dir / 'session_ops.nim').read_text(encoding='utf-8'))
        app_aa = (TARGET / 'etc/apparmor.d/desktop/labwc-appearance').read_text(encoding='utf-8')
        self.assertIn('labwc-webapp-manager/style.css', app_aa)

    def test_gpu_fallback_and_policy_self_test_contracts(self):
        # Same-layer explicit fallback authorization in generic_prepare self-test
        # and clean software-fallback stripping of stale GPU selectors.
        gprep = (NATIVE / 'application/generic_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('rendererExplicitInOverlay = true', gprep)
        self.assertIn('fallbackExplicitInOverlay = true', gprep)
        self.assertIn('vkImplicitFallbackPrefs', gprep)
        self.assertGreaterEqual(gprep.count('for name in gpuSelectorNames: fields.del(name)'), 2)

        # Web app preparation and supervision treat both software and cairo as
        # non-accelerated and guard discoverGpu() against fail-closed ValueError.
        wprep = (NATIVE / 'application/webapp_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('in ["software", "cairo"]', wprep)
        wsup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('notin ["software", "cairo"]', wsup)
        self.assertIn('managedPrefs.effectiveGraphics("opengl", managedMode)', wsup)
        self.assertIn('except ValueError:\n        if fallbackReject: reject("required GPU unavailable")', wsup)

        # All runtime application callers wrap discoverGpu() so explicit
        # gpu_fallback = "software" works on hosts without matching GPU nodes.
        nprep = (NATIVE / 'application/named_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('selection = discoverGpu(effective,gpuRoots,0)', nprep)
        self.assertIn('if not gfx.fallbackSoftware: raise', nprep)
        self.assertIn('if gfx.acceleration and (effective in ["intel","nvidia"] or gfx.vulkan) and not selection.available:', nprep)
        self.assertNotIn('elif gfx.vulkan:', nprep)
        for rel in ('application/supervisor.nim', 'application/torrent_session.nim', 'session/dispatch.nim'):
            text = (NATIVE / rel).read_text(encoding='utf-8')
            self.assertIn('except ValueError:', text, rel)
            self.assertIn('fallbackSoftware: raise', text, rel)

        # webapp_supervisor imports native_app_capabilities for LaunchMode enums.
        self.assertIn('native_app_capabilities', wsup)

        # Non-capturing probe helpers in managed_network_proxy_owner.nim avoid
        # nested-closure ClE_0 and uninitialized-result -Wmaybe-uninitialized
        # diagnostics under GCC 16.
        pown = (NATIVE / 'networking/managed_network_proxy_owner.nim').read_text(encoding='utf-8')
        self.assertIn('proc controlCurrent(context:ProxyProbeContext;', pown)
        self.assertIn('proc connectedTargetCurrent(context:ProxyProbeContext;', pown)
        self.assertIn('connectCookie:var uint64):bool =\n  result=false\n', pown)
        self.assertNotIn('proc controlCurrent():bool =', pown)
        self.assertNotIn('proc connectedTargetCurrent():bool =', pown)

        # Explicit C ABI calling convention on extern C bindings.
        dl = (NATIVE / 'transfer/download-manager.nim').read_text(encoding='utf-8')
        self.assertIn('{.importc: "transfer_policy", cdecl.}', dl)
        am = (NATIVE / 'transfer/archive-manager.nim').read_text(encoding='utf-8')
        self.assertIn('{.importc: "archive_mozlz4", cdecl.}', am)
        tc = (NATIVE / 'transfer/transfer_common.nim').read_text(encoding='utf-8')
        self.assertIn('{.push cdecl.}', tc)
        mbpf = (NATIVE / 'networking/managed_network_bpf.nim').read_text(encoding='utf-8')
        self.assertIn('{.push cdecl.}', mbpf)
        mboot = (NATIVE / 'networking/managed_network_bootstrap.nim').read_text(encoding='utf-8')
        self.assertIn('{.importc:"mn_dns_service6_ownership", cdecl.}', mboot)
        self.assertIn('{.importc:"mn_dns_service6_retire_probes", cdecl.}', mboot)

    def test_installer_audit_remediation_contracts(self):
        # Closed self-test tag diagnostics for app-launcher in both launcher and builder.
        al = (NATIVE / 'entrypoints/application_launcher.nim').read_text(encoding='utf-8')
        self.assertIn('stderr.writeLine("app-launcher self-test: " & failed.join(","))', al)
        builder = (NATIVE / 'build-waybar-run.py').read_text(encoding='utf-8')
        self.assertIn("('managed-veth-broker', 'managed-network-validate', 'app-launcher')", builder)

        # Direct-backend named overlays inherit defaults.lua safely while failing
        # closed on explicit overlay dbus/peripheral overrides; WPE allows portal-only notifications.
        peval = (NATIVE / 'application/preferences_eval.c').read_text(encoding='utf-8')
        self.assertIn('#define OFF_OVERLAY_FLAGS 305U', peval)
        prefs = (NATIVE / 'application/preferences.nim').read_text(encoding='utf-8')
        self.assertIn('offOverlayFlags = 305', prefs)
        self.assertIn('dbusExplicitInOverlay*, peripheralDenyExplicitInOverlay*: bool', prefs)
        self.assertIn('proc fallbackRejectedFor*', prefs)
        self.assertGreater(prefs.index('proc fallbackRejectedFor*'),
                           prefs.index('proc effectiveGraphics*'))
        self.assertIn('profile.family != familyWpe', prefs)
        pgate = (NATIVE / 'entrypoints/payload_gate.nim').read_text(encoding='utf-8')
        self.assertIn('if preferences.dbusExplicitInOverlay: quit(1)', pgate)

        # PurePrivacy-enabled overlays must not force opengl (which forbids PurePrivacy),
        # and tor-browser/qbittorrent/retroarch overlays must match Schema 2 invariants.
        apps_dir = TARGET / 'etc/labwc/managed-apps/applications.d'
        for overlay in sorted(apps_dir.glob('*.lua')):
            text = overlay.read_text(encoding='utf-8')
            if 'PurePrivacy = true' in text:
                self.assertIn('renderer = "auto"', text, overlay.name)
                self.assertNotIn('renderer = "opengl"', text, overlay.name)
        tor = (apps_dir / 'tor-browser.lua').read_text(encoding='utf-8')
        self.assertIn('["org.freedesktop.portal.Camera"] = false', tor)
        self.assertIn('["org.freedesktop.portal.Settings"] = false', tor)
        qbt = (apps_dir / 'qbittorrent.lua').read_text(encoding='utf-8')
        self.assertIn('document_portal = false', qbt)
        retro = (apps_dir / 'retroarch.lua').read_text(encoding='utf-8')
        self.assertIn('enabled = false', retro)
        self.assertIn('profile = "isolated"', retro)
        self.assertIn('proxy = "forbid"', retro)

        # Primary defaults mirror Waybar Web Apps route & webapp-manager CSS,
        # and account home ownership fixes intermediate directories such as ~/.local.
        renderers = (SCRIPTS / 'desktop/components/core-renderers.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('installer_capture_primary_default "$TARGET_ROOT$wb_abs" "$wb_abs" 0644', renderers)
        assets = (SCRIPTS / 'desktop/components/target-assets.sh').read_text(encoding='utf-8')
        self.assertIn('installer_capture_primary_default "$webapp_style_target"', assets)
        account = (SCRIPTS / 'late/account.sh').read_text(encoding='utf-8')
        self.assertIn('managed home path component is a symlink', account)

        # Generic, configured, torrent, discovery, and webapp graphics/env alignment.
        gprep = (NATIVE / 'application/generic_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('let probeMode = if mode in ["launch", "intel", "nvidia"]: mode else: "launch"', gprep)
        disp = (NATIVE / 'session/dispatch.nim').read_text(encoding='utf-8')
        self.assertIn('fields["QSG_RHI_BACKEND"]="software"', disp)
        self.assertIn('if not gfx.fallbackSoftware and (mode == "intel" or mode == "nvidia" or gfx.explicitRenderer): reject()', disp)
        self.assertIn('"LABWC_WAYBAR_STATE_BUTTON"', disp)
        cscope = (NATIVE / 'application/configured_scope.nim').read_text(encoding='utf-8')
        self.assertIn('validConfiguredVulkanIcds', cscope)
        self.assertIn('__VK_LAYER_NV_optimus', cscope)
        tsess = (NATIVE / 'application/torrent_session.nim').read_text(encoding='utf-8')
        self.assertIn('resolveVulkanIcd(gpuRoots, systemUid, gpu.vendor)', tsess)
        self.assertIn('(packet.mode in ["intel","nvidia"] or gfx.explicitRenderer)', tsess)
        disc = (NATIVE / 'session/discovery.nim').read_text(encoding='utf-8')
        self.assertIn('preferences.fallbackRejectedFor(', disc)
        wprep = (NATIVE / 'application/webapp_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('desktopDefaults(readTrustedFile(', wprep)
        self.assertIn('hardware acceleration required by policy', wprep)
        wsup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('elif not maintenance and (accelPref == "required"', wsup)

        # Broker-spawned supervisors enter top-level labwc-webapp-supervisor and defer
        # PR_SET_NO_NEW_PRIVS to Bubblewrap so child transitions succeed under AppArmor.
        sown = (NATIVE / 'networking/managed_network_service_owner.nim').read_text(encoding='utf-8')
        self.assertIn('case 4:return "labwc-webapp-supervisor";', sown)
        self.assertNotIn('ms_workload_profile(kind)||prctl(PR_SET_NO_NEW_PRIVS', sown)

        # BPF secondary mn_relay_port_key accounting & AF_INET6 HEV engine live relay.
        mbpf = (NATIVE / 'networking/managed_network_bpf.nim').read_text(encoding='utf-8')
        self.assertIn('proc ownerSocketMapRows(', mbpf)
        self.assertIn('let allowMappedEngine =', mbpf)
        pown = (NATIVE / 'networking/managed_network_proxy_owner.nim').read_text(encoding='utf-8')
        self.assertIn('let fixedRows=144+64*udp', pown)
        self.assertIn('div (5*(2*n+udp))', pown)

    def test_installed_system_remediation_20261226(self):
        # 1. Intermediate ancestor directory walks use O_PATH|O_DIRECTORY so
        #    confined services never request directory listings on /etc/ or /run/.
        for rel in (
            'networking/managed_network_eval.c',
            'networking/managed_network_service_owner.nim',
            'application/preferences_eval.c',
            'web-apps/registry_fs.c',
            'calendar/phone_http.c',
            'podman-devops-crun.nim',
            'network-sharing-identity.nim',
            'hardware/installer_main.nim',
            'labwc-wallpaper-supervisor.nim',
            'labwc-tomat-hook.nim',
        ):
            self.assertIn('O_PATH', (NATIVE / rel).read_text(encoding='utf-8'), rel)
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        self.assertGreaterEqual(wa_aa.count('owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/ r,'), 4)
        wa_sup = wa_aa.split('profile labwc-webapp-supervisor ', 1)[1].split('\n}', 1)[0]
        for token in (
            'include <abstractions/dbus-session-strict>',
            '__INSTALLER_PATH_DIR_ETC__/{alternatives,ca-certificates,fonts,glvnd,ld.so.conf.d,pipewire,ssl,vulkan}/ r,',
            '__INSTALLER_PATH_DIR_USR__/bin/busctl rix,',
            'unix (bind) type=stream addr="@*/bus/busctl/busctl",',
            'member=GetMountPoint',
        ):
            self.assertIn(token, wa_sup)
        for p_name in ('labwc-webapp-bwrap', 'labwc-webapp-runtime', 'labwc-webapp-wpe-aux'):
            p_body = wa_aa.split(f'profile {p_name} ', 1)[1].split('\n}', 1)[0]
            self.assertIn('wpe-webkit-2.0/{,**} mr,', p_body, p_name)
            self.assertIn('owner __INSTALLER_PATH_DIR_TMP__/{,**} rwkl,', p_body, p_name)
            self.assertIn('owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/doc/{,**} rw,', p_body, p_name)
        wa_mgr = wa_aa.split('profile labwc-webapp-manager ', 1)[1].split('\n}', 1)[0]
        for token in (
            'owner @{PROC}/@{pid}/cmdline r,',
            'owner __INSTALLER_PATH_DIR_DEV__/shm/** rwkl,',
            '__INSTALLER_PATH_DIR_USR__/bin/bwrap rPx -> session-glycin-bwrap,',
            '__INSTALLER_PATH_DIR_ETC__/machine-id r,',
            '@{PROC}__INSTALLER_PATH_DIR_SYS__/kernel/random/boot_id r,',
            'owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/doc/{,**} rw,',
            'signal (send, receive) peer=labwc-webapp-manager,',
            'signal (receive) set=(term,kill,int,hup) peer=unconfined,',
            'signal (receive) set=(term,kill) peer=waybar,',
            'signal (send) set=(chld) peer=waybar,',
        ):
            self.assertIn(token, wa_mgr)
        session_aa = (TARGET / 'etc/apparmor.d/desktop/labwc-session').read_text(encoding='utf-8')
        glycin_body = session_aa.split('profile session-glycin-bwrap ', 1)[1].split('\n}', 1)[0]
        self.assertIn('peer=(label=labwc-webapp-manager, addr=none),', glycin_body)
        self.assertIn('owner @{HOME}/.local/share/icons/hicolor/128x128/apps/local.webapp.* r,', glycin_body)

        # 2. Web Apps Manager separates manager-toggle.lock from manager-bind.lock
        #    so --toggle/--open holding the toggle lock across StartUnit() never
        #    deadlocks against --service binding its control socket.
        mc_c = (WEBAPPS / 'manager_control.c').read_text(encoding='utf-8')
        self.assertIn('webapp_mgr_bind_lock', mc_c)
        self.assertIn('"manager-bind.lock"', mc_c)
        mc_nim = (WEBAPPS / 'manager_control.nim').read_text(encoding='utf-8')
        self.assertIn('proc acquireBindLock*', mc_nim)
        mm_nim = (WEBAPPS / 'manager_main.nim').read_text(encoding='utf-8')
        self.assertIn('acquireBindLock(', mm_nim)
        self.assertNotIn('acquireToggleLock(', mm_nim)

        # 3. Calendar popup AppArmor allows randomized atomic handoff files,
        #    session systemd1 D-Bus activation, and rw Wayland/bus sockets;
        #    calendar GTK4 view avoids GTK_POLICY_NEVER height-for-width inversion.
        cal_aa = (TARGET / 'etc/apparmor.d/desktop/calendars').read_text(encoding='utf-8')
        popup_ctrl = cal_aa.split('profile labwc-calendar-popup-control ', 1)[1].split('\n}', 1)[0]
        self.assertIn('include <abstractions/dbus-session-strict>', popup_ctrl)
        self.assertIn('labwc-calendar-popup.env.[0-9a-f]*.new', popup_ctrl)
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/machine-id r,', popup_ctrl)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/systemd/system/ r,', popup_ctrl)
        self.assertIn('dbus (send) bus=session peer=(name=org.freedesktop.systemd1),', popup_ctrl)
        self.assertIn('dbus (receive) bus=session path=/org/freedesktop/systemd1{,/**} peer=(label=unconfined),', popup_ctrl)
        notif_aa = (TARGET / 'etc/apparmor.d/desktop/waybar-menus').read_text(encoding='utf-8')
        self.assertIn('owner @{PROC}/@{pid}/cmdline r,', notif_aa)
        popup_ui = cal_aa.split('profile labwc-calendar-popup ', 1)[1].split('\n}', 1)[0]
        self.assertIn('owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/{,labwc-calendar-popup.env} r,', popup_ui)
        self.assertIn('owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/{bus,wayland-[-A-Za-z0-9_]*} rw,', popup_ui)
        gtk_view = (NATIVE / 'calendar/gtk_view.c').read_text(encoding='utf-8')
        self.assertIn('GTK_SCROLLED_WINDOW(right_scroll),GTK_POLICY_AUTOMATIC,GTK_POLICY_AUTOMATIC', gtk_view)

        # 4. Firstboot validation uses check_path (never undefined check_path_exists)
        #    and firstboot AppArmor authorizes stat, private Xwayland loader list,
        #    managed-networkctl + admin.sock, and the native --installer-self-test helpers.
        fb = (SCRIPTS / 'firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertNotIn('check_path_exists', fb)
        fb_aa = (SCRIPTS / 'firstboot/assets/etc/apparmor.d/firstboot.tmpl').read_text(encoding='utf-8')
        for token in (
            ',stat,',
            '__INSTALLER_PATH_DIR_USR_LIB__/x86_64-linux-gnu/ld-linux-x86-64.so.2 rix,',
            '__INSTALLER_PATH_DIR_OPT__/xwayland/ r,',
            '__INSTALLER_PATH_DIR_OPT__/xwayland/** mr,',
            '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-networkctl mrix,',
            '__INSTALLER_PATH_DIR_RUN__/labwc/managed-network/admin.sock rw,',
            'labwc-mute-default-microphone',
            'labwc-ai-copilots-action',
            'labwc-ai-model-install-root',
            'labwc-ai-llama-server',
            'whisper-record-toggle',
            'whisper-record-timed',
            'whisper-record-transcribe',
            'whisper-record-server',
            'whisper-cli-default-model',
        ):
            self.assertIn(token, fb_aa)
        cs_aa = fb_aa.split('profile crowdsec-firstboot ', 1)[1].split('\n}', 1)[0]
        self.assertIn('{cat,chmod,', cs_aa)

        # 5. Bounded restart limits on Podman DevOps and core system/user units
        #    prevent infinite restart storms; removed CPUAccounting= and deprecated disk path fixed.
        for unit_rel in (
            'data/config/podman/templates/devops/podman-devops-restart.service.tmpl',
            'etc/systemd/desktop/system/podman-devops-bootstrap.service',
            'etc/systemd/desktop/system/app-veth.service',
            'etc/systemd/desktop/user/labwc-gvfs-volume-monitor.service',
            'etc/systemd/common/system/power-profiles-daemon.service.d/50-hardware-tuning.conf.tmpl',
            'etc/systemd/desktop/system/tailscaled.service.d/override.conf.tmpl',
        ):
            unit = (TARGET / unit_rel).read_text(encoding='utf-8')
            self.assertNotIn('StartLimitIntervalSec=0', unit, unit_rel)
            self.assertIn('StartLimitIntervalSec=', unit, unit_rel)
            self.assertIn('StartLimitBurst=5', unit, unit_rel)
        for slice_rel in (
            'etc/systemd/desktop/user/build.slice.tmpl',
            'etc/systemd/server/system/ci-workloads.slice.tmpl',
        ):
            self.assertNotIn('CPUAccounting=', (TARGET / slice_rel).read_text(encoding='utf-8'), slice_rel)
        disk_mod = (TARGET / 'etc/skel-desktop/.config/waybar/modules/disk.tmpl').read_text(encoding='utf-8')
        self.assertIn('"paths": ["/"]', disk_mod)
        self.assertNotIn('"path": "/"', disk_mod)

    def test_workstreams_1_and_2_normal_action_and_local_offline_contracts(self):
        peval = (NATIVE / 'application/preferences_eval.c').read_text(encoding='utf-8')
        self.assertIn('#define OFF_ACTION_NORMAL 306U', peval)
        self.assertIn('#define ARG_COUNT_LIMIT 64U', peval)
        prefs = (NATIVE / 'application/preferences.nim').read_text(encoding='utf-8')
        self.assertIn('offActionNormal = 306', prefs)
        self.assertIn('proc normalActionEnabled*', prefs)
        self.assertIn('307 ..< prefVarOffset', prefs)
        self.assertIn('result.fallbackSoftware = preferences.graphics.gpuFallback != gpuFallbackReject', prefs)
        self.assertNotIn('sameLayerFallback', prefs)

        apps_dir = TARGET / 'etc/labwc/managed-apps/applications.d'
        defaults_lua = (TARGET / 'etc/labwc/managed-apps/defaults.lua').read_text(encoding='utf-8')
        self.assertGreaterEqual(defaults_lua.count('Normal = true'), 2)
        for disabled in ('help.lua', 'webapp.lua'):
            self.assertIn('Normal = false', (apps_dir / disabled).read_text(encoding='utf-8'), disabled)
        mpv_lua = (apps_dir / 'mpv.lua').read_text(encoding='utf-8')
        self.assertIn('Normal = true', mpv_lua)
        self.assertIn('enabled = false', mpv_lua)
        self.assertIn('profile = "isolated"', mpv_lua)
        self.assertIn('proxy = "forbid"', mpv_lua)

        for rel in (
            'application/named_prepare.nim',
            'entrypoints/sandbox_supervisor.nim',
            'application/supervisor.nim',
        ):
            self.assertIn('--local-offline', (NATIVE / rel).read_text(encoding='utf-8'), rel)
        for rel in (
            'application/supervisor.nim',
            'application/sandbox_admission.nim',
            'entrypoints/payload_gate.nim',
        ):
            self.assertIn('local-isolated', (NATIVE / rel).read_text(encoding='utf-8'), rel)

        tor_aa = (TARGET / 'etc/apparmor.d/desktop/tor-browser').read_text(encoding='utf-8')
        self.assertIn('network inet stream,', tor_aa)
        self.assertIn('network inet6 stream,', tor_aa)

    def test_wp1_wp2_hardening_coherence_and_runtime_contracts(self):
        # WP1A: Actionable Nim & Nim->C diagnostics resolved cleanly.
        gtk_ed = (NATIVE / 'labwc-appearance/gtk_editor.nim').read_text(encoding='utf-8')
        self.assertIn('let statusText: cstring =', gtk_ed)
        self.assertIn('cstring("Enabled (Custom)")', gtk_ed)
        pal_css = (NATIVE / 'labwc-appearance/palette_css.nim').read_text(encoding='utf-8')
        self.assertIn('func matchTrimmed(', pal_css)
        self.assertIn('result = -1', pal_css)

        # WP1C.3: All 9 legacy broken-channel sleep/nanosleep teardown loops replaced with pidfd/poll.
        for rel in (
            'labwc-panel-run.nim',
            'filen-sync-supervisor.nim',
            'labwc-wallpaper-supervisor.nim',
            'labwc-fuzzel-supervisor.nim',
            'application-log-supervisor.nim',
            'labwc-greeter-client.nim',
            'labwc-tomat-watch.nim',
            'zram-setup-owner.nim',
        ):
            text = (NATIVE / rel).read_text(encoding='utf-8')
            self.assertIn('SYS_pidfd_open', text, rel)
            self.assertNotIn('sleep(20)', text, rel)
            self.assertNotIn('sleep(25)', text, rel)
            self.assertNotIn('sleep(min(20', text, rel)
        sess_sup = (NATIVE / 'labwc-session-supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('dpSessionWaitExit(', sess_sup)
        self.assertNotIn('sleep(20)', sess_sup)

        # WP2A.2: zoneinfo & localtime permitted in bwrap, runtime, and wpe-aux AppArmor profiles.
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        for p_name in ('labwc-webapp-bwrap', 'labwc-webapp-runtime', 'labwc-webapp-wpe-aux'):
            body = wa_aa.split(f'profile {p_name} ', 1)[1].split('\n}', 1)[0]
            self.assertIn('zoneinfo', body, p_name)
            self.assertIn('localtime', body, p_name)

        # WP2A.2 + WP1C.1 + WP2B.3: webapp_prepare & webapp_supervisor env/poll/exit integrity.
        wprep = (NATIVE / 'application/webapp_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('validLangEnv', wprep)
        self.assertIn('validTzEnv', wprep)
        self.assertIn('v == "C" or v == "POSIX"', wprep)
        self.assertIn('sessionLang, sessionTz', wprep)
        self.assertNotIn('"TZ=UTC"', wprep)
        self.assertNotIn('"LC_ALL=C.UTF-8"', wprep)

        wsup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('proc validSessionLang*(', wsup)
        self.assertIn('proc validSessionTz*(', wsup)
        self.assertIn('v == "C" or v == "POSIX"', wsup)
        self.assertIn('packet.len != 13 and packet.len != 15', wsup)
        self.assertIn('plan.sessionLang', wsup)
        self.assertIn('plan.sessionTz', wsup)
        # Only internal dbus-proxy keeps deterministic TZ=UTC; runtime and consent envs do not.
        self.assertEqual(wsup.count('TZ=UTC'), 1)
        self.assertNotIn('("TZ", "UTC")', wsup)
        self.assertNotIn('("LC_ALL", "C.UTF-8")', wsup)
        self.assertIn('var fds = newSeqOfCap[TPollfd](16)', wsup)
        self.assertIn('fds.setLen(0)', wsup)
        self.assertIn('peerPollIdx.setLen(0)', wsup)
        self.assertIn('toClose.setLen(0)', wsup)
        chan_block = wsup.split('if chanIdx >= 0 and fds[chanIdx].revents != 0:', 1)[1].split('if sigIdx >= 0', 1)[0]
        self.assertIn('result = 75', chan_block)
        self.assertIn('(consentSock >= 3 or consentChild.pid > 1)', wsup)

        # WP2A.1 + WP2A.3 + WP1C.1: desktopText spacing, projection 0600->0644 self-heal, bounded matches_blob.
        reg = (WEBAPPS / 'registry.nim').read_text(encoding='utf-8')
        self.assertIn(r'if i == 0 or i == text.high: result.add("\\s")', reg)
        self.assertIn("else: result.add(' ')", reg)
        self.assertIn('proc healProjectionModes(', reg)
        apply_intent_fn = reg.split('proc applyIntent(', 1)[1].split('proc recover*(', 1)[0]
        self.assertIn('r.healProjectionModes(intent.id)', apply_intent_fn)
        self.assertIn('webapp_heal_projection_mode', reg)
        self.assertIn('proc statRecordLeaf*(', reg)
        self.assertIn('proc statIconLeaves*(', reg)
        rfs = (WEBAPPS / 'registry_fs.c').read_text(encoding='utf-8')
        self.assertIn('int webapp_heal_projection_mode(', rfs)
        self.assertIn('strncmp(leaf, "local.webapp.", 13)', rfs)
        self.assertIn('fchmod(fd, 0644) == 0 && fsync(fd) == 0 && fsync(parent) == 0', rfs)
        self.assertIn('len < WA_BLOB_LIMIT ? len + 2U : WA_BLOB_LIMIT + 1U', rfs)

        # WP2B.1 + WP2B.2 + WP1C.4: engine_wpe.c policies, benign load errors, !e->bus, crash self-healing, lazy bus, EINTR.
        eng = (WEBAPPS / 'engine_wpe.c').read_text(encoding='utf-8')
        self.assertIn('WEBKIT_AUTOPLAY_DENY', eng)
        self.assertIn('webkit_website_policies_new_with_policies', eng)
        self.assertGreaterEqual(eng.count('"website-policies"'), 2)
        self.assertIn('webassembly_enforced', eng)
        self.assertIn('enforcing_fixed_size', eng)
        self.assertIn('WEBKIT_NETWORK_ERROR_CANCELLED', eng)
        self.assertIn('WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE', eng)
        dl_fn = eng.split('on_download_started(', 1)[1].split('static void remove_all_notifications', 1)[0]
        self.assertIn('!e->bus', dl_fn)
        self.assertIn('(cfg->portal_mask != 0)', eng)
        self.assertIn('WEBKIT_WEB_PROCESS_TERMINATED_BY_API', eng)
        self.assertIn('webprocess-recovered', eng)
        self.assertIn('30 * G_USEC_PER_SEC', eng)
        term_fn = eng.split('on_process_terminated(', 1)[1].split('static void on_view_resized', 1)[0]
        self.assertIn('g_autofree char *target = g_strdup(', term_fn)
        self.assertIn('e->load_failed = FALSE;', term_fn)
        self.assertIn('e->showing_error_page = FALSE;', term_fn)
        self.assertIn('do { n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);', eng)

        # WP1C.1 + WP1C.4 + WP2B.3: manager_gtk EINTR/EAGAIN, runtime_main withValue, manager_model cache, control_ipc, core-renderers, help JSON.
        mgtk = (WEBAPPS / 'manager_gtk.c').read_text(encoding='utf-8')
        wc_fn = mgtk.split('on_worker_complete(', 1)[1].split('static void load_css', 1)[0]
        self.assertIn('errno == EINTR', wc_fn)
        self.assertIn('EWOULDBLOCK', wc_fn)
        ctrl_io_fn = mgtk.split('on_control_peer_io(', 1)[1].split('static gboolean on_control_socket', 1)[0]
        self.assertIn('while (sent < 0 && errno == EINTR);', ctrl_io_fn)
        rmain = (WEBAPPS / 'runtime_main.nim').read_text(encoding='utf-8')
        self.assertIn('st.originCache.withValue(origin, row):', rmain)
        self.assertIn('redactLogLine(exc.msg)', rmain)
        mmain = (WEBAPPS / 'manager_main.nim').read_text(encoding='utf-8')
        self.assertIn('redactLogLine(exc.msg)', mmain)
        mmod = (WEBAPPS / 'manager_model.nim').read_text(encoding='utf-8')
        self.assertIn('recordCache', mmod)
        self.assertIn('iconCache', mmod)
        self.assertIn('searchKey: string', mmod)
        self.assertIn('registry snapshot deadline exceeded', mmod)
        self.assertIn('invalidateModelCaches()', mmod)
        zram_sup = (NATIVE / 'zram-setup-owner.nim').read_text(encoding='utf-8')
        self.assertIn('if(!done && now>=0){', zram_sup)
        cipc = (WEBAPPS / 'control_ipc.nim').read_text(encoding='utf-8')
        self.assertIn('defer: deallocCStringArray(cpaths)', cipc)
        renderers = (SCRIPTS / 'desktop/components/core-renderers.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('tempfile.NamedTemporaryFile', renderers)
        help_doc = (TARGET / 'usr/local/share/desktop/labwc-help/articles/applications.webapps.json').read_text(encoding='utf-8')
        self.assertIn('right-clicking the Waybar System or Settings button', help_doc)
        self.assertNotIn('Waybar Web Apps button', help_doc)

    def test_unleased_direct_offline_admission_and_temporary_bus_confinement(self):
        adm = (NATIVE / 'application/sandbox_admission.nim').read_text(encoding='utf-8')
        unleased = adm.split('proc materializeUnleased*(', 1)[1].split('proc materializeCompatibility*(', 1)[0]
        self.assertIn('selectedNetwork(plan) notin {networkDelegated, networkOffline}', unleased)
        self.assertIn('selectedBackend(plan) notin {backendDirect, backendDedicatedTorrent}', unleased)
        torrent_adm = adm.split('proc admitDedicatedTorrent(', 1)[1].split('proc admitOrdinaryNamed(', 1)[0]
        self.assertIn('networkPolicyEnabled: online', torrent_adm)
        self.assertIn('selectedNetwork(result) != networkOffline', torrent_adm)

        pgate = (NATIVE / 'entrypoints/payload_gate.nim').read_text(encoding='utf-8')
        self_test = pgate.split('proc selfTest(): int =', 1)[1].split('\ntry:', 1)[0]
        self.assertIn('materializeNamedSandbox("chromium", "launch", "persistent", "chromium", "local-isolated"', self_test)
        self.assertIn('materializeUnleased("qbittorrent", "launch", "direct"', self_test)
        self.assertIn('materializeUnleased("chromium", "launch", "direct"', self_test)

        sup = (NATIVE / 'application/supervisor.nim').read_text(encoding='utf-8')
        temp_prep = sup.split('proc prepareBrokerTemporary(', 1)[1].split('proc supervisorDiagPolicy(', 1)[0]
        self.assertIn('matchesConfinementBase(tmpLbl, "labwc-app")', temp_prep)
        self.assertNotIn('isUnconfinedOrAbsent(tmpLbl)', temp_prep)

    def test_pass5_webapp_c_memory_secret_wiping_and_raii_contracts(self):
        rfs = (WEBAPPS / 'registry_fs.c').read_text(encoding='utf-8')
        self.assertNotIn('char verify[65537]', rfs)
        self.assertNotIn('char verify[WA_LIMIT + 1U]', rfs)
        self.assertIn('char *verify = malloc(cap);', rfs)
        matches_fn = rfs.split('static int matches(', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('char *verify = malloc(WA_LIMIT + 1U);', matches_fn)
        self.assertIn('if (!verify) return 0;', matches_fn)

        icon = (WEBAPPS / 'icon_store.c').read_text(encoding='utf-8')
        self.assertIn('png_silent_error', icon)
        self.assertIn('png_silent_warn', icon)
        self.assertIn('const double scale_x =', icon)
        self.assertIn('const double inv255 = 1.0 / 255.0;', icon)

        mgtk = (WEBAPPS / 'manager_gtk.c').read_text(encoding='utf-8')
        self.assertNotIn('sscanf(', mgtk)
        self.assertIn('parse_hex4(', mgtk)
        self.assertIn('g_string_append_unichar(', mgtk)
        self.assertIn('g_string_sized_new(1024)', mgtk)
        self.assertIn('explicit_bzero(reply->str, reply->allocated_len)', mgtk)

        eng = (WEBAPPS / 'engine_wpe.c').read_text(encoding='utf-8')
        self.assertIn('explicit_bzero(buf, (size_t)n)', eng)
        term_fn = eng.split('static void on_process_terminated(WebKitWebView *view, WebKitWebProcessTerminationReason reason, Engine *e)\n', 1)[1].split('static void on_view_resized', 1)[0]
        self.assertIn('cancel_pending_consent(e, TRUE);', term_fn)
        self.assertIn('e->crash_count = 0;', eng.split('WEBKIT_LOAD_FINISHED', 1)[1].split('on_load_failed(', 1)[0])

        id_c = (WEBAPPS / 'identity_glib.c').read_text(encoding='utf-8')
        self.assertIn('!canonical || !origin || !canonical_cap || !origin_cap', id_c)
        self.assertIn('if (alen > 0)', id_c)

        reg = (WEBAPPS / 'registry.nim').read_text(encoding='utf-8')
        self.assertIn('RegistryObj* = object', reg)
        self.assertIn('proc `=destroy`*(reg: RegistryObj) {.raises: [].}', reg)

        mmain = (WEBAPPS / 'manager_main.nim').read_text(encoding='utf-8')
        self.assertIn('gDrainBatch = newSeqOfCap[ManagerReply](16)', mmain)
        self.assertIn('var threadStarted = false', mmain)
        self.assertIn('reply = executeManager(job)', mmain)

        cipc = (WEBAPPS / 'control_ipc.nim').read_text(encoding='utf-8')
        self.assertIn('header: "<string.h>"', cipc)
        self.assertIn('wipeBytes', cipc)
        self.assertIn('wipeString', cipc)
        self.assertIn('wipeJsonField', cipc)

        wsup = (NATIVE / 'application/webapp_supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('wipeJsonField(reply, "password")', wsup)
        self.assertIn('wipeJsonField(outFrame, "password")', wsup)
        self.assertIn('wipeString(p)', wsup)

        prefs = (NATIVE / 'application/preferences.nim').read_text(encoding='utf-8')
        self.assertIn('prefCacheNext', prefs)
        peval = (NATIVE / 'application/preferences_eval.c').read_text(encoding='utf-8')
        self.assertNotIn('lua_getfield(', peval)
        self.assertIn('lua_rawget(', peval)
        self.assertIn('lua_atpanic(', peval)
        self.assertIn('lua_checkstack(', peval)

        # Web app supervisor attr/current read, Vulkan ICD pinning, and manager JobRemoved receive
        wa_aa = (TARGET / 'etc/apparmor.d/desktop/web-apps.tmpl').read_text(encoding='utf-8')
        wa_sup_aa = wa_aa.split('profile labwc-webapp-supervisor ', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('__INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}current r,', wa_sup_aa)
        self.assertIn('attr/{,apparmor/}current} r,', wa_sup_aa)
        wa_mgr_aa = wa_aa.split('profile labwc-webapp-manager ', 1)[1]
        self.assertIn('dbus (receive) bus=session path=/org/freedesktop/systemd1\n'
                      '    interface=org.freedesktop.systemd1.Manager member=JobRemoved\n'
                      '    peer=(label=unconfined),', wa_mgr_aa)
        self.assertIn('resolveVulkanIcd(gpuRoots, systemOwner, gpuSelection.vendor)', wsup)
        ctrl_c = (WEBAPPS / 'manager_control.c').read_text(encoding='utf-8')
        self.assertIn('"Subscribe"', ctrl_c)


if __name__ == '__main__':
    unittest.main()

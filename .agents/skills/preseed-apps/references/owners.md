# Managed applications source map

Paths are relative to d-i/debian/; use only the affected owner.

- Authority: hooks/target/etc/labwc/managed-apps/{defaults.lua,applications.lua,applications.d/}. Defaults govern preferences; registry maps desktop identities; per-application overlays select explicit resources, actions, network profiles and display behavior.
- Native owner: scripts/native/application/{preferences.nim,preferences_eval.c,launch_plan.nim,sandbox_admission.nim,sandbox_command.nim,supervisor.nim,capabilities.nim,generic_prepare.nim,named_prepare.nim,configured_scope.nim,persistent_resources.nim,private_display.nim,torrent_session.nim,policy.json,POLICY.md}. Inspect only affected interfaces; retain administrator policy and typed IPC.
- Consumers: scripts/native/entrypoints/{application_launcher,payload_gate,sandbox_supervisor,managed_lease,torrent_launcher,dbus_proxy_start}.nim, scripts/native/session/dispatch.nim and relevant vendor/workload adapters. Managed networking grants remain firewall-owned.
- Publication: scripts/common/modules/target-publication.sh owns native helper closure; scripts/desktop/components/target-assets.sh stages managed app policy. Trace affected firstboot and late vendor provisioning, desktop launchers and preference consumers.
- Target integration: hooks/target/etc/systemd/desktop/system/labwc-system-desktop-overrides.path, etc/apparmor.d/desktop/{desktop-wrappers.tmpl,abstractions/managed-app-payload}, actual launcher assets and overrides under hooks/target/.

For private-display changes, see [private display](private-display.md).

## Retained compatibility consumers (only for changes to them)

scripts/desktop/components/target-assets.sh calls desktop_stage_labwc_managed_app_python_modules in components/apps.sh, staging a fixed manifest of retained Python modules under hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/. This is not the native generic launch owner. Inspect live imports and the staging manifest before assuming a retained compatibility module is still active or safe to remove (historically used by `codex.tmpl`, `labwc-admin-action.tmpl`, `labwc-firewall-menu`, and `labwc-recovery-action.tmpl`). Preserve bound lease readiness/cancellation and trusted import identity for any live caller. The retired launcher/prepare/session Python implementations in d-i/debian/tests/fixtures/managed-app-reference are regression oracles, not installed fallbacks. Do not revive them, and do not remove retained consumers in a skills change.

System and account launcher normalization follows actual managed Exec/action policy; hooks/target/usr/local/libexec/desktop/labwc-wrap-desktop-files reconciles dock projection from the canonical entry. No extra app authority.

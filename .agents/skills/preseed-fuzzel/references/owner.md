# Fuzzel source contracts

## Source and publication

Configuration: `d-i/debian/hooks/target/etc/skel-desktop/.config/fuzzel/{base.ini,menu.ini,fuzzel.ini,computer-management.ini}.tmpl`. `d-i/debian/hosts/themes` owns font/family/color; `d-i/debian/hosts/profiles` owns size/geometry. Do not move geometry into appearance.

`d-i/debian/scripts/native/{fuzzel-frontend,labwc-fuzzel-supervisor,labwc-main-ui,labwc-main-catalog}.nim` owns validated config/option preparation, fixed model, cache identity, child and bounded result transport. Verify `d-i/debian/scripts/common/modules/target-publication.sh` for the exact compiled output paths and staged build-data files; required build failure is fatal rather than falling back to an interpreted script. Inspect the literal option/icon grammar in `fuzzel-frontend.nim` and the build-data `labwc-fuzzel.tmpl` only when affected; do not execute templates.

Keep signalfd and pipe event waits, exact child/lease, redacted custom-input logging, bounded deadlines, and protocol distinction for back/cancel/failure/unknown outcome. No healthy polling or duplicate scan. Preserve main-menu marker/signal presentation and cache expiry/invalidation. Trace `d-i/debian/scripts/desktop/components/{core-renderers.sh.tmpl,target-assets.sh}`, AppArmor and installed callers. Locate matching fixtures under `d-i/debian/tests/` (`*fuzzel*`, `*native_menu_frontends*`).

# Appearance source contracts

## Field ownership

Theme source: `d-i/debian/hosts/themes/{base.env,apps.env,office.env,theme-schema.tsv}`; descriptor template: `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`; native implementation: `d-i/debian/scripts/native/labwc-appearance/` (inspect live `.nim` modules and `build-inputs.tsv` for the current set). Treat the live registry descriptors and field ID/source line/token map as read-only descriptors, not filesystem authority. Root dispatch validates exact target and path; maintain draft/preview/apply revision and atomic writes/recovery. Inspect the actual field and its mapping/grammar rather than guessing a renderer token.

Desktop consumers under `d-i/debian/scripts/desktop/` (`components/appearance.sh`, `components/core-renderers.sh.tmpl`, `components/target-assets.sh`) consume theme fields. Respect base/apps/office, dark/light/palette, Waybar, Crystal-Dock, and web-app manager style inputs, and keep Fuzzel font/color separate from profile size/geometry. Preserve stable installed paths, no presentation-generated permission, and no no-op write/restart.

Pair with `preseed-gtk4` for editor callbacks and `preseed-native` for event-first async result handling. Locate matching fixtures under `d-i/debian/tests/` by pattern (`*appearance*`).

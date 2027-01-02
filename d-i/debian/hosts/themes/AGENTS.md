# Theme Data and Field Ownership

## Scope and entrypoints
- `d-i/debian/hosts/themes/` owns authored theme definitions (`base.env`, `apps.env`, `office.env`) and the field schema (`theme-schema.tsv`).
- Rendering, mapping, and validation live in `d-i/debian/scripts/desktop/appearance_setup/`, `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`, `d-i/debian/scripts/native/labwc-appearance/`, `tools/themes.py`, and `tools/check_themes.py`.

## Requirements
- Keep field IDs, grammar, 1-based source-line mappings, validation rules, and presentation-only authority stable. Never grant launch, network, display, or filesystem access through appearance settings.
- Fuzzel geometry remains host-profile-owned (`d-i/debian/hosts/profiles/`), not theme font or color data.

## Change closure
- Reconcile affected mapped assets, model/revision definitions, and regression fixtures (`d-i/debian/tests/test_appearance_*.py`, `tools/tests/test_theme_editor.py`) while preserving unrelated styles and operator-generated registries.

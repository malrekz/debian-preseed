# Inert Appearance change checklist

Use only for the affected existing owner. Substitute real checked source names; do not install, execute or render this template.

Example existing grammar row (tabs): `base	DOCK_ACTIVE_INDICATOR_COLOR	qt-color`. Keep actual matching descriptor/mapping in fields.json.tmpl.

For a field/mapping change:
- [ ] Copy the current schema row and descriptor for the affected field from theme-schema.tsv and fields.json.tmpl; retain key/label/category/default and exact source line/token index/target grammar. Substitute a real existing field, not a fabricated ID or reserved token.
- [ ] Trace renderer, component consumer, registry/model validation and draft/apply revision.
- [ ] Ensure atomic owned change, no-op suppression and no new system authority.
- [ ] Update corresponding fixture and authored source only; no registry generation.

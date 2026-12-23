# Theme data and field ownership

## Ownership and skill
- Use preseed-appearance. Start with base.env, apps.env, office.env, theme-schema.tsv and the actual field mapping/renderer.

## Requirements
- Keep stable field IDs, grammar, source-line mapping, validation and presentation-only authority. Never grant launch, network, display or filesystem access through appearance.
- Fuzzel geometry remains host-profile-owned, not theme font/color.

## Change closure
- Reconcile affected mapped assets, model/revision and fixture; preserve unrelated styles and generated registries.

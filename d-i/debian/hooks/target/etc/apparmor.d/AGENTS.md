# AppArmor confinement source

## Ownership and skill
- Use `preseed-security` and the affected runtime owner (including `preseed-web-apps-runtime` for `desktop/web-apps.tmpl`). Start with exact executable/profile, operation, peer/path, and legitimate lifecycle.

## Requirements
- Desktop confinement profiles target Debian Forky desktop roles exclusively (never Trixie desktop roles).
- Preserve enforcing least privilege, exact loader/config/FD/socket/D-Bus access, child-domain hardening, intentional denials, and unrelated security boundaries. Diagnostic is not authorization; no broad wildcard/capability, complain mode, global bypass, or unowned transition.
- Preserve family-specific policy, canonical installed paths, exact candidate identity, atomic publication, rollback/recovery, and bounded cleanup. No policy loading.

## Change closure
- Reconcile executable mappings, real target consumers, systemd restrictions, publication, and affected regression source.

# AppArmor Confinement Source

## Scope and entrypoints
- `d-i/debian/hooks/target/etc/apparmor.d/{common,desktop,server}/` owns authored AppArmor profiles and abstractions (including `desktop/web-apps.tmpl`, `desktop/app-veth.tmpl`, `desktop/desktop-wrappers.tmpl`, `desktop/desktop-utilities`, `desktop/labwc-session`, and `common/hardware-tuning`).
- Start with the exact executable/profile, operation, peer/path, and legitimate runtime lifecycle in `d-i/debian/scripts/native/` or target units.

## Requirements
- Desktop confinement profiles (`desktop/`) target Debian Forky desktop roles exclusively—never target Trixie desktop roles.
- Preserve enforcing least privilege, exact loader/config/FD/socket/D-Bus access, child-domain hardening, intentional denials, and unrelated security boundaries. Diagnostics are not authorization; never add broad wildcards/capabilities, complain mode, global bypasses, or unowned transitions.
- Preserve family-specific policy, canonical installed paths, exact candidate identity, atomic publication, rollback/recovery, and bounded cleanup. Do not load or test policies on the host.

## Change closure
- Reconcile executable mappings, real target consumers, systemd restrictions, publication, and affected regression sources (`d-i/debian/tests/test_apparmor_*.py`, `test_live_apparmor_profiles_*.py`, `test_webapp_contracts.py`) together.

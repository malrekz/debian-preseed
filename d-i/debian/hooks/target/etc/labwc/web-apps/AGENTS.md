# System Web Apps Defaults and Policy Ceilings

## Scope and entrypoints
- `d-i/debian/hooks/target/etc/labwc/web-apps/` (`defaults.lua` and `policy.lua`) owns system-level Web Apps defaults and immutable administrator ceilings strictly on Debian Forky desktop roles (`desktop/{base,medium,full}`).
- Consumers live in `d-i/debian/scripts/native/web-apps/{preferences,registry,runtime_policy}.nim` and `d-i/debian/scripts/native/application/webapp_{prepare,supervisor}.nim`; staging lives in `d-i/debian/scripts/desktop/components/target-assets.sh`.

## Requirements
- Applies strictly to Debian Forky desktop roles (`desktop/{base,medium,full}`); never stage or enable on Trixie or server roles.
- `defaults.lua` holds overridable safe system defaults; `policy.lua` holds restrictive administrator ceilings that can only narrow managed-apps, managed-network, OS consent, and immutable safety limits.
- Keep both files root-owned (`0644 root:root`), strictly declarative Lua literals, and never copied into `$HOME`. Ordinary-user registrations live strictly under `$HOME` and are never evaluated by privileged code.

## Change closure
- Reconcile `d-i/debian/scripts/native/web-apps/{preferences,registry,runtime_policy}.nim`, `d-i/debian/scripts/desktop/components/target-assets.sh`, and `d-i/debian/tests/test_webapp_contracts.py` whenever fields or ceilings change.

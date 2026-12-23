# System Web Apps defaults and policy ceilings

## Ownership and skill
- Use `preseed-web-apps` (and `preseed-web-apps-runtime` where policy ceilings bind runtime/supervisor enforcement). Applies strictly to Debian Forky desktop roles (`desktop/{base,medium,full}`); never stage for Trixie or server roles.

## Requirements
- `defaults.lua` holds overridable safe system defaults; `policy.lua` holds restrictive administrator ceilings that can only narrow managed-apps, managed-network, OS consent, and immutable safety limits.
- Keep both files root-owned (`0644 root:root`), declarative Lua literals only, and never copied into `$HOME`. Ordinary-user registrations live strictly under `$HOME` and are never evaluated by privileged code.

## Change closure
- Reconcile `d-i/debian/scripts/native/web-apps/{preferences,registry,runtime_policy}.nim`, `target-assets.sh`, and `test_webapp_contracts.py` when fields or ceilings change.

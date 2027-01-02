# Physical Host and Role Profiles

## Scope and entrypoints
- `d-i/debian/hosts/profiles/` owns shared defaults (`shared.env`), role/host profiles (`desktop/`, `server/`, `templates/`), and ZRAM policy (`zram-policy.json`).
- Paired runtime/storage/hardware definitions live in `d-i/debian/hosts/installer/`, `d-i/debian/scripts/common/modules/profiles.sh`, and `tools/profile.py`.

## Requirements
- Preserve physical host, account, and role identity, frozen storage/output topology, and canonical runtime roots. Never embed host-specific identities inside role defaults.
- Personal recovery uses registered host/account/topology independently of current suite, class, or CPU. Keep snapshot-first recovery and public-cache/private-checkpoint ownership distinct.
- Separate role/package/archive selections from hardware, storage, appearance, and credentials.

## Change closure
- Update affected class/profile publication, target consumers, and regression sources (`d-i/debian/tests/test_late_profile_assets.py`, `test_dynamic_storage_sizing_*.py`, `test_zram_*.py`) together without running profile generation or altering unrelated host selections.

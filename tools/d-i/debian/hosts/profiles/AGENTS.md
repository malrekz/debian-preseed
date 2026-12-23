# Physical host and role profiles

## Ownership and skill
- Start with the selected host, defaults, schema and real consumer. Use preseed-installer for profile data, preseed-storage for recovery/layout, preseed-hardware for device tuning, relevant desktop leaf for output/geometry and preseed-apt for archive policy.

## Requirements
- Preserve physical/account/role identity, frozen topology and canonical runtime roots. Never embed host-specific identities in role defaults.
- Personal recovery uses registered host/account/topology independently of current suite/class/CPU. Keep snapshot-first and public-cache/private-checkpoint ownership distinct.
- Separate role/package/archive selections from hardware, storage, appearance and credentials.

## Change closure
- Update affected class/profile publication, target consumers and regression source without generating profiles or changing unrelated host selections.

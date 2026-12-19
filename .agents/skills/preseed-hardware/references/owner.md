# Hardware Tuning source contracts

## Native ownership and activation

`d-i/debian/scripts/native/hardware/` owns broker, loop, owner, protocol, local socket, policy owner, worker, capability, transaction, state store, selection, and vendor backends (inspect live `.nim` modules directly). `ControlRequest` validates typed Action/Vendor/Profile before privileged dispatch. Keep policy vs device worker separation, explicit selected identity, exact capability/readback/rollback and bounded lease/cgroup/pidfd/peer. `hardware-tuning-lease-wait.nim` and `hardware-tuning-power-profiles.nim` own their own bounded interfaces, not an alternate device writer.

`broker_loop.nim` waits on listener/clients/signals/lease events; batch releases (`reconcileNow=false`) then one reconcile. Preserve configured health deadline and cancellation; no extra per-device sampler or periodic UI status process. READY only after actual broker admission, ordered stop/cleanup, and uncertain worker retains exact recovery state.

Host policy: `d-i/debian/hosts/profiles/`; target units/policy: `d-i/debian/hooks/target/etc/systemd/common/system/hardware-tuning*`, `etc/dbus-1/system.d/`, `etc/apparmor.d/common/hardware-tuning`; publication: `d-i/debian/scripts/common/modules/target-publication.sh`. Preserve SCX selection strictly through its owning Waybar menu.

Locate matching fixtures under `d-i/debian/tests/` (`*hardware*`, `*gpu_selection*`, `*tuning_menu*`, `*scx_scheduler*`).

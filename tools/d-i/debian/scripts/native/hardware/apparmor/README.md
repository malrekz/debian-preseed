# Native hardware tuning confinement

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The canonical hardware-tuning profile and Intel/NVIDIA abstractions under
hooks/target/etc/apparmor.d/common are now native-only policy sources. Vendor
permission gates remain independent. They admit native ELF mappings rather than
interpreters, and the installer publishes them only after all selected owners build.

The broker owns the socket and fixed helper transitions; the worker owns only the
vendor-gated controls; the policy owner alone requests systemd unit changes;
the NVIDIA bootstrap alone generates/reloads numeric device rules. The desktop
client has only its socket, fixed UI/lifecycle commands and private reports.

The native NVIDIA worker admits the fixed package nvidia-smi compatibility
executable under the same worker domain. Closed argv, trusted path admission,
bounded output, PIDFD ownership and uncertain-outcome handling are implemented;
driver capability execution remains an acceptance gate. Installed policies
require AppArmor parser/isolated lifecycle admission, including dynamic aliases,
state directory traversal, pidfd supervision, and interrupted recovery.

This is a fresh-install native implementation, not an upgrade adapter.
Transaction, broker intent, policy ownership and NVIDIA receipts each have one
explicit native schema; no previous journal or split recovery-marker format is
accepted. Never activate mixed runtime owners or replace a running installation
with unverified hardware ownership. Driver-specific capability selection remains
independent of this implementation boundary.

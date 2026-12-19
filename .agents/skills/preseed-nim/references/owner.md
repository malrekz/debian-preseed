# Nim source contracts

## Existing core contracts

d-i/debian/scripts/native/core/deadlines.nim uses CLOCK_MONOTONIC and an absolute deadline: cancellation wins simultaneous readiness; borrowed descriptors are neither read nor closed. Bound cancel list by the actual ABI. core/child_process.nim ChildResult distinguishes exited, spawn failure, timeout, cancellation, wait failure, uncertain cleanup; use exact child and fixed argv/environment, no shell. core/descriptors.nim owns admission and sealed argument checks; close is not retried on Linux; inherited payload FDs remain untouched. Read exact exported signatures before calling.

Typed C ABI (cint/cuint/csize_t, cdecl, real imported struct header, bycopy when appropriate); keep backing buffers for synchronous call, copy for async. Preserve ARC/ORC and owner thread locality. Narrow defer/finally for owned FDs, no exceptions across C boundary; validate closed input schema, size and range, preserve error/unknown distinction. Classify compiler diagnostics by authored/generated/upstream source, fix actual causes rather than cast away const or disable checks. Operator verifies actual compiler/pkg-config versions and flags.

## Build inputs and fixtures

Use owner-specific build-inputs.tsv (calendar, labwc-help, labwc-appearance, etc.) and d-i/debian/scripts/common/modules/target-publication.sh; tools/native_build_plan.py is operator-only source, not a command. Maintain exact source labels, library/link flags, installed output path, AppArmor and unit/consumer. Existing native_compile_fixture.py and native_environment_fixture.py under d-i/debian/tests illustrate testing contracts; select the domain's fixture. Do not run Nim check, compiler or tests.

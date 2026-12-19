# Managed Tomat break policy and application transient preferences

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The downloaded Tomat implementation remains unchanged. Its TOML configuration is
still authoritative for durations, phase transitions and the user overlay toggle.
The repository-owned hook is a native Nim executable at the original installed
path. It uses Debian's TOML parser through a narrow C ABI, and the same
one-shot restricted Lua evaluator. No Python hook or extra daemon is installed.
The native Nim overlay lifecycle owner controls the separate GTK4
layer-shell renderer and selected managed applications, pins private state
directories, and journals media before pausing. The original installed
overlay path and systemd recovery interface are preserved; the retired Python
owner exists only as a regression reference. The five-second caller timeout is shared across child commands
with a reserved cleanup budget. Desktop Appearance owns the
stylesheet, color combinations and presets; the Lua files do not set colors.

## Installed configuration

`/etc/labwc/managed-tomat/tomat.lua` and `overlay.lua` are root-owned policy files.
The hook reads and validates both before starting a new break. The one-shot
native `labwc-tomat-config` evaluator uses a restricted LuaJIT state and a bounded
binary reply. It does not launch applications, open files or write configuration.
Use the exact schema of the installed examples; unknown/missing fields are errors.
The `overlay` gate is combined with the user's existing TOML toggle.

Example `tomat.lua`:

```lua
return {
  schema = 1,
  overlay = true,
  pause_media = true,
  apps = {
    break_phase = { "calix" },
    long_break_phase = { "calix", "agenda" },
  },
}
```

Each phase accepts zero, one or two distinct managed application IDs. An empty
list has no application-layout mutation. A single application uses the single
region; two use the split regions. The applications must already be admitted by
the native managed registry, installed, and have a configured window ID.
Unsupported selections fail closed. No arbitrary executable, script, environment,
unit name, compositor rule or permission grant is accepted. Defaults retain the
Calix/Agenda pair. `overlay.lua` supports automatic layout, title/help visibility,
and separate plain-text titles; countdown visibility must remain true.

## Granular transient preferences

Use existing `/etc/labwc/managed-apps/defaults.lua` and
`/etc/labwc/managed-apps/applications.d/<application-id>.lua`. There is no separate
`transient.d` authority. Preserve the existing application fields when editing a
file. For example, an admitted application may request:

```lua
return {
  transient = {
    window_id = "org.example.Application",
    arguments = { "--example-option", "value with spaces" },
    cpu_weight = 100,
    io_weight = 100,
    nice = 5,
    timeout_stop_sec = 10,
  },
}
```

This is a schema example, not a claim that every application understands these
arguments. Each argument is one literal argv item (up to 16, 256 bytes each);
standalone `--`, invalid UTF-8 and control bytes are rejected. The window ID is
an exact bounded identifier, not raw XML, a regular expression or a command.
Defaults may supply CPU/IO weights (1–10000), nice (0–19) and stop timeout (1–20
seconds), but not per-app arguments or window identity. Unset preferences retain
the existing recipe. Existing native dispatcher rules and capability admission
remain authoritative for executables, sandboxing, credential handling, process
ownership, resource limits and service identity. Raw systemd properties and
security overrides are not configurable through this table.

## Lifecycle and validation

The native lifecycle owner preflights selection with the native dispatcher
and records exact break-owned units and layout state before mutation. It
admits the existing version-one and version-two recovery journals, publishes
new journals without replacing existing state, and uses an event-driven
pidfd/one-byte readiness protocol for the renderer. The native renderer
acknowledges readiness only when every admitted logical output is fully mapped. The stop/recovery entrypoint
uses the journal rather than rereading changed selection policy. The renderer is
limited to the GTK4 overlay, readiness and countdown; configuration is not
re-evaluated by the timer. Changes to policy and the generated stylesheet are
consumed on a subsequent break. A failed launch or compositor change requires
recovery rather than a persistent partial overlay. Installed lifecycle and
AppArmor behavior require the isolated target regression tests; source packaging
alone does not certify them.

On an approved Debian test machine, the manually invoked compile-only sweep is:

```sh
python3 -B tools/nim_compile_test.py --no-install-deps --keep-cache --verbose --lua --contract-variants --strict-diagnostics
```

The `--profile` option selects rendering inputs, not detected hardware. The
manual sweep does not execute generated programs. See `docs/test-isolation.md`
for the separate mandatory runtime validation environment.

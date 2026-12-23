# Native Labwc Calendar and Reminder Manager

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

This is a fresh GTK4 + Nim implementation with optional isolated LuaJIT
presentation preferences. It does not import, upgrade, convert, archive,
or run any previous calendar/reminder implementation. Only a newly
provisioned native journal is supported. Server-side CalDAV resources are
queried normally; replacing the application does not delete server data.

## Process boundaries

- GTK4 UI: typed list/detail/editor projections, asynchronous bounded IPC,
  explicit confirmations and durable operation recovery. The manager
  includes standalone reminder creation/edit/lifecycle, filters, reviewed
  bulk actions, linked preferences, and independent global phone control.
- Nim coordinator: single journal owner, exact revisions and generations,
  event-driven scheduling, timer and readiness wakeups, conditional
  CalDAV mutation intents, independent delivery permits and receipts.
- Network role: bounded CalDAV discovery/read/conditional CRUD; only this
  role acquires enrolled account credentials from the managed wallet.
- Phone role: independently admitted Telegram and ntfy TLS POST requests.
  No credential export, redirect or implicit retry. Definitive deferral
  can retry inside the same consented slot; ambiguous outcomes cannot.
- Desktop notification and sound roles: separate bounded workers,
  verified notification/DND readiness, coalesced audio after acceptance.
- LuaJIT role: interpreter-only restricted presentation extension. Only
  validated sorting preference is returned; no calendar data, credentials
  or effect authority enters the extension.

## Calix local events

The separate project-owned Calix leaf opens only
`~/.local/share/calix/calix.sqlite3`, using the packaged SQLite ABI and a
fixed AppArmor transition. It supports the observed v1 schema, WAL,
application_id 0, and account_id/remote-ID NULL local calendars. No
migration, vendor source modification, CalDAV cache write, or arbitrary SQL
is admitted. Timed events use UTC timestamps; all-day events convert both
local midnight boundaries independently using the system timezone (exclusive
end). Daily/weekly recurrence match the observed database; monthly/yearly
use standard simple RRULEs and require live Calix acceptance.

Events expose exactly Online (Fruux) and Local (Calix) sources. Tasks expose
Online (Fruux) and Local (native task records) because Calix v1 does not
have task objects. The native journal is not a second local event calendar.
The Local popup reads visible local Calix events, expands the requested
civil-date range, and includes the native local tasks. Existing legacy
private event records are not deleted or imported into Calix.

New local events do not set Calix's reminder_minutes column. Edits preserve
existing Calix-managed metadata. Local/Phone choices are native independent
linked preferences, not Calix alarms. The Calix leaf opens a transaction,
checks the selected calendar/event and its exact observed revision, and
prepares the requested change. The coordinator persists the typed intent
and native reminder plan in the existing journal before issuing a private
one-use commit permit. The acknowledged mutation reconciles the plan;
unknown outcomes are quarantined, never replayed. A crash between SQLite
commit and journal acknowledgement cannot be made atomic across the two
stores: the affected reminder is blocked until the uncertainty is resolved.
There is no Calix-specific receipt ledger or provisioning step.

At delivery the isolated leaf verifies the linked database identity,
calendar/event locator, row revision, and current schedule. External
deletion/change or unsupported temporal semantics cannot authorize a
notification. Simple recurring schedules use bounded occurrence expansion;
advanced or unsupported recurrence forms are refused for native writes
and delivery rather than flattened. This does not change Calix's own
refresh behavior, and no vendor process is restarted.

## State and installation

The native journal is bound to an installer-generated store ID and
independent installation binding. Initialization is explicit and allowed
only on an empty private state root. Normal service startup requires the
root-owned provisioning record and matching complete native journal;
missing or corrupt state must not silently create a new ledger.
Durable reservations precede external effects. Native crash recovery,
uncertain receipts and command idempotence remain essential even on
fresh installs.

The source deployment contracts are in deployment/. The desktop installer
compiles the separate roles, publishes the native runtime, provisions its
fresh journal and stages the native systemd service/socket and AppArmor
profiles. The old project-owned reminder runtime is no longer staged.
Calix and Agenda remain separate retained desktop applications.
The existing managed Fruux enrollment provides the same account and
wallet credential used by Calix and the native Tasks/Events network
worker; there is no second enrollment or credential namespace. The
Calendar Popup clock secondary-click action and Agenda menu entry are unchanged.
Only project-owned Tasks/Events and reminder actions use the new UI.
Native runtime acceptance remains mandatory before merging.

## User-only acceptance

Source implementations are not evidence of native execution. Remaining
requirements include the exact installer compiler input closure, ABI and
ELF admission, generated Forky/Trixie payloads, GTK4 visual and lifecycle
tests, complete recurring CalDAV occurrence/custom timezone support,
credential enrollment and removal, live Telegram/ntfy provider outcomes,
and isolated AppArmor and systemd lifecycle verification. Unsupported
temporal semantics are refused instead of being flattened into a
one-shot notification. The current development state is not a release.

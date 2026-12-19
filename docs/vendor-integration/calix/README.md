# Calix local database integration gate

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The installer pins Calix 0.8.0, upstream commit
56fb3aae672384af2a304f69815c3a8d601e7f35. The current native calendar stores
local tasks/events in its own journal. That is not Calix's local calendar.

Calix stores its data in SQLite. Its documented external agenda/calendars
interface is read-only. The existing installer bootstrap establishes the
known account schema, but does not establish Calix's local calendar/event
write schema, triggers, migration state, recurrence representation or
application-side refresh contract. Do not infer the missing contract from
the account table or from a newer release.

## Obtain the exact structural fixture

In the approved isolated validation guest only:

1. Verify the pinned release archive and executable through the existing
   authenticated acquisition contract. Create a fresh disposable user
   profile with no imported accounts, credentials or personal data.
2. Launch that exact release using the disposable profile; create one
   synthetic local calendar and synthetic event, then close Calix and
   ensure all writers have exited. Consolidate the fixture with SQLite's
   documented backup mechanism if necessary, never by deleting a WAL.
3. Put the closed, regular fixture database at calix.sqlite3 in a private
   owned directory under .build/validation in the guest checkout. The
   schema_fixture.py utility accepts only that explicit directory, rejects
   sidecars and captures schema catalog/format metadata and a deterministic
   SHA-256. It does not open the live profile, query application rows or
   mutate the fixture. The expected release labels are not themselves a
   proof of provenance; retain the independently verified package identity.
4. Review the matching upstream store implementation, migrations and
   local-event create/update/delete path against the structural manifest.
   The pure test uses a synthetic non-Calix schema and verifies that row
   contents do not enter the manifest and DDL changes alter its digest.

## Requirements for a later write adapter

- Admit the exact supported schema and local-calendar identity; reject
  unsupported versions, ambiguous calendars and remote-account writes.
- Use the existing native calendar UI/worker architecture. Only a narrowly
  confined, unprivileged database worker may receive typed operations;
  neither the UI, notification owner nor a privileged broker should gain
  arbitrary SQLite or Calix credential access.
- Use prepared statements, a bounded busy deadline, explicit transactions,
  rollback on failure, and the same constraints and event identity rules
  as Calix. Verify durable committed identity before sending an effect
  acknowledgement. Do not overwrite or migrate Calix's schema.
- Observe concurrent Calix access and its refresh contract. Test create,
  edit, delete, recurrence, timezone/all-day boundaries, concurrent writes,
  interruption and retry in the disposable profile.
- Do not encode tasks as fake events if the pinned release has no native
  task representation. The journal and Fruux paths remain unchanged.

This is a fixture/contract preparation utility, not a local-calendar writer.
No permission, package, service or runtime data path is changed.

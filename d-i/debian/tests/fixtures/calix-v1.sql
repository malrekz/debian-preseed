-- Structural fixture from the installed Calix v1 schema. No user data.
PRAGMA journal_mode=WAL;
PRAGMA user_version=1;
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY, provider TEXT NOT NULL, provider_account_id TEXT NOT NULL,
    display_name TEXT NOT NULL, token_key TEXT NOT NULL, server_url TEXT,
    last_sync_at TEXT, last_sync_error TEXT);
CREATE TABLE calendars (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, color TEXT NOT NULL,
    account_id INTEGER REFERENCES accounts(id), google_calendar_id TEXT,
    visible INTEGER NOT NULL DEFAULT 1, icloud_calendar_id TEXT);
CREATE TABLE events (
    id INTEGER PRIMARY KEY, calendar_id INTEGER NOT NULL REFERENCES calendars(id),
    title TEXT NOT NULL, start_at TEXT NOT NULL, end_at TEXT NOT NULL,
    all_day INTEGER NOT NULL DEFAULT 0, location TEXT, notes TEXT,
    google_event_id TEXT, icloud_event_id TEXT, recurrence TEXT,
    reminder_minutes INTEGER, attendees TEXT, local_edit INTEGER NOT NULL DEFAULT 0);
CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX events_start_at ON events(start_at);
CREATE UNIQUE INDEX accounts_identity ON accounts(provider,provider_account_id,COALESCE(server_url,''));
CREATE UNIQUE INDEX accounts_token_key ON accounts(token_key);
CREATE UNIQUE INDEX calendars_google_account_id ON calendars(account_id,google_calendar_id)
    WHERE account_id IS NOT NULL AND google_calendar_id IS NOT NULL;
CREATE UNIQUE INDEX events_google_calendar_id ON events(calendar_id,google_event_id)
    WHERE google_event_id IS NOT NULL;
CREATE UNIQUE INDEX calendars_icloud_account_id ON calendars(account_id,icloud_calendar_id)
    WHERE account_id IS NOT NULL AND icloud_calendar_id IS NOT NULL;
CREATE UNIQUE INDEX events_icloud_calendar_id ON events(calendar_id,icloud_event_id)
    WHERE icloud_event_id IS NOT NULL;
INSERT INTO accounts(id,provider,provider_account_id,display_name,token_key)
    VALUES(1,'caldav','fixture-account','Fixture','fixture-key');
INSERT INTO calendars(id,name,color,account_id) VALUES(7,'Fixture local','#3584e4',NULL);
INSERT INTO calendars(id,name,color,account_id) VALUES(9,'Fixture remote','#B90E28',1);
INSERT INTO events(calendar_id,title,start_at,end_at)
    VALUES(9,'Remote sentinel','2026-12-09T08:00:00Z','2026-12-09T09:00:00Z');

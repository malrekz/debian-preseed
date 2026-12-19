"""Pure synthetic schema regression fixtures; approved isolated guest only."""
import sqlite3
import unittest

from schema_fixture import schema_manifest


class SchemaFixtureTests(unittest.TestCase):
    def capture(self, event_title: str, column: str = "title") -> dict:
        connection = sqlite3.connect(":memory:")
        try:
            # Synthetic data only. This is intentionally NOT a guessed Calix
            # schema. The capture must be independent of application rows.
            if column not in {"title", "summary"}:
                raise ValueError("unexpected fixture column")
            connection.execute(
                f"CREATE TABLE synthetic_events (id INTEGER PRIMARY KEY, {column} TEXT NOT NULL)"
            )
            connection.execute("INSERT INTO synthetic_events VALUES (1, ?)", (event_title,))
            connection.execute("PRAGMA user_version=1")
            return schema_manifest(connection)
        finally:
            connection.close()

    def test_application_rows_are_not_captured(self):
        first = self.capture("synthetic-secret-one")
        second = self.capture("synthetic-secret-two")
        self.assertEqual(first, second)
        self.assertNotIn("synthetic-secret", str(first))

    def test_ddl_change_alters_fingerprint(self):
        self.assertNotEqual(
            self.capture("test")["schema_sha256"],
            self.capture("test", "summary")["schema_sha256"],
        )

    def test_empty_schema_rejected(self):
        connection = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(ValueError):
                schema_manifest(connection)
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()

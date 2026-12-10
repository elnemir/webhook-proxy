import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .template_transfer import template_selection_digest, unique_template_name


class Database:
    def __init__(self, path, max_history=1000):
        self.path = path
        self.max_history = max_history
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.init()

    @contextmanager
    def conn(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            with connection:
                yield connection
        finally:
            connection.close()

    def init(self):
        with self.conn() as connection:
            connection.execute("PRAGMA journal_mode=WAL").fetchone()
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    query TEXT NOT NULL,
                    request_headers TEXT NOT NULL,
                    forwarded_headers TEXT,
                    request_body BLOB,
                    request_truncated INTEGER NOT NULL,
                    response_status INTEGER NOT NULL,
                    response_headers TEXT NOT NULL,
                    response_body BLOB,
                    response_truncated INTEGER NOT NULL,
                    duration_ms REAL NOT NULL,
                    target_url TEXT NOT NULL,
                    error TEXT,
                    is_test INTEGER NOT NULL DEFAULT 0 CHECK (is_test IN (0, 1))
                )"""
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(history)")}
            if "forwarded_headers" not in columns:
                connection.execute("ALTER TABLE history ADD COLUMN forwarded_headers TEXT")
            if "is_test" not in columns:
                connection.execute(
                    "ALTER TABLE history ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0 CHECK (is_test IN (0, 1))"
                )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_history_timestamp ON history(timestamp DESC)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_history_method ON history(method)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_history_status ON history(response_status)")
            connection.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS webhook_routes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT NOT NULL UNIQUE,
                    target_url TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
                )"""
            )
            self._init_test_templates(connection)
            self._prune(connection)

    def _init_test_templates(self, connection):
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(route_test_templates)")}
        legacy = bool(columns) and "name" not in columns
        if legacy:
            connection.execute("ALTER TABLE route_test_templates RENAME TO previous_route_test_templates")
        connection.execute(
            """CREATE TABLE IF NOT EXISTS route_test_templates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                route_id INTEGER NOT NULL REFERENCES webhook_routes(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                method TEXT NOT NULL,
                headers TEXT NOT NULL,
                body_mode TEXT NOT NULL CHECK (body_mode IN ('text', 'base64')),
                body TEXT NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
                UNIQUE (route_id, name)
            )"""
        )
        if legacy:
            connection.execute(
                """INSERT INTO route_test_templates (route_id, name, method, headers, body_mode, body, is_default)
                SELECT route_id, ?, method, headers, body_mode, body, 1 FROM previous_route_test_templates""",
                ("Основной",),
            )
            connection.execute("DROP TABLE previous_route_test_templates")
        elif columns and "is_default" not in columns:
            connection.execute(
                "ALTER TABLE route_test_templates ADD COLUMN is_default INTEGER NOT NULL "
                "DEFAULT 0 CHECK (is_default IN (0, 1))"
            )
            connection.execute(
                """UPDATE route_test_templates SET is_default = 1
                WHERE id IN (SELECT MIN(id) FROM route_test_templates GROUP BY route_id)"""
            )
        connection.execute(
            """CREATE UNIQUE INDEX IF NOT EXISTS idx_route_test_templates_default
            ON route_test_templates (route_id) WHERE is_default = 1"""
        )

    def _prune(self, connection):
        connection.execute(
            "DELETE FROM history WHERE id <= "
            "(SELECT id FROM history ORDER BY id DESC LIMIT 1 OFFSET ?)",
            (self.max_history,),
        )


    def routing_config(self, default):
        with self.conn() as connection:
            connection.execute("BEGIN")
            settings = dict(connection.execute(
                "SELECT key, value FROM settings WHERE key IN ('target_url', 'fallback_enabled')"
            ))
            routes = [dict(row) for row in connection.execute(
                "SELECT id, path, target_url, enabled FROM webhook_routes ORDER BY path"
            )]
        return {
            "target": settings.get("target_url", default),
            "fallback_enabled": settings.get("fallback_enabled") != "0",
            "routes": routes,
        }

    def resolve_target(self, path, default):
        return self.resolve_route(path, default)["target_url"]

    def resolve_route(self, path, default):
        with self.conn() as connection:
            row = connection.execute(
                """SELECT r.id AS route_id, CASE
                    WHEN r.id IS NOT NULL THEN CASE WHEN r.enabled = 1 THEN r.target_url END
                    WHEN (SELECT value FROM settings WHERE key = 'fallback_enabled') = '0' THEN NULL
                    ELSE COALESCE((SELECT value FROM settings WHERE key = 'target_url'), ?)
                    END AS target_url
                FROM (SELECT 1) LEFT JOIN webhook_routes AS r ON r.path = ?""",
                (default, path),
            ).fetchone()
            return row

    def set_target(self, url, fallback_enabled=None):
        values = [("target_url", url)]
        if fallback_enabled is not None:
            values.append(("fallback_enabled", "1" if fallback_enabled else "0"))
        with self.conn() as connection:
            connection.executemany(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value", values,
            )

    def route(self, route_id):
        with self.conn() as connection:
            row = connection.execute("SELECT * FROM webhook_routes WHERE id = ?", (route_id,)).fetchone()
            return dict(row) if row else None

    def create_route(self, path, target_url, enabled):
        with self.conn() as connection:
            connection.execute(
                "INSERT INTO webhook_routes (path, target_url, enabled) VALUES (?, ?, ?)",
                (path, target_url, enabled),
            )

    def update_route(self, route_id, path, target_url, enabled):
        with self.conn() as connection:
            return connection.execute(
                "UPDATE webhook_routes SET path = ?, target_url = ?, enabled = ? WHERE id = ?",
                (path, target_url, enabled, route_id),
            ).rowcount == 1

    def delete_route(self, route_id):
        with self.conn() as connection:
            return connection.execute(
                "DELETE FROM webhook_routes WHERE id = ?", (route_id,),
            ).rowcount == 1

    def test_template_selection(self, route_id, template_id):
        with self.conn() as connection:
            connection.execute("BEGIN")
            choices = self._test_template_choices(connection, route_id)
            if template_id is None:
                template_id = next((choice["id"] for choice in choices if choice["is_default"]), None)
            row = connection.execute(
                """SELECT id, name, method, headers, body_mode, body FROM route_test_templates
                WHERE route_id = ? AND id = ?""",
                (route_id, template_id),
            ).fetchone()
            return choices, dict(row) if row else None

    def _test_template_choices(self, connection, route_id):
        return [dict(row) for row in connection.execute(
            "SELECT id, name, is_default FROM route_test_templates WHERE route_id = ? ORDER BY id", (route_id,),
        )]

    def save_test_template(self, route_id, name, fields, template_id=None):
        values = (name, fields["method"], fields["headers"], fields["body_mode"], fields["body"])
        with self.conn() as connection:
            if template_id is None:
                cursor = connection.execute(
                    """INSERT INTO route_test_templates (route_id, name, method, headers, body_mode, body)
                    SELECT id, ?, ?, ?, ?, ? FROM webhook_routes WHERE id = ?""",
                    (*values, route_id),
                )
                return cursor.lastrowid if cursor.rowcount else None
            cursor = connection.execute(
                """UPDATE route_test_templates SET name = ?, method = ?, headers = ?, body_mode = ?, body = ?
                WHERE route_id = ? AND id = ?""",
                (*values, route_id, template_id),
            )
            return template_id if cursor.rowcount else None

    def delete_test_template(self, route_id, template_id):
        with self.conn() as connection:
            return connection.execute(
                "DELETE FROM route_test_templates WHERE route_id = ? AND id = ?",
                (route_id, template_id),
            ).rowcount == 1

    def delete_test_templates(self, route_id, template_ids, expected_digest):
        with self.conn() as connection:
            connection.execute("BEGIN IMMEDIATE")
            choices = self._test_template_choices(connection, route_id)
            selected = [choice for choice in choices if choice["id"] in template_ids]
            if not selected or len(selected) != len(template_ids) or template_selection_digest(selected) != expected_digest:
                return False
            connection.executemany(
                "DELETE FROM route_test_templates WHERE route_id = ? AND id = ?",
                ((route_id, choice["id"]) for choice in selected),
            )
            return True

    def set_default_test_template(self, route_id, template_id, *, enabled):
        with self.conn() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if enabled:
                exists = connection.execute(
                    "SELECT 1 FROM route_test_templates WHERE route_id = ? AND id = ?", (route_id, template_id),
                ).fetchone()
                if exists is None:
                    return False
                connection.execute(
                    "UPDATE route_test_templates SET is_default = 0 WHERE route_id = ? AND is_default = 1",
                    (route_id,),
                )
            return connection.execute(
                "UPDATE route_test_templates SET is_default = ? WHERE route_id = ? AND id = ?",
                (int(enabled), route_id, template_id),
            ).rowcount == 1

    def export_test_templates(self, route_id, template_id=None):
        query = """SELECT name, method, headers, body_mode, body, is_default
                   FROM route_test_templates WHERE route_id = ?"""
        parameters = (route_id,)
        if template_id is not None:
            query += " AND id = ?"
            parameters += (template_id,)
        with self.conn() as connection:
            for row in connection.execute(query + " ORDER BY id", parameters):
                yield dict(row)

    def import_test_templates(self, route_id, templates):
        with self.conn() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM webhook_routes WHERE id = ?", (route_id,)).fetchone() is None:
                return None
            existing = dict(connection.execute(
                "SELECT name, is_default FROM route_test_templates WHERE route_id = ?", (route_id,),
            ))
            occupied = existing.keys() | {row["name"] for row in templates}
            has_default = any(existing.values())
            renamed = 0
            for row in templates:
                name = row["name"]
                if name in existing:
                    name = unique_template_name(name, occupied)
                    occupied.add(name)
                    renamed += 1
                is_default = row["is_default"] and not has_default
                self._insert_transferred_template(connection, route_id, name, row, is_default)
                has_default |= is_default
            return renamed

    def copy_test_templates(self, source_route_id, template_ids, destination_id):
        with self.conn() as connection:
            connection.execute("BEGIN IMMEDIATE")
            destination = connection.execute(
                "SELECT enabled FROM webhook_routes WHERE id = ?", (destination_id,),
            ).fetchone()
            if destination is None:
                return None
            sources = dict(connection.execute(
                "SELECT id, name FROM route_test_templates WHERE route_id = ? ORDER BY id", (source_route_id,),
            ))
            if template_ids is not None:
                if not template_ids <= sources.keys():
                    return None
                sources = {key: name for key, name in sources.items() if key in template_ids}
            if not sources:
                return None

            names = {row["name"] for row in connection.execute(
                "SELECT name FROM route_test_templates WHERE route_id = ?", (destination_id,),
            )}
            occupied = names | set(sources.values())
            first_copied_id = None
            for template_id, name in sources.items():
                fields = connection.execute(
                    "SELECT method, headers, body_mode, body FROM route_test_templates WHERE route_id = ? AND id = ?",
                    (source_route_id, template_id),
                ).fetchone()
                if name in names:
                    name = unique_template_name(name, occupied)
                    occupied.add(name)
                copied_id = self._insert_transferred_template(connection, destination_id, name, fields, False)
                if first_copied_id is None:
                    first_copied_id = copied_id
            return first_copied_id, len(sources), bool(destination["enabled"])

    def _insert_transferred_template(self, connection, route_id, name, fields, is_default):
        return connection.execute(
            """INSERT INTO route_test_templates (route_id, name, method, headers, body_mode, body, is_default)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (route_id, name, fields["method"], fields["headers"], fields["body_mode"], fields["body"], int(is_default)),
        ).lastrowid

    def add(self, **values):
        columns = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)
        with self.conn() as connection:
            cursor = connection.execute(
                f"INSERT INTO history ({columns}) VALUES ({placeholders})", list(values.values())
            )
            self._prune(connection)
            return cursor.lastrowid

    def list(self, method=None, status=None, path=None, limit=100):
        query = "SELECT id, timestamp, method, path, query, response_status, duration_ms, is_test FROM history WHERE 1=1"
        parameters = []
        if method:
            query += " AND method=?"
            parameters.append(method)
        if status in range(1, 6):
            query += " AND response_status>=? AND response_status<?"
            parameters.extend((status * 100, (status + 1) * 100))
        elif status is not None:
            query += " AND response_status=?"
            parameters.append(status)
        if path:
            query += " AND instr(path, ?) > 0"
            parameters.append(path)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)
        with self.conn() as connection:
            return [dict(row) for row in connection.execute(query, parameters)]

    def history_filters(self):
        with self.conn() as connection:
            rows = connection.execute(
                "SELECT 'method' AS kind, method AS value FROM history GROUP BY method "
                "UNION ALL SELECT 'status', response_status FROM history GROUP BY response_status"
            )
            methods, statuses = [], []
            for row in rows:
                (methods if row["kind"] == "method" else statuses).append(row["value"])
            return methods, statuses

    def get(self, item_id):
        with self.conn() as connection:
            row = connection.execute("SELECT * FROM history WHERE id=?", (item_id,)).fetchone()
            return dict(row) if row else None

    def clear(self):
        with self.conn() as connection:
            connection.execute("DELETE FROM history")

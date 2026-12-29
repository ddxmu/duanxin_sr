"""Small SQLite-shaped adapter used by the independent Wolian app."""

import pymysql


class Row(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return next(iter(self.values())) if key == 0 else list(self.values())[key]
        return super().__getitem__(key)


class Cursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.lastrowid = cursor.lastrowid

    def fetchone(self):
        row = self._cursor.fetchone()
        self._cursor.close()
        return Row(row) if row is not None else None

    def fetchall(self):
        rows = self._cursor.fetchall()
        self._cursor.close()
        return [Row(row) for row in rows]


class Connection:
    def __init__(self, defaults_file):
        self._connection = pymysql.connect(
            read_default_file=defaults_file,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False,
            charset="utf8mb4",
        )

    @staticmethod
    def _query(sql):
        return sql.replace("?", "%s")

    def execute(self, sql, params=()):
        cursor = self._connection.cursor()
        cursor.execute(self._query(sql), tuple(params))
        return Cursor(cursor)

    def executemany(self, sql, rows):
        cursor = self._connection.cursor()
        cursor.executemany(self._query(sql), list(rows))
        cursor.close()

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()

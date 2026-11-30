"""SQLAlchemy-owned SQLite connections preserving established query semantics.

The DB-API boundary is deliberate: existing SQLite SQL and row behavior remain
unchanged while schema migrations and feature repositories evolve independently.
"""
from functools import lru_cache
from pathlib import Path
import sqlite3

from sqlalchemy import URL, create_engine
from sqlalchemy.pool import NullPool


@lru_cache(maxsize=32)
def _engine(path: str, timeout: float, check_same_thread: bool):
    return create_engine(URL.create("sqlite", database=path), poolclass=NullPool,
                         connect_args={"timeout": timeout, "check_same_thread": check_same_thread})


class SQLiteConnection:
    def __init__(self, connection):
        self._connection = connection
        self._driver = connection.driver_connection

    @property
    def row_factory(self):
        return self._driver.row_factory

    @row_factory.setter
    def row_factory(self, value):
        self._driver.row_factory = value

    def __getattr__(self, name):
        return getattr(self._driver, name)

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                self._driver.commit()
            else:
                self._driver.rollback()
        finally:
            self.close()

    def close(self):
        self._connection.close()


def connect(path: str, timeout: float = 5, check_same_thread: bool = True) -> SQLiteConnection:
    database = str(Path(path).resolve()) if path != ":memory:" else path
    return SQLiteConnection(_engine(database, timeout, check_same_thread).raw_connection())

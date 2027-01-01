# SPDX-License-Identifier: Apache-2.0

"""Parallel API requests may each run the schema check on the same database."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from eis.storage.db import SqliteDatabase


def test_parallel_migrations_take_turns(tmp_path: Path) -> None:
    database = SqliteDatabase(tmp_path / "eis.sqlite3")
    start = Barrier(8)

    def migrate() -> None:
        start.wait(timeout=10)
        for _ in range(3):
            database.migrate()

    with ThreadPoolExecutor(max_workers=8) as pool:
        for future in [pool.submit(migrate) for _ in range(8)]:
            future.result(timeout=60)

    with database.session() as connection:
        assert connection.execute("SELECT COUNT(*) FROM alembic_version").fetchone()[0] == 1

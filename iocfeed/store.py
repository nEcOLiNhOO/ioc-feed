"""Estado persistente em SQLite: observações por fonte e o último conjunto publicado."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS obs (
    indicator TEXT NOT NULL,
    source    TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    PRIMARY KEY (indicator, source)
);
CREATE TABLE IF NOT EXISTS published (
    indicator TEXT PRIMARY KEY,
    score REAL NOT NULL,
    since REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    ts REAL PRIMARY KEY,
    published INTEGER,
    status TEXT,
    detail TEXT
);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def observe(self, source: str, indicators: set[str], now: float, replace: bool) -> int:
        """Marca indicadores como vistos agora. replace=True apaga os que a fonte deixou de listar."""
        cur = self.db.cursor()
        cur.executemany(
            "INSERT INTO obs(indicator, source, first_seen, last_seen) VALUES (?,?,?,?) "
            "ON CONFLICT(indicator, source) DO UPDATE SET last_seen=excluded.last_seen",
            [(i, source, now, now) for i in indicators],
        )
        removed = 0
        if replace:
            cur.execute("CREATE TEMP TABLE IF NOT EXISTS cur_ind(i TEXT PRIMARY KEY)")
            cur.execute("DELETE FROM cur_ind")
            cur.executemany("INSERT OR IGNORE INTO cur_ind VALUES (?)", [(i,) for i in indicators])
            cur.execute("DELETE FROM obs WHERE source=? AND indicator NOT IN (SELECT i FROM cur_ind)", (source,))
            removed = cur.rowcount
        self.db.commit()
        return removed

    def purge_older_than(self, cutoff: float) -> int:
        cur = self.db.execute("DELETE FROM obs WHERE last_seen < ?", (cutoff,))
        self.db.commit()
        return cur.rowcount

    def drop_sources_not_in(self, names: list[str]) -> int:
        q = ",".join("?" * len(names)) or "''"
        cur = self.db.execute(f"DELETE FROM obs WHERE source NOT IN ({q})", names)
        self.db.commit()
        return cur.rowcount

    def count_source(self, source: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM obs WHERE source=?", (source,)).fetchone()[0]

    def all_obs(self):
        return self.db.execute("SELECT indicator, source, first_seen, last_seen FROM obs").fetchall()

    def obs_for(self, indicator: str):
        return self.db.execute(
            "SELECT source, first_seen, last_seen FROM obs WHERE indicator=?", (indicator,)).fetchall()

    def published(self) -> dict[str, tuple[float, float]]:
        return {r[0]: (r[1], r[2]) for r in self.db.execute("SELECT indicator, score, since FROM published")}

    def set_published(self, rows: dict[str, float], now: float) -> None:
        prev = self.published()
        self.db.execute("DELETE FROM published")
        self.db.executemany("INSERT INTO published VALUES (?,?,?)",
                            [(i, s, prev.get(i, (0, now))[1]) for i, s in rows.items()])
        self.db.commit()

    def log_run(self, now: float, count: int, status: str, detail: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?,?)", (now, count, status, detail))
        self.db.commit()

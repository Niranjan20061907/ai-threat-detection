"""
The connection pool and the schema.

Migrations are numbered .sql files. Each one runs once, in order, in one
transaction with the row that records it. Never edit one that was released:
add the next number instead.
"""

from importlib.resources import files

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

_LOCK = 7_317_215       # any fixed number: two processes starting at once take turns


def create_pool(url: str, max_size: int = 5) -> AsyncConnectionPool:
    """Not connected yet: use `async with create_pool(url) as pool`."""
    return AsyncConnectionPool(url, min_size=1, max_size=max_size, open=False, timeout=5,
                               kwargs={"row_factory": dict_row})


async def migrate(pool: AsyncConnectionPool) -> list[str]:
    """Bring the schema up to date; returns the migrations that were applied."""
    applied = []
    scripts = sorted((f for f in (files("app.storage") / "migrations").iterdir()
                      if f.name.endswith(".sql")), key=lambda f: f.name)
    async with pool.connection() as conn:
        await conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK,))
        await conn.execute("CREATE TABLE IF NOT EXISTS migrations (name text PRIMARY KEY, "
                           "applied_at timestamptz NOT NULL DEFAULT now())")
        done = {r["name"] for r in await (await conn.execute(
            "SELECT name FROM migrations")).fetchall()}
        for script in scripts:
            if script.name in done:
                continue
            await conn.execute(script.read_text(encoding="utf-8"))
            await conn.execute("INSERT INTO migrations (name) VALUES (%s)", (script.name,))
            applied.append(script.name)
    return applied

"""What the dashboard reads, and the one thing it writes: a review."""

from datetime import timedelta

from psycopg_pool import AsyncConnectionPool

PAGE = 50
_INCIDENT = """id, source, ip, first_seen, last_seen, severity::text AS severity, alert_count,
               rules, verdict::text AS verdict, note, reviewed_by, reviewed_at,
               alert_count - reviewed_alerts AS alerts_since_review"""
# "incidents.severity" is the enum, in its own order. Plain "severity" would be
# the text selected above, and as text MEDIUM comes after HIGH.
_ORDER = {"recent": "last_seen DESC, id",
          "severity": "incidents.severity DESC, last_seen DESC, id"}


async def _all(pool: AsyncConnectionPool, sql: str, params: dict | None = None) -> list[dict]:
    async with pool.connection() as conn:
        return await (await conn.execute(sql, params)).fetchall()


async def list_incidents(pool: AsyncConnectionPool, *, severity: str | None = None,
                         review: str | None = None, rule: str | None = None,
                         ip: str | None = None, sort: str = "recent",
                         offset: int = 0) -> dict:
    """One page of incidents and how many match in total. review: open, real or false."""
    where, params = ["true"], {"limit": PAGE, "offset": offset}
    if severity:
        where.append("severity = %(severity)s::severity")
        params["severity"] = severity
    if review == "open":
        where.append("verdict IS NULL")
    elif review:
        where.append("verdict = %(review)s::verdict")
        params["review"] = review
    if rule:
        where.append("%(rule)s = ANY(rules)")
        params["rule"] = rule
    if ip:
        where.append("ip = %(ip)s")
        params["ip"] = ip
    condition = " AND ".join(where)          # fixed texts only; values go in as parameters
    rows = await _all(pool, f"SELECT {_INCIDENT} FROM incidents WHERE {condition} "
                            f"ORDER BY {_ORDER[sort]} LIMIT %(limit)s OFFSET %(offset)s", params)
    total = (await _all(pool, f"SELECT count(*) AS n FROM incidents WHERE {condition}",
                        params))[0]["n"]
    return {"incidents": rows, "total": total}


async def incidents_by_id(pool: AsyncConnectionPool, ids: list[str]) -> list[dict]:
    return await _all(pool, f"SELECT {_INCIDENT} FROM incidents WHERE id = ANY(%(ids)s) "
                            f"ORDER BY {_ORDER['recent']}", {"ids": ids})


async def incident_alerts(pool: AsyncConnectionPool, incident_id: str,
                          offset: int = 0) -> list[dict]:
    """In time order: how the attack went."""
    return await _all(pool, """SELECT id, time, severity::text AS severity, score, rules, models,
                                      method, path, query, status, referer, user_agent, ip
                               FROM alerts WHERE incident_id = %(id)s
                               ORDER BY time, id LIMIT %(limit)s OFFSET %(offset)s""",
                      {"id": incident_id, "limit": PAGE, "offset": offset})


async def review_incident(pool: AsyncConnectionPool, incident_id: str, verdict: str | None,
                          note: str, user: str) -> dict | None:
    """verdict: real, false, or None to take a review back. Returns the incident, if any."""
    rows = await _all(pool, f"""
        UPDATE incidents SET verdict = %(verdict)s::verdict, note = %(note)s,
            reviewed_by = CASE WHEN %(verdict)s::verdict IS NULL THEN NULL ELSE %(user)s END,
            reviewed_at = CASE WHEN %(verdict)s::verdict IS NULL THEN NULL ELSE now() END,
            reviewed_alerts = CASE WHEN %(verdict)s::verdict IS NULL THEN NULL
                                   ELSE alert_count END
        WHERE id = %(id)s RETURNING {_INCIDENT}, pg_notify('incidents', id)::text AS notified""",
                      {"verdict": verdict, "note": note.replace("\x00", ""), "user": user,
                       "id": incident_id})
    if not rows:
        return None
    del rows[0]["notified"]
    return rows[0]


async def overview(pool: AsyncConnectionPool) -> dict:
    """
    Numbers for the 24 hours up to the newest alert. Not up to now: log time
    can be behind the clock, and an old log should show something too.
    """
    newest = (await _all(pool, "SELECT max(time) AS t FROM alerts"))[0]["t"]
    since = {"since": newest - timedelta(hours=24) if newest else None, "newest": newest}
    severities = await _all(pool, """
        SELECT severity::text AS severity, count(*) AS incidents,
               count(*) FILTER (WHERE verdict IS NULL) AS open
        FROM incidents WHERE last_seen > %(since)s GROUP BY 1""", since)
    hours = await _all(pool, """
        SELECT ceil(extract(epoch FROM %(newest)s::timestamptz - time) / 3600)::int AS hours_ago,
               severity::text AS severity, count(*) AS alerts
        FROM alerts WHERE time > %(since)s GROUP BY 1, 2""", since)
    # All time: the reviews say how far each rule can be trusted on this site.
    rules = await _all(pool, """
        SELECT rule, count(*) AS incidents, count(*) FILTER (WHERE verdict = 'real') AS real,
               count(*) FILTER (WHERE verdict = 'false') AS false
        FROM incidents, unnest(rules) AS rule GROUP BY 1 ORDER BY 2 DESC, 1""")
    detectors = await _all(pool, """
        SELECT source, stats, updated_at,
               extract(epoch FROM now() - updated_at)::float AS seconds_ago
        FROM detectors ORDER BY source""")
    return {"until": newest, "severities": severities, "hours": hours, "rules": rules,
            "detectors": detectors}


async def prune(pool: AsyncConnectionPool, days: int) -> int:
    """
    Delete incidents (and their alerts) older than `days`: they hold personal
    data. Reviewed ones too; `days` counts from now, in log time.
    """
    return len(await _all(pool, """DELETE FROM incidents
                                   WHERE last_seen < now() - make_interval(days => %(days)s)
                                   RETURNING id""", {"days": days}))

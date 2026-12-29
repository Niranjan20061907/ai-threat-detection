-- Declared from low to high: ORDER BY and greatest() follow this order.
CREATE TYPE severity AS ENUM ('LOW', 'MEDIUM', 'HIGH');
CREATE TYPE verdict AS ENUM ('real', 'false');

-- One row per followed log. The position is saved in the same transaction as
-- the alerts before it, so a crash neither loses an alert nor repeats one.
CREATE TABLE detectors (
    source      text PRIMARY KEY,
    position    jsonb NOT NULL,
    stats       jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
    id              text PRIMARY KEY,           -- id of the alert that opened it
    source          text NOT NULL,
    ip              text NOT NULL,
    first_seen      timestamptz NOT NULL,       -- log time, not the time of saving
    last_seen       timestamptz NOT NULL,
    severity        severity NOT NULL,
    alert_count     integer NOT NULL,
    rules           text[] NOT NULL,
    verdict         verdict,                    -- NULL: nobody looked at it yet
    note            text NOT NULL DEFAULT '',
    reviewed_by     text,
    reviewed_at     timestamptz,
    reviewed_alerts integer                     -- how many alerts it had at the review
);
CREATE INDEX incidents_by_time ON incidents (last_seen DESC, id);
CREATE INDEX incidents_by_source ON incidents (source, last_seen DESC);
CREATE INDEX incidents_by_ip ON incidents (ip);

CREATE TABLE alerts (
    id          text PRIMARY KEY,               -- same line, same id (tailer.py)
    incident_id text NOT NULL REFERENCES incidents ON DELETE CASCADE,
    time        timestamptz NOT NULL,
    severity    severity NOT NULL,
    score       real NOT NULL,
    rules       text[] NOT NULL,
    models      jsonb NOT NULL,
    method      text NOT NULL,
    path        text NOT NULL,
    query       text NOT NULL,
    status      integer NOT NULL,
    referer     text NOT NULL,
    user_agent  text NOT NULL
);
CREATE INDEX alerts_by_incident ON alerts (incident_id, time, id);
CREATE INDEX alerts_by_time ON alerts (time);

CREATE TABLE users (
    name          text PRIMARY KEY,
    password_hash text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash  text PRIMARY KEY,               -- never the token itself
    user_name   text NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at  timestamptz NOT NULL
);

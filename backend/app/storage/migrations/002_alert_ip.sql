-- An IPv6 incident belongs to a /64 network; each alert keeps the exact address.
-- Alerts from before this have none: theirs is the incident's.
ALTER TABLE alerts ADD COLUMN ip text;

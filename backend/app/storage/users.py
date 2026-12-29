"""
Who may see the alerts: they contain visitors' IP addresses.

Passwords are stored as scrypt hashes (slow and memory-hungry on purpose,
so a stolen table is expensive to guess from). A login gives a random token;
the database only has its SHA-256, so reading the table doesn't log you in.
"""

import asyncio
import hashlib
import hmac
import secrets
from datetime import timedelta

from psycopg_pool import AsyncConnectionPool

MIN_PASSWORD_LENGTH = 12
SESSION_LIFETIME = timedelta(hours=12)
_N, _R, _P = 2**15, 8, 1                # ~50 ms and 32 MB per attempt
_two_at_once = asyncio.Semaphore(2)     # many logins at once can't use up the memory


def _scrypt(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P,
                          maxmem=2**26).hex()


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"the password needs at least {MIN_PASSWORD_LENGTH} characters")
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${_scrypt(password, salt)}"


def check_password(password: str, stored: str) -> bool:
    salt, _, expected = stored.partition("$")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)), expected)


# Compared against when the user doesn't exist, so both cases take equally long.
_NOBODY = f"{'00' * 16}${'00' * 64}"


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def set_password(pool: AsyncConnectionPool, name: str, password: str) -> None:
    """Create the user, or change the password and end that user's sessions."""
    hashed = hash_password(password)
    async with pool.connection() as conn:
        await conn.execute(
            """INSERT INTO users (name, password_hash) VALUES (%s, %s)
               ON CONFLICT (name) DO UPDATE SET password_hash = excluded.password_hash""",
            (name, hashed))
        await conn.execute("DELETE FROM sessions WHERE user_name = %s", (name,))


async def log_in(pool: AsyncConnectionPool, name: str, password: str) -> str | None:
    """A new session token, or None if the name or the password is wrong."""
    if "\x00" in name:
        return None
    async with pool.connection() as conn:
        row = await (await conn.execute("SELECT password_hash FROM users WHERE name = %s",
                                        (name,))).fetchone()
    async with _two_at_once:
        correct = await asyncio.to_thread(check_password, password,
                                          row["password_hash"] if row else _NOBODY)
    if row is None or not correct:
        return None
    token = secrets.token_urlsafe(32)
    async with pool.connection() as conn:
        await conn.execute("DELETE FROM sessions WHERE expires_at < now()")
        await conn.execute("INSERT INTO sessions (token_hash, user_name, expires_at) "
                           "VALUES (%s, %s, now() + %s)",
                           (_token_hash(token), name, SESSION_LIFETIME))
    return token


async def user_of(pool: AsyncConnectionPool, token: str | None) -> str | None:
    if not token:
        return None
    async with pool.connection() as conn:
        row = await (await conn.execute(
            "SELECT user_name FROM sessions WHERE token_hash = %s AND expires_at > now()",
            (_token_hash(token),))).fetchone()
    return row["user_name"] if row else None


async def log_out(pool: AsyncConnectionPool, token: str) -> None:
    async with pool.connection() as conn:
        await conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_token_hash(token),))

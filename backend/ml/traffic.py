"""
Synthetic web traffic, written as nginx log lines with a label per line.

Real labelled attack logs are rare (nobody publishes their breaches), so we
generate traffic. The trap is generating feature VECTORS directly: then the
per-IP window features (request rate, error rate, timing) have to be
invented too, and they end up as constants that look nothing like live
traffic. Instead we simulate SESSIONS: actors that send a sequence of
requests over time, the way they really would:

  normal  browse   a person clicking around, loading CSS/JS/images, thinking
          api      a mobile app or partner integration polling an API
          crawler  a search engine bot: fast, steady, never loads assets
          monitor  an internal health check: every 10 s, all day
          recon    an attacker's harmless first look at the site
  attack  sqli, xss, traversal, cmdi, ssrf, log4shell   payload attempts
          scanner     hundreds of fast probes for secrets, mostly 404
          bruteforce  repeated login attempts, mostly 401

The lines are then replayed through the real parser and feature pipeline
(ml/build_dataset.py), so training features are computed by exactly the
code that will compute them in production.

Hard negatives are deliberate: normal users share office IPs, some
attackers sit on internal addresses, search terms contain quotes and
ampersands, links carry long random tracking tokens, and API clients use
python-requests just like attackers do. Without them a model would learn
shortcuts ("internal = safe", "random-looking query = attack").
"""

import csv
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, quote_plus

from ml.payloads import pool

NORMAL_CATEGORIES: tuple[str, ...] = ("browse", "api", "crawler", "monitor", "recon")
ATTACK_CATEGORIES: tuple[str, ...] = ("sqli", "xss", "traversal", "cmdi", "ssrf",
                                      "log4shell", "open_redirect", "crlf", "file_inclusion",
                                      "scanner", "bruteforce")

# Simulated week: Monday 2 Nov 2026, so every weekday and hour appears for
# both normal and attack traffic (time alone must not give the label away).
START = datetime(2026, 11, 2, tzinfo=UTC)
SPAN = timedelta(days=7)


@dataclass(frozen=True, slots=True)
class Record:
    ts: datetime
    line: str
    label: str      # "normal" | "attack"
    category: str
    note: str
    session: int = 0    # which simulated actor sent it (for group-aware splits)


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------

BROWSER_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Mobile Safari/537.36",
)
API_UAS = ("ShopApp/4.2.1 (iPhone; iOS 18.1)", "okhttp/4.12.0", "python-requests/2.32.3")
CRAWLER_UAS = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; "
    "+https://openai.com/gptbot)",
)
MONITOR_UAS = ("kube-probe/1.31", "Prometheus/2.53.0", "curl/8.7.1")
SCRIPT_UAS = ("python-requests/2.32.3", "curl/8.7.1", "Go-http-client/1.1")

SITE = "https://shop.example.com"
CATEGORY_NAMES = ("shoes", "books", "electronics", "kitchen", "toys", "garden", "music")
BLOG_SLUGS = ("summer-sale", "how-we-ship", "gift-guide-2026", "care-instructions")
# Real search terms that LOOK a bit like attacks: quotes, &, <, %, +.
SEARCH_TERMS = (
    "running shoes", "o'reilly python book", "rock & roll t-shirt", "c++ primer",
    "50% off", "kids' toys", "usb-c cable", "café table", "i <3 coffee mug",
    "size 10 1/2", "what's new", "dad's birthday gift", "wireless earbuds",
    "select comfort pillow", "drop-leaf table", "union jack flag",
)

# A few public IPs shared by many people (office / mobile carrier NAT).
SHARED_IPS = ("81.2.69.160", "89.160.20.112", "176.32.103.205")


def _public_ip(rng: random.Random) -> str:
    first = rng.choice((23, 31, 45, 62, 77, 81, 89, 103, 109, 151, 176, 185, 197, 212))
    return f"{first}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _internal_ip(rng: random.Random) -> str:
    return f"10.{rng.randint(0, 3)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _token(rng: random.Random, length: int) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _encode(rng: random.Random, payload: str) -> str:
    """URL-encode an attack payload the way different tools do."""
    style = rng.random()
    if style < 0.55:
        return quote(payload, safe="")                # everything encoded
    if style < 0.85:
        return quote(payload, safe="/:=,()$*!'")      # only what must be
    return quote(quote(payload, safe=""), safe="")    # double-encoded evasion


@dataclass
class _Session:
    """Builds one actor's requests. Keeps the clock and identity."""

    rng: random.Random
    ip: str
    ua: str
    t: datetime
    label: str
    category: str
    session: int = 0
    records: list[Record] = field(default_factory=list)

    def wait(self, seconds: float) -> None:
        self.t += timedelta(seconds=max(seconds, 0.0))

    def hit(self, method: str, uri: str, status: int, size: int, *, referer: str = "-",
            ua: str | None = None, label: str | None = None, category: str | None = None,
            note: str = "", proto: str = "HTTP/1.1") -> None:
        stamp = self.t.strftime("%d/%b/%Y:%H:%M:%S +0000")
        line = (f'{self.ip} - - [{stamp}] "{method} {uri} {proto}" {status} {size} '
                f'"{referer}" "{ua if ua is not None else self.ua}"')
        self.records.append(Record(self.t, line, label or self.label,
                                   category or self.category, note, self.session))


# ---------------------------------------------------------------------------
# Normal actors
# ---------------------------------------------------------------------------

def _page_uri(rng: random.Random) -> str:
    kind = rng.random()
    if kind < 0.25:
        return f"/products/{rng.randint(1, 5000)}"
    if kind < 0.40:
        uri = f"/category/{rng.choice(CATEGORY_NAMES)}"
        return uri + (f"?page={rng.randint(2, 9)}&sort=price" if rng.random() < 0.4 else "")
    if kind < 0.55:
        return "/search?q=" + quote_plus(rng.choice(SEARCH_TERMS))
    if kind < 0.65:
        return f"/blog/{rng.choice(BLOG_SLUGS)}"
    if kind < 0.75:
        # Landing from an ad or newsletter: long random tracking tokens.
        return (f"/products/{rng.randint(1, 5000)}?utm_source=newsletter&utm_medium=email"
                f"&utm_campaign=w{rng.randint(1, 52)}&fbclid={_token(rng, 40)}")
    return rng.choice(("/", "/cart", "/account", "/about", "/contact", "/products"))


def _assets(s: _Session, page: str, **labels: str) -> None:
    for _ in range(s.rng.randint(0, 6)):
        s.wait(s.rng.uniform(0.0, 0.4))
        asset = s.rng.choice((
            f"/static/css/main.{_token(s.rng, 8)}.css", f"/static/js/app.{_token(s.rng, 8)}.js",
            f"/images/p{s.rng.randint(1, 5000)}.jpg", "/fonts/inter.woff2", "/favicon.ico"))
        status = 304 if s.rng.random() < 0.3 else 200
        s.hit("GET", asset, status, 0 if status == 304 else s.rng.randint(800, 250_000),
              referer=SITE + page, **labels)


def _browse(s: _Session) -> None:
    previous = "-"
    for _ in range(s.rng.randint(2, 15)):
        page = _page_uri(s.rng)
        missing = s.rng.random() < 0.03           # broken link
        s.hit("GET", page, 404 if missing else 200,
              s.rng.randint(150, 600) if missing else s.rng.randint(5_000, 60_000),
              referer=previous)
        if not missing:
            _assets(s, page)
        previous = SITE + page
        if s.rng.random() < 0.08:                 # logs in (maybe mistypes once)
            s.wait(s.rng.uniform(5, 20))
            if s.rng.random() < 0.5:              # sent to login, then back to this page
                s.hit("GET", f"/login?next={quote(page, safe='')}", 200,
                      s.rng.randint(3_000, 6_000), referer=SITE + page)
                s.wait(s.rng.uniform(4, 15))
            if s.rng.random() < 0.2:
                s.hit("POST", "/login", 401, s.rng.randint(100, 300), referer=SITE + "/login")
                s.wait(s.rng.uniform(4, 15))
            s.hit("POST", "/login", 302, 0, referer=SITE + "/login")
        if s.rng.random() < 0.04:                 # password-reset link from an email
            s.hit("GET", f"/reset-password?token=eyJhbGciOiJIUzI1NiJ9.{_token(s.rng, 60)}",
                  200, s.rng.randint(3_000, 8_000))
        s.wait(s.rng.lognormvariate(2.3, 0.8))   # reading time, median ~10 s


def _api(s: _Session) -> None:
    for _ in range(s.rng.randint(5, 40)):
        roll = s.rng.random()
        if roll < 0.5:
            s.hit("GET", f"/api/v1/products?page={s.rng.randint(1, 30)}&limit=20", 200,
                  s.rng.randint(2_000, 9_000))
        elif roll < 0.75:
            s.hit("POST", "/api/v1/events", 204, 0)
        elif roll < 0.95:
            s.hit("GET", "/api/v1/cart", 200, s.rng.randint(200, 2_000))
        else:
            s.hit("GET", "/api/v1/orders/" + str(s.rng.randint(1, 99_999)), 404, 120)
        s.wait(s.rng.uniform(1, 30))


def _crawler(s: _Session) -> None:
    s.hit("GET", "/robots.txt", 200, 312)
    s.wait(s.rng.uniform(0.5, 2))
    s.hit("GET", "/sitemap.xml", 200, s.rng.randint(20_000, 90_000))
    for _ in range(s.rng.randint(20, 120)):
        s.wait(s.rng.uniform(0.5, 4))
        stale = s.rng.random() < 0.05
        s.hit("GET", _page_uri(s.rng).split("&fbclid")[0], 404 if stale else 200,
              300 if stale else s.rng.randint(5_000, 60_000))


def _monitor(s: _Session) -> None:
    path = s.rng.choice(("/health", "/healthz", "/metrics"))
    for _ in range(s.rng.randint(120, 360)):      # 20-60 minutes
        s.hit("GET", path, 200, s.rng.randint(2, 4_000))
        s.wait(10 + s.rng.uniform(-0.5, 0.5))


# ---------------------------------------------------------------------------
# Attackers
# ---------------------------------------------------------------------------

TARGETS = {
    "sqli": (("/products", "id"), ("/search", "q"), ("/api/v1/orders", "sort"),
             ("/category/books", "page")),
    "xss": (("/search", "q"), ("/comments", "text"), ("/profile", "name")),
    "traversal": (("/download", "file"), ("/static", "path"), ("/view", "template")),
    "cmdi": (("/tools/ping", "host"), ("/api/v1/convert", "filename")),
    "ssrf": (("/fetch", "url"), ("/api/v1/webhook", "callback"), ("/image", "src")),
    "open_redirect": (("/login", "next"), ("/logout", "redirect"),
                      ("/oauth/callback", "return_to")),
    "crlf": (("/redirect", "url"), ("/set-language", "lang")),
    "file_inclusion": (("/view", "page"), ("/index.php", "include"), ("/help", "topic")),
}


def _attacker_ua(s: _Session, split: str) -> str:
    roll = s.rng.random()
    if roll < 0.35:
        return s.rng.choice(pool("tool_user_agents", split))
    if roll < 0.75:
        return s.rng.choice(BROWSER_UAS)            # disguised as a browser
    return s.rng.choice(SCRIPT_UAS)


def _recon(s: _Session, split: str) -> None:
    """
    A person-driven attack often starts with a look around. Those REQUESTS
    are harmless, so they're labelled normal. Attack tools skip this, so a
    session with a tool User-Agent has no recon (a "normal" request sent by
    sqlmap would be a label the rules rightly disagree with).
    """
    if s.ua in pool("tool_user_agents", split):
        return
    for _ in range(s.rng.randint(0, 3)):
        s.hit("GET", _page_uri(s.rng), 200, s.rng.randint(5_000, 60_000),
              label="normal", category="recon")
        s.wait(s.rng.uniform(1, 15))


def _payload_uri(s: _Session, family: str, split: str) -> str:
    path, param = s.rng.choice(TARGETS[family])
    return f"{path}?{param}={_encode(s.rng, s.rng.choice(pool(family, split)))}"


def _stealth(s: _Session, family: str, split: str) -> None:
    """
    A careful human attacker: a real browser, real browsing (pages, assets,
    referers, reading time), and now and then one payload, which the app
    usually answers with 200. Their BEHAVIOUR looks normal; only the
    payload requests themselves are malicious. This is the case that shows
    whether a model learned the attack or just "noisy sessions".
    """
    s.ua = s.rng.choice(BROWSER_UAS)
    previous, sent = "-", 0
    for i in range(pages := s.rng.randint(4, 15)):
        page = _page_uri(s.rng)
        s.hit("GET", page, 200, s.rng.randint(5_000, 60_000), referer=previous,
              label="normal", category="recon")
        _assets(s, page, label="normal", category="recon")
        previous = SITE + page
        s.wait(s.rng.lognormvariate(2.3, 0.8))
        if s.rng.random() < 0.35 or (i == pages - 1 and sent == 0):
            s.hit("GET", _payload_uri(s, family, split), 200 if s.rng.random() < 0.85 else 500,
                  s.rng.randint(3_000, 40_000), referer=previous,
                  note=f"{family} attempt (stealth)")
            sent += 1
            s.wait(s.rng.lognormvariate(2.3, 0.8))


def _injection(family: str, style: str | None = None) -> Callable[[_Session, str], None]:
    def run(s: _Session, split: str) -> None:
        chosen = style or s.rng.choices(("automated", "manual", "stealth"), (4, 3, 3))[0]
        if chosen == "stealth":
            return _stealth(s, family, split)
        s.ua = _attacker_ua(s, split)
        _recon(s, split)
        automated = chosen == "automated"
        for _ in range(s.rng.randint(10, 60) if automated else s.rng.randint(3, 12)):
            # Most apps answer bad input with 200; some error out or block.
            status = s.rng.choices((200, 500, 400, 403), weights=(60, 15, 15, 10))[0]
            s.hit("GET", _payload_uri(s, family, split), status, s.rng.randint(150, 40_000),
                  note=f"{family} attempt")
            s.wait(s.rng.uniform(0.2, 2) if automated else s.rng.uniform(3, 20))
    return run


def _log4shell(s: _Session, split: str) -> None:
    s.ua = s.rng.choice(SCRIPT_UAS + BROWSER_UAS[:1])
    for _ in range(s.rng.randint(1, 6)):
        payload = s.rng.choice(pool("log4shell", split))
        where = s.rng.random()
        status = s.rng.choice((200, 404, 400))
        if where < 0.5:      # the classic: in a header that gets logged
            s.hit("GET", "/", status, s.rng.randint(150, 30_000), ua=payload, note="in UA")
        elif where < 0.8:
            s.hit("GET", "/?x=" + _encode(s.rng, payload), status, s.rng.randint(150, 30_000),
                  note="in query")
        else:
            s.hit("GET", "/", status, s.rng.randint(150, 30_000), referer=payload,
                  note="in referer")
        s.wait(s.rng.uniform(0.5, 5))


def _scanner(s: _Session, split: str) -> None:
    roll = s.rng.random()
    s.ua = (s.rng.choice(pool("tool_user_agents", split)) if roll < 0.6
            else s.rng.choice(BROWSER_UAS) if roll < 0.9 else "-")
    paths = pool("scanner_paths", split)
    prefixes = ("", "", "/old", "/backup", "/v1", "/site", "/test")
    for _ in range(s.rng.randint(30, 200)):
        path = s.rng.choice(prefixes) + s.rng.choice(paths)
        status = s.rng.choices((404, 403, 200, 301), weights=(84, 10, 4, 2))[0]
        s.hit("GET", path, status, s.rng.randint(150, 600), note="probe")
        s.wait(s.rng.uniform(0.05, 0.6))


def _bruteforce(s: _Session, split: str) -> None:
    s.ua = s.rng.choice((*SCRIPT_UAS, "Mozilla/5.0 (Hydra)", *BROWSER_UAS[:2]))
    path = s.rng.choice(pool("login_paths", split))
    attempts = s.rng.randint(15, 120)
    for i in range(attempts):
        success = i == attempts - 1 and s.rng.random() < 0.3
        s.hit("POST", path, 302 if success else 401, 0 if success else s.rng.randint(100, 300),
              note="password guessed" if success else "failed login")
        s.wait(s.rng.uniform(0.3, 4))


# ---------------------------------------------------------------------------
# Mixing sessions into one log
# ---------------------------------------------------------------------------

# Share of SESSIONS (not lines). Scanners and monitors produce many lines
# per session; browsing produces few.
_MIX: tuple[tuple[str, str, float], ...] = (
    ("normal", "browse", 0.56), ("normal", "api", 0.10), ("normal", "crawler", 0.03),
    ("normal", "monitor", 0.01),
    ("attack", "sqli", 0.04), ("attack", "xss", 0.03), ("attack", "traversal", 0.03),
    ("attack", "cmdi", 0.02), ("attack", "ssrf", 0.02), ("attack", "log4shell", 0.03),
    ("attack", "open_redirect", 0.02), ("attack", "crlf", 0.02),
    ("attack", "file_inclusion", 0.02),
    ("attack", "scanner", 0.03), ("attack", "bruteforce", 0.04),
)

_ATTACKS: dict[str, Callable[[_Session, str], None]] = {
    **{family: _injection(family) for family in TARGETS},
    "log4shell": _log4shell, "scanner": _scanner, "bruteforce": _bruteforce,
}


def _identity(rng: random.Random, label: str, category: str, first: bool) -> tuple[str, str]:
    if category == "monitor":
        return _internal_ip(rng), rng.choice(MONITOR_UAS)
    if category == "api":
        return _public_ip(rng), rng.choice(API_UAS)
    if category == "crawler":
        return _public_ip(rng), rng.choice(CRAWLER_UAS)
    if category == "browse":
        roll = rng.random()
        ip = (rng.choice(SHARED_IPS) if roll < 0.10
              else _internal_ip(rng) if roll < 0.15 else _public_ip(rng))
        return ip, rng.choice(BROWSER_UAS)
    # Attackers: mostly external, but insiders exist (always at least one).
    return (_internal_ip(rng) if first or rng.random() < 0.08 else _public_ip(rng)), ""


def generate(split: str, sessions: int = 2000, seed: int = 1) -> list[Record]:
    """Simulate `sessions` actors over one week; return their requests in time order."""
    pool("sqli", split)  # validates the split name early
    rng = random.Random(seed)
    records: list[tuple[datetime, int, int, Record]] = []
    session_no = 0
    first_attacker = True
    for label, category, share in _MIX:
        for _ in range(max(1, round(share * sessions))):
            ip, ua = _identity(rng, label, category, first_attacker and label == "attack")
            first_attacker &= label != "attack"
            start = START + timedelta(seconds=rng.uniform(0, SPAN.total_seconds()))
            s = _Session(random.Random(rng.random()), ip, ua, start, label, category,
                         session_no)
            if label == "attack":
                _ATTACKS[category](s, split)
            else:
                {"browse": _browse, "api": _api, "crawler": _crawler,
                 "monitor": _monitor}[category](s)
            records.extend((r.ts, session_no, i, r) for i, r in enumerate(s.records))
            session_no += 1
    records.sort(key=lambda item: item[:3])
    return [r for *_, r in records]


def write_log(records: list[Record], log_path: Path, labels_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("".join(r.line + "\n" for r in records), encoding="utf-8")
    with labels_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["line", "label", "category", "session", "note"])
        for i, r in enumerate(records, start=1):
            writer.writerow([i, r.label, r.category, r.session, r.note])

r"""
Attack signatures: what malicious requests look like, as compiled regexes.

These live under core/features (not core/detection) because two consumers
use them: the rule engine (Step 2) and the feature extractor (Step 3).

All patterns run against DECODED text (see decode_uri) and ignore case.
Style: re.VERBOSE lets each alternative sit on its own line with a comment.
In verbose mode spaces are ignored, so a real space is written as \s, and
'#' starts a comment, so a literal '#' is written as \#.
"""

import re
from urllib.parse import unquote

_FLAGS = re.IGNORECASE | re.VERBOSE

# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------

_MAX_DECODE_ROUNDS = 5


def decode_uri_layers(text: str) -> tuple[str, int]:
    """
    URL-decode repeatedly until the text stops changing.
    Returns (decoded_text, number_of_layers_removed).

    Attackers encode payloads so naive filters miss them:
        '      -> %27     (single encoding, 1 layer)
        %27    -> %2527   (double: '%' itself becomes %25, 2 layers)
    The server/app may decode more than once, so we must too. The round
    limit stops a hostile input from making us loop for a long time.

    '+' means space in query strings, but only in the ORIGINAL text. It's
    replaced once, up front, and doesn't count as a layer. If we turned '+'
    into space on every round, an encoded plus (%2B -> '+') would wrongly
    become a space too: "1%2B1" must decode to "1+1", not "1 1".
    """
    text = text.replace("+", " ")
    layers = 0
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
        layers += 1
    return text, layers


def decode_uri(text: str) -> str:
    """Fully decoded text (see decode_uri_layers)."""
    return decode_uri_layers(text)[0]


# ---------------------------------------------------------------------------
# Injection attacks (matched against the decoded URI)
# ---------------------------------------------------------------------------

SQLI = re.compile(r"""
      \bunion\b (?:\s+all)? \s+ select\b        # UNION SELECT: bolt our own query on
    | (?:['"]|\d) \s* \b(?:or|and)\b \s+        # tautology: ' OR 1=1  /  ' OR 'a'='a
      (?P<q>['"]?) (?P<w>\w+) (?P=q)            #   left side   (quote + word + quote)
      \s*=\s* (?P=q)(?P=w)\b                    #   = the SAME thing again
    | ['"] \s* (?:--|\#|/\*)                    # quote then comment: admin'--
    | \b(?:sleep|benchmark|pg_sleep)\s*\(       # time-based blind: make the DB wait
    | \bwaitfor\s+delay\b                       # same, MS SQL
    | ;\s*(?:drop|delete|insert|update|create|alter|truncate|exec)\b  # stacked query
    | \b(?:extractvalue|updatexml)\s*\(         # error-based (MySQL)
    | @@version | \binformation_schema\b        # DB fingerprinting / schema dumping
""", _FLAGS)

XSS = re.compile(r"""
      <\s*(?:script|svg|iframe|img|body|object|embed)\b   # HTML tags that run code
    | \bon(?:error|load|mouseover|focus|click|toggle|begin)\s*=  # event handlers
    | \bjavascript\s*:                                    # javascript: URLs
    | document\.cookie                                    # cookie theft
""", _FLAGS)

PATH_TRAVERSAL = re.compile(r"""
      \.\.[/\\]                                  # ../  or  ..\  (climb a directory)
    | /etc/(?:passwd|shadow|hosts)\b             # classic Linux targets
    | \b(?:win|boot)\.ini\b                      # classic Windows targets
""", _FLAGS)

_SHELL_COMMANDS = (r"(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping"
                   r"|rm|chmod|python3?|perl|nslookup|sleep)")

COMMAND_INJECTION = re.compile(rf"""
    (?: ; | \| | && | \$\( | ` )                 # shell separators / substitution
    \s* {_SHELL_COMMANDS}
    (?= [\s;|&<>] | $ )                          # followed by a space, separator or end
""", _FLAGS)                                     # so ';id=5' (a URL param) won't match

LOG4SHELL = re.compile(r"""
    \$\{ [^}]{0,30}? (?: jndi | lower: | upper: | env: | sys: | ::- )
""", _FLAGS)                                     # ${jndi:...}  and obfuscations like
                                                 # ${${lower:j}ndi:...}

SSRF = re.compile(r"""
    (?:https?|gopher|dict|ftp)://                # a URL inside the request...
    (?:                                          # ...pointing at an INTERNAL host
        169\.254\.169\.254                       #   cloud metadata (AWS/Azure/GCP)
      | metadata\.google\.internal
      | localhost
      | 127\.\d{1,3}\.\d{1,3}\.\d{1,3}
      | 0\.0\.0\.0
      | \[::1?\]
      | 10\.\d{1,3}\.\d{1,3}\.\d{1,3}            #   private ranges (RFC 1918)
      | 192\.168\.\d{1,3}\.\d{1,3}
      | 172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}
    )
    (?= [:/?&\#] | $ )
""", _FLAGS)

FILE_INCLUSION = re.compile(r"""
    \b(?:php|phar|zip|data|expect|glob|file)://  # wrappers that read local files/code
""", _FLAGS)

CRLF_INJECTION = re.compile(r"[\r\n]")           # decoded %0d%0a: forge new headers

OPEN_REDIRECT = re.compile(r"""
    [?&] (?: next | redirect(?:_uri|_url)? | return(?:_?to|_url)? | goto
           | dest(?:ination)? | continue | rurl | target ) =
    \s* (?: (?:https?:)?// | /\\ | \\\\ )        # value leaves our site: //evil, https://evil
""", _FLAGS)

# ---------------------------------------------------------------------------
# Evasion (matched against the RAW, undecoded URI)
# ---------------------------------------------------------------------------

DOUBLE_ENCODED = re.compile(r"%25[0-9a-f]{2}", re.IGNORECASE)  # %25 = encoded '%'

ENCODED_CHAR = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)  # any %xx sequence

# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

# Every URI attack family. The feature extractor counts how many match, to
# give the ML models a summary of what the rules see.
URI_ATTACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    SQLI, XSS, PATH_TRAVERSAL, COMMAND_INJECTION, LOG4SHELL, SSRF,
    FILE_INCLUSION, CRLF_INJECTION, OPEN_REDIRECT,
)

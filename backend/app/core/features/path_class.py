"""
Three kinds of request, for behaviour rules that count them differently.

  asset      images, scripts, styles: one page view loads dozens at once
  automatic  icons a browser asks for by itself, whether or not they exist
  page       everything else: something somebody chose to request

Assets are recognised by file extension, or by path prefixes the site's owner
names (a shop may serve images from /image/123, with no extension).
"""

import posixpath
import re
from urllib.parse import unquote

from app.core.features.extractor import file_extension

# File extensions, grouped by what they mean for security. A model can't
# learn from 300 rare extensions, but it can learn from 6 meaningful groups.
_EXTENSION_GROUPS: dict[str, frozenset[str]] = {
    "static": frozenset({".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                         ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".pdf"}),
    "page": frozenset({".html", ".htm", ".txt", ".xml", ".json"}),
    "script": frozenset({".php", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".py", ".sh", ".exe"}),
    "sensitive": frozenset({".env", ".git", ".svn", ".htaccess", ".htpasswd", ".ini", ".conf",
                            ".config", ".yml", ".yaml", ".bak", ".old", ".orig", ".swp",
                            ".sql", ".db", ".sqlite", ".log", ".key", ".pem", ".zip",
                            ".tar", ".gz", ".rar", ".7z"}),
}


def extension_group(ext: str) -> str:
    if not ext:
        return "none"
    for group, members in _EXTENSION_GROUPS.items():
        if ext in members:
            return group
    return "other"


PAGE, ASSET, AUTOMATIC = "p", "a", "i"

# Only at the root: that's where browsers look without being told to.
_AUTOMATIC = re.compile(r"/(favicon\.ico|apple-touch-icon(-\d+x\d+)?(-precomposed)?\.png)")


def path_class(method: str, path: str, asset_prefixes: tuple[str, ...] = ()) -> str:
    if method not in ("GET", "HEAD"):
        return PAGE
    # Resolve %2e%2e and ".." first, or /image/../admin would pass as an image.
    clean = posixpath.normpath(unquote(path) or "/")
    if _AUTOMATIC.fullmatch(clean):
        return AUTOMATIC
    if extension_group(file_extension(clean)) == "static":
        return ASSET
    if any(clean == p or clean.startswith(p + "/") for p in asset_prefixes):
        return ASSET
    return PAGE

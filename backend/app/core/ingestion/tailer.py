"""
Follow a log file while nginx is still writing it.

    tailer = LogTailer(path, position=Position.load(state_file))
    for line in tailer.read(500):       # never blocks; [] when nothing is new
        ...
        line.position().save(state_file)

What can happen to the file in the meantime, and what is done about it:

  * Half a line is there: it's left alone until its newline arrives.
  * Rotation (access.log renamed to access.log.1, a new access.log created):
    nginx keeps writing to the RENAMED file until it's told to reopen, so the
    old file is read until it has been quiet for `rotate_wait` seconds, and
    only then the new one.
  * Truncation in place (copytruncate): start again at the beginning.
  * We were stopped: a saved Position names the file by inode and by its
    first bytes, not by name, so it's found again even after several
    rotations. If it's gone, `lost_position` says lines may be missing.
"""

import hashlib
import json
import os
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

_CHUNK = 64 * 1024
_HEAD = 256                  # bytes that identify a file together with its inode
# nginx accepts at most 32 KB of request headers and writes a strange byte as
# \xNN, so real lines stay below 128 KB. Longer ones are cut into pieces.
MAX_LINE_BYTES = 256 * 1024
# access.log.1 (numbered) and access.log-20261201 (dateext). Not .gz, not .bak.
_ROTATED_SUFFIX = re.compile(r"\.\d+|-\d{8}(-?\d+)?")


@dataclass(frozen=True)
class Position:
    """Where reading should continue: just after a line that was dealt with."""

    inode: int
    offset: int
    head_length: int
    head_hash: str

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Position":
        try:
            return cls(int(d["inode"]), int(d["offset"]), int(d["head_length"]),
                       str(d["head_hash"]))
        except (KeyError, TypeError) as exc:
            raise ValueError(f"not a log position: {exc}") from exc

    def save(self, path: Path) -> None:
        # Write a new file, then swap it in: a crash half way leaves the old one.
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(self.to_dict()) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path) -> "Position | None":
        """None if there's no file yet. ValueError if it isn't a position."""
        try:
            return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            return None


def _hash(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=8).hexdigest()


class _OpenFile:
    def __init__(self, path: Path, offset: int = 0) -> None:
        self.file = path.open("rb", buffering=0)
        self.inode = os.fstat(self.file.fileno()).st_ino
        self.read_to = offset                      # bytes fetched from the file
        self.head = self.first_bytes(min(_HEAD, offset))
        self.file.seek(offset)

    def first_bytes(self, n: int) -> bytes:
        return os.pread(self.file.fileno(), n, 0)

    def was_replaced(self) -> bool:
        """Truncated since we last read, even if it has grown past that point again."""
        return (os.fstat(self.file.fileno()).st_size < self.read_to
                or self.first_bytes(len(self.head)) != self.head)

    def read(self) -> bytes:
        chunk = self.file.read(_CHUNK) or b""
        self.read_to += len(chunk)
        if chunk and len(self.head) < _HEAD:
            self.head = self.first_bytes(min(_HEAD, self.read_to))
        return chunk


def _position(source: _OpenFile, offset: int) -> Position:
    head = source.head[:offset]
    return Position(source.inode, offset, len(head), _hash(head))


@dataclass(frozen=True, slots=True)
class LogLine:
    text: str
    id: str             # same line, same id, also after a restart
    end: int            # offset just after this line
    source: _OpenFile

    def position(self) -> Position:
        return _position(self.source, self.end)


class LogTailer:
    def __init__(self, path: Path, position: Position | None = None, from_start: bool = False,
                 rotate_wait: float = 5.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._path = path
        self._rotate_wait = rotate_wait
        self._clock = clock
        self._source: _OpenFile | None = None
        self._lines: deque[bytes] = deque()     # complete, not returned yet
        self._partial = b""
        self._offset = 0                        # just after the last returned line
        self._skip_first = False
        self._quiet_since: float | None = None  # rotated, and nothing new since then
        self.lost_position = False

        if position is not None:
            found = self._find(position)
            self.lost_position = found is None
            self._open(found or path, position.offset if found else 0)
        elif from_start:
            self._open(path, 0)
        else:
            try:
                size = path.stat().st_size
            except FileNotFoundError:
                return
            self._open(path, size)
            if self._source and size and os.pread(self._source.file.fileno(), 1,
                                                  size - 1) != b"\n":
                self._skip_first = True

    # ---- finding files ---------------------------------------------------------

    def _files(self) -> list[Path]:
        """Uncompressed rotated files from old to new, then the current one."""
        found = []
        for p in self._path.parent.glob(self._path.name + "*"):
            if _ROTATED_SUFFIX.fullmatch(p.name[len(self._path.name):]):
                try:
                    found.append((p.stat().st_mtime_ns, p))
                except FileNotFoundError:       # rotated again while we looked
                    continue
        return [p for _, p in sorted(found)] + [self._path]

    def _find(self, position: Position) -> Path | None:
        for path in reversed(self._files()):
            try:
                with path.open("rb") as f:
                    stat = os.fstat(f.fileno())
                    if (stat.st_ino == position.inode and stat.st_size >= position.offset
                            and _hash(f.read(position.head_length)) == position.head_hash):
                        return path
            except OSError:
                continue
        return None

    def _next_file(self) -> Path:
        files = self._files()
        for i, path in enumerate(files[:-1]):
            try:
                if self._source and path.stat().st_ino == self._source.inode:
                    return files[i + 1]
            except FileNotFoundError:
                continue
        return self._path

    def _open(self, path: Path, offset: int) -> None:
        if self._source is not None:
            self._source.file.close()
        self._source = None
        self._partial, self._offset, self._quiet_since = b"", offset, None
        self._skip_first = False
        try:
            self._source = _OpenFile(path, offset)
        except FileNotFoundError:               # between rename and create
            return

    def _is_current(self) -> bool:
        try:
            return self._source is not None and self._path.stat().st_ino == self._source.inode
        except FileNotFoundError:
            return True                         # nothing newer to move to yet

    # ---- reading ---------------------------------------------------------------

    def _fill(self) -> bool:
        """Fetch more complete lines. False when there's nothing more for now."""
        if self._source is None:
            self._open(self._path, 0)
            if self._source is None:
                return False
        if self._source.was_replaced():
            self._open(self._path, 0)
            return self._source is not None
        chunk = self._source.read()
        if chunk:
            self._quiet_since = None
            *complete, self._partial = (self._partial + chunk).split(b"\n")
            self._lines.extend(line + b"\n" for line in complete)
            if len(self._partial) >= MAX_LINE_BYTES:
                self._lines.append(self._partial)
                self._partial = b""
            return True
        if self._is_current():
            self._quiet_since = None
            return False
        if self._quiet_since is None:
            self._quiet_since = self._clock()
        if self._clock() - self._quiet_since < self._rotate_wait:
            return False
        if self._partial:                       # nobody will finish this line any more
            self._lines.append(self._partial)
            self._partial = b""
            return True
        self._open(self._next_file(), 0)
        return self._source is not None

    def read(self, max_lines: int) -> list[LogLine]:
        """Up to max_lines new lines, without waiting for more."""
        out: list[LogLine] = []
        while len(out) < max_lines:
            if not self._lines:
                if not self._fill():
                    break
                continue
            raw = self._lines.popleft()
            start, self._offset = self._offset, self._offset + len(raw)
            if self._skip_first:
                self._skip_first = not raw.endswith(b"\n")
                continue
            assert self._source is not None
            line_id = _hash(b"%d:%d:%b" % (self._source.inode, start, raw))
            out.append(LogLine(raw.rstrip(b"\r\n").decode("utf-8", "replace"), line_id,
                               self._offset, self._source))
        return out

    def position(self) -> Position | None:
        """After the last returned line; before any line, where reading starts."""
        return _position(self._source, self._offset) if self._source else None

    def caught_up(self) -> bool:
        """Every complete line of the current file has been returned."""
        return (not self._lines and self._source is not None and self._is_current()
                and os.fstat(self._source.file.fileno()).st_size <= self._source.read_to)

    def close(self) -> None:
        if self._source is not None:
            self._source.file.close()
            self._source = None

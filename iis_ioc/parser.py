"""Stream records out of IIS W3C logs.

The files are read as bytes and split on newline bytes only. Attackers put
Unicode line separators (U+2028) in URLs, and Python's normal text splitting
would break one request into two at that character.
"""

from __future__ import annotations

import gzip
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterator

LOG_SUFFIXES = {".log", ".txt", ".gz"}


class NotAnIISLog(ValueError):
    """The file has no W3C #Fields line, so its columns are unknown."""


@dataclass(slots=True)
class Record:
    file: str
    line: int
    time: datetime | None = None
    client_ip: str = ""
    forwarded: str = ""
    username: str = ""
    method: str = ""
    path: str = ""
    query: str = ""
    status: str = ""
    substatus: str = ""
    win32: str = ""
    user_agent: str = ""
    referrer: str = ""
    cookie: str = ""
    host: str = ""
    server_ip: str = ""
    server_name: str = ""
    malformed: bool = False
    raw: str = ""

    @property
    def url(self) -> str:
        return f"{self.path}?{self.query}" if self.query else self.path


@dataclass
class FileStats:
    lines: int = 0
    records: int = 0
    malformed: int = 0
    first_malformed: list[int] = field(default_factory=list)


# W3C field name (lower case) -> Record attribute.
FIELD_MAP = {
    "c-ip": "client_ip",
    "cs-username": "username",
    "cs-method": "method",
    "cs-uri-stem": "path",
    "cs-uri-query": "query",
    "sc-status": "status",
    "sc-substatus": "substatus",
    "sc-win32-status": "win32",
    "cs(user-agent)": "user_agent",
    "cs(referer)": "referrer",
    "cs(referrer)": "referrer",
    "cs(cookie)": "cookie",
    "cs-host": "host",
    "cs(host)": "host",
    "s-ip": "server_ip",
    "s-computername": "server_name",
}
# Custom fields have whatever name the admin typed, so match on the header name.
FORWARDED_NAMES = (
    "x-forwarded-for", "x_forwarded_for", "xforwardedfor", "true-client-ip",
    "cf-connecting-ip", "x-real-ip", "x-client-ip", "originalip",
)


def _attribute_for(name: str) -> str | None:
    name = name.lower()
    if name in FIELD_MAP:
        return FIELD_MAP[name]
    if any(known in name for known in FORWARDED_NAMES):
        return "forwarded"
    return None


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # IIS can be set to write logs in the server's ANSI code page.
        return raw.decode("cp1252", errors="replace")


def _byte_lines(path: Path, progress: Callable[[int], None] | None) -> Iterator[bytes]:
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rb") as handle:
        start = handle.read(2)
        handle.seek(0)
        if start in (b"\xff\xfe", b"\xfe\xff"):
            # Notepad or PowerShell re-saved the log as UTF-16.
            text = handle.read().decode("utf-16", errors="replace")
            for line in text.split("\n"):
                yield line.encode("utf-8", errors="replace")
            return
        for line in handle:
            if progress:
                progress(len(line))
            yield line


def _parse_time(date: str, time: str) -> datetime | None:
    try:
        return datetime.fromisoformat(f"{date} {time}").replace(tzinfo=None)
    except ValueError:
        return None


def read_log(
    path: Path,
    stats: FileStats | None = None,
    progress: Callable[[int], None] | None = None,
) -> Iterator[Record]:
    """Yield one Record per request. Raises NotAnIISLog if there is no header."""
    stats = stats if stats is not None else FileStats()
    names: list[str] | None = None
    attributes: list[str | None] = []
    header_date = ""

    for number, raw in enumerate(_byte_lines(path, progress), start=1):
        stats.lines += 1
        raw = raw.rstrip(b"\r\n")
        if number == 1:
            raw = raw.removeprefix(b"\xef\xbb\xbf")
        if not raw.strip(b" \x00"):
            continue  # blank, or the zero padding a crash leaves behind
        line = _decode(raw)

        if line.startswith("#"):
            directive, _, value = line.partition(":")
            if directive.lower() == "#fields":
                # Can change part way through a file when settings are edited.
                names = [n.lower() for n in value.split()]
                attributes = [_attribute_for(n) for n in names]
            elif directive.lower() == "#date":
                header_date = value.strip().split(" ")[0]
            continue

        if names is None:
            raise NotAnIISLog(
                f"{path.name} has no '#Fields:' line. Only the W3C format "
                "(the IIS default) is supported."
            )

        values = line.split(" ")
        if len(values) != len(names):
            stats.malformed += 1
            if len(stats.first_malformed) < 20:
                stats.first_malformed.append(number)
            yield Record(path.name, number, malformed=True, raw=line)
            continue

        stats.records += 1
        record = Record(path.name, number)
        date, time = header_date, ""
        for name, attribute, value in zip(names, attributes, values):
            if value == "-":
                continue
            if name == "date":
                date = value
            elif name == "time":
                time = value
            elif name == "cs-uri":  # HTTPERR logs keep the URL in one field
                record.path, _, record.query = value.partition("?")
            elif attribute:
                setattr(record, attribute, value)
        record.time = _parse_time(date, time)
        yield record


def find_logs(paths: list[Path]) -> list[Path]:
    """Expand folders and drop duplicates, keeping the order given."""
    found: dict[Path, None] = {}
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() in LOG_SUFFIXES:
                    found[child.resolve()] = None
        else:
            found[path.resolve()] = None
    return list(found)

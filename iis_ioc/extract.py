"""Collect findings, IOCs and identifying details from IIS logs."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import zlib
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable
from urllib.parse import unquote_plus

from .detections import (
    CAMPAIGN_INDICATORS, HIGH, RULES, SEVERITY_ORDER, check_record, is_short_name, worst,
)
from .mask import mask_secrets
from .parser import FileStats, NotAnIISLog, Record, read_log

MAX_FINDINGS_PER_SEVERITY = 100_000
MAX_VALUES = 200_000  # different values kept per sheet
FAILED_SIGN_IN = {"1326", "1327", "1330", "1331", "1907", "1909"}
BRUTE_FORCE_COUNT, BRUTE_FORCE_WINDOW = 20, timedelta(minutes=5)
CONTENT_SCAN_COUNT = 50
BLEED_WINDOW = timedelta(seconds=30)

_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,5}[a-z]{2,24}\b", re.I)
_URL = re.compile(r"\b(?:https?|ftp|ldaps?|rmi)://([\w.-]{1,253}|\[[0-9a-f:]{2,39}\])[^\s\"'<>|&,;)]{0,500}", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_HASH = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "fc00::/7", "fe80::/10",
)]
_PERSONAL_NAMES = {
    "user", "username", "userid", "user_id", "uid", "login", "loginid", "email", "mail",
    "upn", "samaccountname", "account", "accountid", "name", "firstname", "first_name",
    "lastname", "last_name", "surname", "fullname", "phone", "mobile", "tel", "dob",
    "birthdate", "ssn", "address", "postcode", "zip", "employeeid", "customerid", "patientid",
}


@dataclass
class Seen:
    """Running totals for one value, such as one IP address."""

    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    statuses: Counter = field(default_factory=Counter)
    related: set = field(default_factory=set)
    flagged: int = 0
    rules: set = field(default_factory=set)
    failed_sign_ins: int = 0

    def add(self, record: Record, rules=(), related: str = "") -> None:
        self.count += 1
        if record.time:
            self.first = min(self.first or record.time, record.time)
            self.last = max(self.last or record.time, record.time)
        if record.status:
            self.statuses[record.status] += 1
        if related and len(self.related) < 50:
            self.related.add(related)
        if rules:
            self.flagged += 1
            self.rules.update(rules)
        if record.status == "401" and record.win32 in FAILED_SIGN_IN:
            self.failed_sign_ins += 1

    @property
    def severity(self) -> str:
        return worst(self.rules) if self.rules else ""


@dataclass
class Finding:
    record: Record
    rules: list[str]
    severity: str


@dataclass
class LogFile:
    name: str
    size: int
    sha256: str
    stats: FileStats
    problem: str = ""


class Table(dict):
    """A dict of Seen that stops taking new values at a limit and counts them."""

    def __init__(self) -> None:
        super().__init__()
        self.dropped = 0

    def note(self, key, record: Record, rules=(), related: str = "") -> None:
        seen = self.get(key)
        if seen is None:
            # Flagged values always get in, so a flood of junk cannot push them out.
            if len(self) >= MAX_VALUES and not rules:
                self.dropped += 1
                return
            seen = self[key] = Seen()
        seen.add(record, rules, related)


def clean_ip(value: str) -> str | None:
    """Return a tidy IP address, without any port, or None."""
    value = value.strip().strip('"').strip("+").strip()
    if value.startswith("["):
        value = value[1:].partition("]")[0]
    elif value.count(":") == 1:
        value = value.partition(":")[0]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def ip_scope(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "Not an IP"
    if address.is_loopback:
        return "This server"
    if any(address in network for network in _INTERNAL if network.version == address.version):
        return "Internal"
    return "Public" if address.is_global else "Reserved"


class Extractor:
    def __init__(self, hide_secrets: bool = True) -> None:
        self.hide_secrets = hide_secrets
        self.files: list[LogFile] = []
        self.records = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.findings: dict[str, list[Finding]] = {s: [] for s in SEVERITY_ORDER}
        self.findings_total: Counter = Counter()
        self.rule_counts: Counter = Counter()
        self.ips = Table()          # (ip, where it came from)
        self.users = Table()
        self.agents = Table()
        self.hosts = Table()        # (type, value)
        self.personal = Table()     # (type, value, where)
        self.flagged_urls = Table()
        self.embedded = Table()     # (type, value) found inside flagged requests
        self.own_names: set[str] = set()
        self._failed: dict[str, deque] = defaultdict(deque)
        self._missing: dict[str, set] = defaultdict(set)
        self._reported: set[tuple[str, str]] = set()
        self._short_404: dict[tuple[str, str], list[datetime]] = defaultdict(list)
        self._partial_998: list[Record] = []

    # -- reading ---------------------------------------------------------

    def add_file(self, path: Path, progress: Callable[[int], None] | None = None) -> None:
        stats = FileStats()
        entry = LogFile(path.name, 0, "", stats)
        self.files.append(entry)
        try:
            entry.size = path.stat().st_size
            with open(path, "rb") as handle:
                entry.sha256 = hashlib.file_digest(handle, "sha256").hexdigest()
            for record in read_log(path, stats, progress):
                self.add(record)
            if stats.records == 0:
                entry.problem = "No requests found in this file."
        except (NotAnIISLog, OSError, EOFError, zlib.error) as error:
            entry.problem = str(error)

    def add(self, record: Record) -> None:
        rules = check_record(record)
        if record.malformed:
            if rules:
                self._report(record, rules)
            return

        self.records += 1
        if record.time:
            self.first = min(self.first or record.time, record.time)
            self.last = max(self.last or record.time, record.time)
        rules += self._behaviour(record)
        self._bleed_candidates(record)
        self._tally(record, rules)
        if rules:
            self._report(record, rules)

    def finish(self) -> "Extractor":
        """Run the checks that need the whole log. Call once, after all files."""
        for record in self._partial_998:
            times = self._short_404.get((record.client_ip, record.server_ip), ())
            if record.time and any(abs(record.time - t) <= BLEED_WINDOW for t in times):
                rules = ["IIS2BLEED"]
                self._report(record, rules)
                self._flag_existing(record, rules)
        for key in [k for k in self.embedded if k[1].lower() in self.own_names]:
            del self.embedded[key]
        return self

    # -- checks across several requests ----------------------------------

    def _behaviour(self, record: Record) -> list[str]:
        hits, ip = [], record.client_ip
        if not ip:
            return hits
        if record.status == "401" and record.win32 in FAILED_SIGN_IN and record.time:
            times = self._failed[ip]
            if times and times[-1] - record.time > BRUTE_FORCE_WINDOW:
                times.clear()  # an older log file was read after a newer one
            times.append(record.time)
            while times and record.time - times[0] > BRUTE_FORCE_WINDOW:
                times.popleft()
            if len(times) >= BRUTE_FORCE_COUNT and ("BRUTE_FORCE", ip) not in self._reported:
                self._reported.add(("BRUTE_FORCE", ip))
                hits.append("BRUTE_FORCE")
        if record.status == "404" and ("CONTENT_SCAN", ip) not in self._reported:
            missing = self._missing[ip]
            missing.add(record.path)
            if len(missing) >= CONTENT_SCAN_COUNT:
                self._reported.add(("CONTENT_SCAN", ip))
                del self._missing[ip]
                hits.append("CONTENT_SCAN")
        return hits

    def _bleed_candidates(self, record: Record) -> None:
        if not record.time:
            return
        if record.status == "206" and record.win32 == "998":
            self._partial_998.append(record)
        elif record.status == "404" and record.win32 in ("0", "") and is_short_name(record.path):
            self._short_404[record.client_ip, record.server_ip].append(record.time)

    def _flag_existing(self, record: Record, rules: list[str]) -> None:
        """Mark values that were already counted when the request was first read."""
        ip = clean_ip(record.client_ip) or record.client_ip
        for table, key in (
            (self.ips, (ip, "Connection")), (self.agents, record.user_agent),
            (self.users, record.username.lower()),
        ):
            if key in table:
                table[key].flagged += 1
                table[key].rules.update(rules)
        self.flagged_urls.note(self.show(record.url), record, rules, record.client_ip)

    # -- totals ----------------------------------------------------------

    def _tally(self, record: Record, rules: list[str]) -> None:
        ip = clean_ip(record.client_ip) or record.client_ip
        if ip:
            self.ips.note((ip, "Connection"), record, rules, record.username)
        for part in record.forwarded.replace("+", "").split(","):
            if forwarded := clean_ip(part):
                self.ips.note((forwarded, "Forwarded header"), record, rules, record.username)
        if record.username:
            self.users.note(record.username.lower(), record, rules, ip)
        if record.user_agent:
            self.agents.note(record.user_agent, record, rules, ip)
        if record.host:
            self.hosts.note(("Host asked for", record.host.lower()), record, rules, ip)
            self.own_names.add(record.host.lower().partition(":")[0])
        if record.server_ip:
            self.hosts.note(("Server IP", record.server_ip), record, rules, ip)
            self.own_names.add(record.server_ip)
        if record.server_name:
            self.hosts.note(("Server name", record.server_name), record, rules, ip)
            self.own_names.add(record.server_name.lower())
        if record.referrer:
            self.hosts.note(("Referrer", self.show(record.referrer)), record, rules, ip)
        self._personal_details(record, rules, ip)
        if rules:
            self.flagged_urls.note(self.show(record.url), record, rules, ip)
            self._embedded_iocs(record, rules, ip)

    def _personal_details(self, record: Record, rules: list[str], ip: str) -> None:
        for where, text in (
            ("URL path", record.path), ("URL query", record.query),
            ("Referrer", record.referrer), ("User name", record.username),
            ("Cookie", record.cookie),
        ):
            if "@" in text or "%40" in text:
                for email in _EMAIL.findall(self.show(unquote_plus(text))):
                    self.personal.note(("Email address", email.lower(), where), record, rules, ip)
        for pair in record.query.split("&") if "=" in record.query else ():
            name, _, value = pair.partition("=")
            if value and name.lower() in _PERSONAL_NAMES:
                value = self.show(unquote_plus(value))[:500]
                self.personal.note((f"Query value: {name.lower()}", value, "URL query"),
                                   record, rules, ip)

    def _embedded_iocs(self, record: Record, rules: list[str], ip: str) -> None:
        text = unquote_plus(unquote_plus(f"{record.url} {record.user_agent} {record.referrer}"))
        found = set()
        for match in _URL.finditer(text):
            host = match.group(1).strip("[]").lower()
            if host in self.own_names:
                continue
            found.add(("URL", self.show(match.group(0))))
            found.add(("IP address" if clean_ip(host) else "Domain", host))
        # A bare a.b.c.d is often a version number, as in Chrome/120.0.0.0, so
        # leave the user agent out here.
        for candidate in _IPV4.findall(unquote_plus(record.url)):
            if clean_ip(candidate):
                found.add(("IP address", candidate))
        found.update(("File hash", h.lower()) for h in _HASH.findall(self.show(unquote_plus(record.url))))
        lowered = text.lower()
        for indicator in CAMPAIGN_INDICATORS:
            if indicator in lowered and "/" not in indicator:
                found.add(("IP address" if clean_ip(indicator) else "Domain", indicator))
        for key in found:
            self.embedded.note(key, record, rules, ip)

    def _report(self, record: Record, rules: list[str]) -> None:
        severity = worst(rules)
        self.findings_total[severity] += 1
        self.rule_counts.update(rules)
        kept = self.findings[severity]
        if len(kept) < MAX_FINDINGS_PER_SEVERITY:
            kept.append(Finding(record, rules, severity))

    # -- results ---------------------------------------------------------

    def show(self, text: str) -> str:
        return mask_secrets(text) if self.hide_secrets else text

    def all_findings(self) -> list[Finding]:
        """Worst first, then oldest first."""
        return [
            finding
            for severity in SEVERITY_ORDER
            for finding in sorted(
                self.findings[severity],
                key=lambda f: (f.record.time or datetime.max, f.record.file, f.record.line),
            )
        ]

    def iocs(self) -> list[tuple[str, str, Seen, str]]:
        """(type, value, totals, note), worst first."""
        rows = []
        for (ip, origin), seen in self.ips.items():
            if seen.rules:
                scope = ip_scope(ip)
                note = ("" if scope in ("Public", "Reserved")
                        else f"{scope}. Do not block without checking.")
                if origin != "Connection":
                    note = f"From the forwarded header, which a client can fake. {note}".strip()
                rows.append(("IP address", ip, seen, note))
        for agent, seen in self.agents.items():
            if seen.rules:
                note = "Common browsers appear here too. Do not block on this alone."
                rows.append(("User agent", self.show(agent), seen,
                             note if agent.startswith("Mozilla/") else ""))
        for user, seen in self.users.items():
            if seen.rules:
                rows.append(("User name", user, seen, "Signed-in user on a flagged request."))
        rows += [("Requested URL", url, seen, "") for url, seen in self.flagged_urls.items()]
        rows += [(kind, value, seen, "Found inside a flagged request.")
                 for (kind, value), seen in self.embedded.items()]
        return sorted(rows, key=lambda r: (SEVERITY_ORDER[r[2].severity], r[0], -r[2].flagged))

    def warnings(self) -> list[str]:
        notes = [f"{f.name}: {f.problem}" for f in self.files if f.problem]
        bad = sum(f.stats.malformed for f in self.files)
        if bad:
            notes.append(f"{bad:,} lines did not fit the log's columns. They were still checked "
                         "for attacks but are not in the totals. See the Log files sheet.")
        direct = {ip: s.count for (ip, origin), s in self.ips.items() if origin == "Connection"}
        forwarded = any(origin != "Connection" for _, origin in self.ips)
        if direct and not forwarded and self.records >= 20:
            top = max(direct, key=direct.get)
            if ip_scope(top) == "Internal" and direct[top] / self.records > 0.9:
                notes.append(f"Nearly all requests come from {top}, an internal address. That is "
                             "probably a load balancer or proxy, so the real client IPs are not in "
                             "this log. Check the proxy's own logs.")
        for name, table in (("IP addresses", self.ips), ("Users", self.users),
                            ("User agents", self.agents), ("Hosts and referrers", self.hosts),
                            ("Personal details", self.personal)):
            if table.dropped:
                notes.append(f"{name}: stopped adding new unflagged values after {MAX_VALUES:,}.")
        for severity, total in self.findings_total.items():
            if total > len(self.findings[severity]):
                notes.append(f"Findings shows the first {MAX_FINDINGS_PER_SEVERITY:,} of "
                             f"{total:,} {severity} rows.")
        return notes


def server_reply(finding: Finding) -> str:
    """Say in plain words what the status code does and does not tell you."""
    status = finding.record.status
    if "NEMESIIS" in finding.rules:
        return "Check the server. This exploit can work whatever the status."
    if not status:
        return "No status in the log"
    if status.startswith("2"):
        return "Server accepted the request. Check this first."
    if status.startswith("3"):
        return "Redirected"
    if status in ("401", "403"):
        return "Refused"
    if status == "404":
        return "Not found"
    if status.startswith("5"):
        return "Server error. The request may have reached the app."
    return "Rejected" if status.startswith("4") else ""


def analyse(paths, hide_secrets=True, progress=None) -> Extractor:
    extractor = Extractor(hide_secrets)
    for path in paths:
        extractor.add_file(path, progress)
    return extractor.finish()

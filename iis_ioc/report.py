"""Write the Excel workbook.

Everything in an IIS log is chosen by whoever sent the request, so a value can
start with '=' to try to run as a formula. Every log value goes through
write_string, which stores it as text, and links are never created.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import xlsxwriter

from . import __version__
from .detections import RULES, SEVERITY_ORDER
from .extract import Extractor, Seen, ip_scope, server_reply

EXCEL_ROWS = 1_048_575  # without the heading row
CELL_LIMIT = 16_000  # Excel allows 32,767, and some characters count twice
# Characters that are not allowed in the file and would make Excel call it corrupt.
_NOT_ALLOWED = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
FILL = {"High": "#F8CBAD", "Medium": "#FFE699", "Low": "#DDEBF7"}


def defang(kind: str, value: str) -> str:
    """Make an indicator safe to paste into email or chat."""
    if kind in ("IP address", "Domain"):
        return value.replace(".", "[.]").replace(":", "[:]")
    if kind == "URL":
        scheme, separator, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        return scheme.replace("tt", "xx") + separator + host.replace(".", "[.]") + slash + path
    return ""


class Report:
    def __init__(self, path: Path) -> None:
        self.book = xlsxwriter.Workbook(str(path), {
            "constant_memory": True, "strings_to_formulas": False,
            "strings_to_urls": False, "strings_to_numbers": False,
        })
        base = {"font_name": "Calibri", "font_size": 11, "valign": "top"}
        self.text = self.book.add_format({**base, "quote_prefix": True})
        self.wrap = self.book.add_format({**base, "quote_prefix": True, "text_wrap": True})
        self.bold = self.book.add_format({**base, "bold": True})
        self.title = self.book.add_format({**base, "bold": True, "font_size": 16})
        self.head = self.book.add_format(
            {**base, "bold": True, "bg_color": "#1F3864", "font_color": "white"})
        self.number = self.book.add_format({**base, "num_format": "#,##0", "align": "left"})
        self.time = self.book.add_format(
            {**base, "num_format": "yyyy-mm-dd hh:mm:ss", "align": "left"})
        self.severity = {
            name: self.book.add_format({**base, "bg_color": colour, "bold": True})
            for name, colour in FILL.items()
        }

    def cell(self, sheet, row: int, column: int, value, style=None) -> None:
        if value is None or value == "":
            return
        if isinstance(value, datetime):
            if value.year >= 1900:  # Excel has no earlier dates
                sheet.write_datetime(row, column, value, style or self.time)
        elif isinstance(value, int):
            sheet.write_number(row, column, value, style or self.number)
        else:
            text = _NOT_ALLOWED.sub(lambda m: f"\\u{ord(m.group()):04x}", str(value))
            if len(text) > CELL_LIMIT:
                text = text[:CELL_LIMIT] + " [cut]"
            sheet.write_string(row, column, text, style or self.text)

    def table(self, name: str, columns: list[tuple[str, int]], rows) -> None:
        sheet = self.book.add_worksheet(name)
        sheet.freeze_panes(1, 0)
        for index, (heading, width) in enumerate(columns):
            sheet.set_column(index, index, width)
            sheet.write_string(0, index, heading, self.head)
        last = 0
        for last, row in enumerate(rows, start=1):
            if last > EXCEL_ROWS:
                last = EXCEL_ROWS
                break
            for index, value in enumerate(row):
                style = self.severity.get(value) if columns[index][0] == "Severity" else None
                self.cell(sheet, last, index, value, style)
        if last == 0:
            sheet.write_string(1, 0, "Nothing found", self.text)
        sheet.autofilter(0, 0, max(last, 1), len(columns) - 1)


def _names(rules) -> str:
    return "; ".join(RULES[r].name for r in sorted(
        rules, key=lambda r: (SEVERITY_ORDER[RULES[r].severity], r)))


def _statuses(seen: Seen) -> str:
    return ", ".join(f"{code} x{count}" for code, count in seen.statuses.most_common(6))


def _related(seen: Seen, limit: int = 10) -> str:
    values = sorted(seen.related)
    more = "50 or more in total" if len(values) >= 50 else f"{len(values) - limit} more"
    return ", ".join(values[:limit]) + (f" ({more})" if len(values) > limit else "")


def _by_count(table):
    return sorted(table.items(), key=lambda item: (
        SEVERITY_ORDER.get(item[1].severity, 9), -item[1].count))


def write_report(result: Extractor, path: Path) -> None:
    report = Report(path)
    try:
        _summary(report, result)
        _sheets(report, result)
    finally:
        report.book.close()


def _summary(report: Report, result: Extractor) -> None:
    sheet = report.book.add_worksheet("Summary")
    sheet.set_column(0, 0, 50)
    sheet.set_column(1, 1, 100)
    sheet.hide_gridlines(2)
    row = 0

    def line(label="", value=None, label_style=None, style=None):
        nonlocal row
        report.cell(sheet, row, 0, label, label_style or report.bold)
        report.cell(sheet, row, 1, value, style)
        row += 1

    line("IIS log IOC report", label_style=report.title)
    line()
    line("Requests read", result.records)
    line("First request (UTC)", result.first)
    line("Last request (UTC)", result.last)
    line("Log files", len(result.files))
    line("Client IP addresses", sum(1 for _, origin in result.ips if origin == "Connection"))
    line("Signed-in users", len(result.users))
    line("Secrets", "Passwords, tokens and session ids are hidden" if result.hide_secrets
         else "NOT hidden. Take care who you share this with.")
    line()
    line("Flagged requests")
    for severity in SEVERITY_ORDER:
        line(severity, result.findings_total[severity], report.severity[severity])
    line()
    line("What was flagged")
    for rule, count in sorted(result.rule_counts.items(), key=lambda item: (
            SEVERITY_ORDER[RULES[item[0]].severity], -item[1])):
        line(RULES[rule].name, f"{count:,} ({RULES[rule].severity})", report.wrap)
    if not result.rule_counts:
        line("Nothing matched", label_style=report.text)
    line()
    warnings = result.warnings()
    if warnings:
        line("Please note")
        for warning in warnings:
            line("", warning, style=report.wrap)
        line()
    line("How to read this")
    for text in (
        "A flagged request is an attempt. The log cannot show whether code ran on the server.",
        "To confirm a compromise, check what w3wp.exe started at that time, new files in the "
        "web folder, and outbound connections.",
        "Nothing flagged does not mean the server is clean. IIS does not log POST bodies or "
        "most headers.",
        "This file contains personal details from the log. Store and share it with care.",
    ):
        line("", text, style=report.wrap)
    line()
    line("Tool version", __version__)


def _sheets(report: Report, result: Extractor) -> None:
    show = result.show
    report.table("IOCs", [
        ("Severity", 10), ("Type", 15), ("Value", 60), ("Defanged", 32), ("Why", 50),
        ("Flagged requests", 17), ("Other requests", 15), ("First seen (UTC)", 20),
        ("Last seen (UTC)", 20), ("Status codes", 26), ("Note", 50),
    ], (
        (seen.severity, kind, value, defang(kind, value), _names(seen.rules), seen.flagged,
         seen.count - seen.flagged, seen.first, seen.last, _statuses(seen), note)
        for kind, value, seen, note in result.iocs()
    ))
    report.table("Findings", [
        ("Severity", 10), ("Time (UTC)", 20), ("Client IP", 18), ("Forwarded for", 18),
        ("User", 20), ("Method", 9), ("URL", 80), ("Status", 8), ("What the reply means", 40),
        ("Why", 50), ("User agent", 45), ("Referrer", 30), ("Host", 24), ("Server IP", 16),
        ("Log file", 24), ("Line", 9),
    ], (
        (f.severity, r.time, r.client_ip, r.forwarded, r.username, r.method,
         show(r.raw if r.malformed else r.url), r.status,
         "Broken log line, shown in full" if r.malformed else server_reply(f),
         _names(f.rules), show(r.user_agent), show(r.referrer), r.host, r.server_ip,
         r.file, r.line)
        for f in result.all_findings() for r in (f.record,)
    ))
    report.table("IP addresses", [
        ("Severity", 10), ("IP address", 24), ("Seen in", 17), ("Scope", 20), ("Requests", 11),
        ("Flagged", 10), ("Failed sign-ins", 15), ("First seen (UTC)", 20),
        ("Last seen (UTC)", 20), ("Users", 40), ("Status codes", 30), ("Why", 50),
    ], (
        (s.severity, ip, origin, ip_scope(ip), s.count, s.flagged, s.failed_sign_ins, s.first,
         s.last, _related(s), _statuses(s), _names(s.rules))
        for (ip, origin), s in _by_count(result.ips)
    ))
    simple = [("Requests", 11), ("Flagged", 10), ("First seen (UTC)", 20),
              ("Last seen (UTC)", 20), ("Client IPs", 50), ("Status codes", 30)]

    def totals(s: Seen):
        return s.count, s.flagged, s.first, s.last, _related(s), _statuses(s)

    report.table("Users", [("Severity", 10), ("User name", 36), *simple], (
        (s.severity, user, *totals(s)) for user, s in _by_count(result.users)))
    report.table("User agents", [("Severity", 10), ("User agent", 90), *simple], (
        (s.severity, show(agent), *totals(s)) for agent, s in _by_count(result.agents)))
    report.table("Hosts and referrers", [
        ("Severity", 10), ("Type", 17), ("Value", 70), *simple], (
        (s.severity, kind, value, *totals(s))
        for (kind, value), s in _by_count(result.hosts)))
    report.table("Personal details", [
        ("Type", 26), ("Value", 50), ("Found in", 14), *simple], (
        (kind, value, where, *totals(s))
        for (kind, value, where), s in _by_count(result.personal)))
    report.table("Log files", [
        ("File", 34), ("Size (bytes)", 14), ("SHA-256", 68), ("Requests", 11),
        ("Lines that did not fit", 22), ("First bad line numbers", 34), ("Problem", 60),
    ], (
        (f.name, f.size, f.sha256, f.stats.records, f.stats.malformed,
         ", ".join(map(str, f.stats.first_malformed)), f.problem) for f in result.files))
    report.table("Rules", [("Severity", 10), ("Rule", 48), ("What it means", 110), ("Source", 90)], (
        (r.severity, r.name, r.meaning, r.source) for r in RULES.values()))

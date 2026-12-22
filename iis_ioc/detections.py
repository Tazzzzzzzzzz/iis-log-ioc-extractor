"""Rules that flag suspicious requests.

A hit is always an ATTEMPT. An IIS log shows what was asked for, not what ran
on the server. Every regex has bounded repeats because the text being matched
is written by the attacker, who could otherwise make matching very slow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote_to_bytes

HIGH, MEDIUM, LOW = "High", "Medium", "Low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

DATADOG = "https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/"
ELASTIC = "https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection"
MICROSOFT = (
    "https://www.microsoft.com/en-us/security/blog/2026/12/11/"
    "critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/"
)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    meaning: str
    source: str = "General web attack pattern"


RULES = {
    rule.id: rule
    for rule in [
        Rule("NEMESIIS", "NemesIIS attempt (CVE-2026-142748)", HIGH,
             "The URL has both parts of the exploit shape: a quote, comma, bracket and line "
             "break in that order, plus a multi-dot path. Code can run even when the reply is "
             "404 or 500, so check the server whatever the status was.", ELASTIC),
        Rule("NEMESIIS_PARTIAL", "Possible NemesIIS probe", MEDIUM,
             "Only part of the NemesIIS shape is there, such as a Unicode line separator or a "
             "multi-dot path. It may be a scanner, a variant, or a log that lost characters.",
             DATADOG),
        Rule("COOKIELESS_TRAVERSAL", "Cookieless path trick (CVE-2026-105519 shape)", HIGH,
             "A cookieless marker such as (X(...)) is combined with path traversal. This attack "
             "leaves no file on disk, so the log may be the main evidence.", MICROSOFT),
        Rule("COOKIELESS_RESOURCE", "Cookieless marker on WebResource.axd", MEDIUM,
             "A cookieless marker is used to reach WebResource.axd. Old apps can do this "
             "normally, so look for crashes or errors at the same time.", MICROSOFT),
        Rule("IIS2BLEED", "iis2bleed memory leak pattern (CVE-2026-145705)", HIGH,
             "A 206 reply with Windows error 998 came within 30 seconds of a 404 for a short "
             "8.3 file name from the same client. It does not prove which data leaked.", ELASTIC),
        Rule("NEMESIIS_INFRA", "Known NemesIIS campaign indicator", HIGH,
             "The request contains a domain, IP or user agent published for a NemesIIS "
             "campaign.", MICROSOFT),
        Rule("WEBSHELL_NAME", "Web shell file name", MEDIUM,
             "The requested script has a name often used by web shells. Check if the file exists."),
        Rule("SCRIPT_IN_STATIC", "POST to a script in a content folder", MEDIUM,
             "Data was posted to a script inside a folder that normally holds images, uploads "
             "or styles. Planted web shells often sit there."),
        Rule("COMMAND_INJECTION", "Command execution attempt", HIGH,
             "The request contains an operating system command or a script launcher."),
        Rule("LOG4SHELL", "Log4Shell attempt", MEDIUM,
             "The request contains a JNDI lookup. It only matters if a Java app reads it."),
        Rule("SQL_INJECTION", "SQL injection attempt", MEDIUM,
             "The request contains SQL that a normal user would not send."),
        Rule("TRAVERSAL", "Path traversal attempt", MEDIUM,
             "The request tries to climb out of the web folder."),
        Rule("XSS", "Cross-site scripting attempt", LOW,
             "The request contains browser script."),
        Rule("SENSITIVE_FILE", "Sensitive file probe", LOW,
             "Someone asked for a config, backup or source control file. A 200 reply needs "
             "checking straight away."),
        Rule("SHORTNAME", "8.3 short name probe", LOW,
             "A ~1 style name was used, which can reveal hidden file names."),
        Rule("SCANNER", "Scanner or attack tool user agent", LOW,
             "The user agent names a known tool. This could be your own scanner."),
        Rule("RISKY_METHOD", "Unusual HTTP method", LOW,
             "TRACE, TRACK or DEBUG was used. Normal browsers do not send these."),
        Rule("BRUTE_FORCE", "Many failed Windows sign-ins", MEDIUM,
             "One client had 20 or more bad-password replies within 5 minutes. Normal "
             "401 handshake replies are not counted."),
        Rule("CONTENT_SCAN", "Many missing pages requested", LOW,
             "One client asked for 50 or more different URLs that do not exist."),
    ]
}

# Published in the Microsoft post above (15 December 2026 update) and the
# Datadog write-up.
CAMPAIGN_INDICATORS = (
    "autohunt/1.0", "jiancai008.com", "zhzy999.net", "trustx.cc", "vietnam852.com",
    "103.169.206.73", "177.104.169.18",
    "recorde.nameresolve.online", "ssl.aaaaaaaa.cyou",
    "107.149.188.45", "113.20.3.196", "196.251.102.210",
)
_CAMPAIGN = re.compile(
    r"(?<![\w-])(?:" + "|".join(re.escape(i) for i in CAMPAIGN_INDICATORS) + r")(?![\w-])"
)

_QUOTES = re.compile("[\"\u201c\u201d\u201e\u201f\uff02]")
_LINE_BREAKS = re.compile("[\r\n\u0085\u2028\u2029]")
_MULTI_DOT = re.compile(r"[/\\]\.{2,64}\s{0,64}[/\\]")
_ODD_DOTS = re.compile(r"[/\\](?:\.{3,64}\s{0,64}|\.{2}\s{1,64})[/\\]")
_COOKIELESS = re.compile(r"/\([a-z]\([^/]{0,2000}?\)\)", re.I)
_CLIMB = re.compile(r"(?:^|[/\\])\.\.(?:[/\\?]|$)|winsxs")
_SHORT_NAME = re.compile(r"[^/\\]{1,6}~\d(?:\.[^/\\]{0,3})?(?:[/\\?]|$)")

_URL_PATTERNS = [
    ("WEBSHELL_NAME", re.compile(
        r"/(?:sh|cmd|shell|webshell|c99|r57|wso|b374k|antak|aspxspy|aspydrv|chopper|"
        r"godzilla|behinder|reGeorg|tunnel)\d{0,3}\.(?:aspx?|ashx|asmx|php|jspx?)(?:[/?]|$)",
        re.I)),
    ("SENSITIVE_FILE", re.compile(
        r"/(?:web\.config|\.env|\.git/|\.svn/|\.aws/|\.ssh/|appsettings[\w.]{0,40}\.json|"
        r"applicationhost\.config|wp-config\.php|global\.asax|id_rsa|trace\.axd|elmah\.axd)|"
        r"/[^/?]{1,100}\.(?:bak|old|sql|mdf|config)(?:\?|$)")),
]
_ANY_PATTERNS = [
    ("COMMAND_INJECTION", re.compile(
        r"\b(?:cmd(?:\.exe)?\s{0,5}/[ck]\b|powershell(?:\.exe)?\s{1,5}-|pwsh\s{1,5}-|"
        r"certutil(?:\.exe)?\s{1,5}-|bitsadmin\s{1,5}/|mshta(?:\.exe)?\s{1,5}\S|"
        r"xp_cmdshell|process\.start\s{0,5}\(|wscript\.shell|"
        r"/bin/(?:ba)?sh\b|/etc/passwd\b)|"
        r"[;|&`]\s{0,5}(?:whoami|ipconfig|net\s{1,5}user|wget\s|curl\s)")),
    ("LOG4SHELL", re.compile(r"\$\{(?:jndi:|[^}]{0,60}(?:lower|upper|env|::-)[^}]{0,60}\})")),
    ("SQL_INJECTION", re.compile(
        r"\bunion\b.{1,30}\bselect\b|\bor\b\s{1,5}['\"]?(\w{1,20})['\"]?\s{0,5}=\s{0,5}['\"]?\1\b|"
        r"\bwaitfor\s{1,5}delay\b|;\s{0,5}(?:drop|insert|update|delete|exec)\s|"
        r"\binformation_schema\b|\bsleep\(\d|\bbenchmark\(\d", re.S)),
    ("XSS", re.compile(r"<\s{0,5}script|javascript:|\bon(?:error|load|mouseover)\s{0,5}=|<\s{0,5}svg")),
]
_SCANNERS = re.compile(
    r"sqlmap|nikto|nuclei|nmap|masscan|zgrab|gobuster|dirbuster|feroxbuster|ffuf|wpscan|"
    r"acunetix|nessus|openvas|qualys|burp|hydra|metasploit|wfuzz|w3af|commix", re.I)
_STATIC_SCRIPT = re.compile(
    r"/(?:uploads?|images?|img|css|js|fonts?|media|aspnet_client|temp|tmp|files)/"
    r"[^?]{0,300}\.(?:aspx?|ashx|asmx|php|jspx?)(?:[/?]|$)")
_U_ESCAPE = re.compile(r"%u([0-9a-f]{4})", re.I)


def normalise(text: str) -> str:
    """Undo URL encoding (up to three layers) and IIS's '+' for spaces."""
    for _ in range(3):
        if "%" not in text:
            break
        decoded = _U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
        decoded = unquote_to_bytes(decoded.encode("utf-8", "replace")).decode("utf-8", "replace")
        if decoded == text:
            break
        text = decoded
    return text.replace("+", " ").lower()


def _in_order(text: str) -> bool:
    """Quote, then comma, then ')', then a line break, with anything between.

    Done with separate searches, not one regex, so it stays linear in time.
    """
    quote = _QUOTES.search(text)
    if not quote:
        return False
    comma = text.find(",", quote.end())
    bracket = text.find(")", comma + 1) if comma >= 0 else -1
    return bracket >= 0 and _LINE_BREAKS.search(text, bracket + 1) is not None


def _general(text: str) -> list[str]:
    hits = [rule for rule, pattern in _ANY_PATTERNS if pattern.search(text)]
    if _CAMPAIGN.search(text):
        hits.append("NEMESIIS_INFRA")
    return hits


@lru_cache(maxsize=50_000)
def check_url(url: str) -> tuple[str, ...]:
    text = normalise(url)
    path, _, _ = text.partition("?")
    hits = _general(text)
    hits += [rule for rule, pattern in _URL_PATTERNS if pattern.search(text)]

    cookieless = _COOKIELESS.search(text)
    climbs = _CLIMB.search(text)
    if _in_order(text) and _MULTI_DOT.search(text):
        hits.append("NEMESIIS")
    elif (
        any(c in text for c in "\u2028\u2029")
        or _ODD_DOTS.search(text)
        or (re.search("[\u201c\u201d\uff02]", path) and ".as" in path)
    ):
        hits.append("NEMESIIS_PARTIAL")
    if cookieless and climbs:
        hits.append("COOKIELESS_TRAVERSAL")
    elif cookieless and "webresource.axd" in text:
        hits.append("COOKIELESS_RESOURCE")
    if climbs and not {"NEMESIIS", "NEMESIIS_PARTIAL", "COOKIELESS_TRAVERSAL"} & set(hits):
        hits.append("TRAVERSAL")
    if _SHORT_NAME.search(path):
        hits.append("SHORTNAME")
    return tuple(hits)


@lru_cache(maxsize=50_000)
def check_header(value: str) -> tuple[str, ...]:
    """User agent, referrer or cookie: attackers hide payloads in these too."""
    return tuple(_general(normalise(value)))


@lru_cache(maxsize=50_000)
def check_user_agent(value: str) -> tuple[str, ...]:
    hits = check_header(value)
    return hits + ("SCANNER",) if _SCANNERS.search(value) else hits


def check_record(record) -> list[str]:
    """Return the ids of every rule this one request matches."""
    if record.malformed:
        # Still look at lines that do not fit the columns, or an attacker could
        # hide a request by breaking its log line.
        return list(dict.fromkeys(check_url(record.raw)))
    hits = list(check_url(record.url))
    if record.user_agent:
        hits += check_user_agent(record.user_agent)
    if record.referrer:
        hits += check_header(record.referrer)
    if record.cookie:
        hits += check_header(record.cookie)
    if record.client_ip in CAMPAIGN_INDICATORS:
        hits.append("NEMESIIS_INFRA")
    method = record.method.upper()
    if method in {"TRACE", "TRACK", "DEBUG"}:
        hits.append("RISKY_METHOD")
    if method == "POST" and _STATIC_SCRIPT.search(normalise(record.path)):
        hits.append("SCRIPT_IN_STATIC")
    return list(dict.fromkeys(hits))


def is_short_name(path: str) -> bool:
    return _SHORT_NAME.search(normalise(path)) is not None


def worst(rule_ids) -> str:
    return min((RULES[r].severity for r in rule_ids), key=SEVERITY_ORDER.get)

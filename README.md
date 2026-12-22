# iis-log-ioc-extractor

Pick an IIS log you pulled from a server and get an Excel file with the
indicators of compromise (IOCs) and everything in the log that identifies who
did what.

It runs on your own computer. Nothing is uploaded or looked up online.

## Use it on Windows

1. Install [Python](https://www.python.org/downloads/) 3.11 or newer.
2. Download this repo and double-click `Start.bat`. The first run downloads one
   Excel library, so it needs internet that one time.
3. Choose your logs or a whole folder, then press **Create Excel report**.

IIS logs are normally in `C:\inetpub\logs\LogFiles\`. Copy them off the server
first and work on the copy.

From a terminal:

```
pip install -r requirements.txt
python -m iis_ioc u_ex261216.log -o report.xlsx
python -m iis_ioc C:\cases\logs -o report.xlsx
```

`samples/sample.log` is a made-up log you can try it on.

## What is in the Excel file

| Sheet | What it holds |
| --- | --- |
| Summary | Totals, time range, what was flagged, and warnings about the log |
| IOCs | IPs, URLs, domains, user agents, users and hashes tied to flagged requests, with a defanged copy |
| Findings | Every flagged request, why it was flagged, and its file and line number |
| IP addresses | Every client IP, including ones from an `X-Forwarded-For` column |
| Users | Every signed-in user name and the IPs they came from |
| User agents | Every browser or tool |
| Hosts and referrers | Site names, server names, server IPs and referring pages |
| Personal details | Emails, names, phone numbers and similar found in URLs |
| Log files | SHA-256 of each log, and lines that could not be read |
| Rules | What each rule means and where it came from |

All times are UTC, because that is how IIS writes them.

## What it looks for

- **NemesIIS** (CVE-2026-142748), the related cookieless path attack
  (CVE-2026-105519) and **iis2bleed** (CVE-2026-145705), plus published
  indicators from NemesIIS campaigns
- Web shells, command execution, SQL injection, path traversal, Log4Shell, XSS
- Password guessing against Windows sign-in, content scanning, known scanners,
  and requests for sensitive files

The NemesIIS rules follow write-ups from
[Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/),
[Datadog](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/)
and [Elastic](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection).

## Limits

- **A hit is an attempt, not a compromise.** The log cannot show whether code
  ran. Check what `w3wp.exe` started at that time, new files in the web folder,
  and outbound connections.
- **No hits does not mean clean.** IIS does not log POST bodies or most headers.
- Behind a load balancer, the client IP is the load balancer unless IIS also
  logs `X-Forwarded-For`. Clients can fake that header.
- Only the W3C log format works, which is the IIS default.

## Handling the data safely

- Attackers choose what goes into a log, so a value like `=HYPERLINK(...)` could
  run when opened in Excel. Every log value is stored as plain text, never as a
  formula or link. That protection is lost if you save a sheet as CSV.
- Passwords, tokens and session ids in URLs are hidden by default. This works on
  common parameter names, so an unusual one can slip through. Untick the box, or
  use `--show-secrets`, to keep them.
- The report still holds personal data. `.gitignore` blocks logs and Excel files
  so they are not committed by accident.

## Tests

```
pip install -r requirements-dev.txt
python -m pytest
```

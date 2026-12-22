"""Hide passwords, tokens and session ids before they reach the report."""

from __future__ import annotations

import re

MASK = "[hidden]"
_SECRET_NAMES = (
    r"password|passwd|passwort|pwd|pass|token|access_token|id_token|refresh_token|"
    r"api[_-]?key|apikey|secret|client_secret|signature|sig|session|session_?id|sid|"
    r"auth|authorization|jwt|assertion|samlresponse|\.aspxauth|asp\.net_sessionid"
)
_PARAMETER = re.compile(rf"(^|[?&;\s]|%26|%3f)((?:{_SECRET_NAMES})(?:=|%3d))[^&;\s]+", re.I)
_URL_LOGIN = re.compile(r"(://[^/\s:@]{1,200}:)[^/\s@]{1,200}@")
_COOKIELESS_SESSION = re.compile(r"\((S|F)\([A-Za-z0-9_-]{24,}\)", re.I)


def mask_secrets(text: str) -> str:
    text = _PARAMETER.sub(rf"\1\2{MASK}", text)
    text = _URL_LOGIN.sub(rf"\1{MASK}@", text)
    return _COOKIELESS_SESSION.sub(rf"(\1({MASK})", text)

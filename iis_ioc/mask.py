"""Hide passwords, tokens and session ids before they reach the report."""

from __future__ import annotations

import re

MASK = "[hidden]"
_SECRET_NAMES = (
    r"password|passwd|passwort|pwd|pass|token|access_token|id_token|refresh_token|"
    r"api[_-]?key|apikey|secret|client_secret|signature|sig|session|session_?id|sid|"
    r"auth|authorization|jwt|assertion|samlresponse|\.aspxauth|asp\.net_sessionid"
)
# Words that mark a secret even with something in front, as in txtPassword or csrf_token.
_SECRET_ENDINGS = r"password|passwd|pwd|passphrase|token|secret|api[_-]?key"
_PARAMETER = re.compile(
    rf"(^|[?&;\s]|%26|%3f)"
    rf"((?:{_SECRET_NAMES}|[\w.$%-]{{1,64}}?(?:{_SECRET_ENDINGS}))(?:=|%3d))[^&;\s]+", re.I)
_URL_LOGIN = re.compile(r"(://[^/\s:@]{1,200}:)[^/\s@]{1,200}@")
_COOKIELESS_SESSION = re.compile(r"\((S|F)\([A-Za-z0-9_-]{24,}\)", re.I)


def mask_secrets(text: str) -> str:
    text = _PARAMETER.sub(rf"\1\2{MASK}", text)
    text = _URL_LOGIN.sub(rf"\1{MASK}@", text)
    return _COOKIELESS_SESSION.sub(rf"(\1({MASK})", text)

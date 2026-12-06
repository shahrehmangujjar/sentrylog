"""
privacy.py
----------
Hides passwords that were sent inside a web address (URL), for example
    GET /login?user=bob&password=hunter2
becomes
    GET /login?user=bob&password=***

Used on everything that is shown on a page, saved to sentrylog_results.json or
sent to an AI: plain-HTTP pages in the traffic report and request lines from
website access logs. The password itself is never kept.
"""
from __future__ import annotations

import re

HIDDEN = "***"

# Which query keys count as a password. traffic_extract.py uses this same
# regex to find logins, so "what is a password" is decided in ONE place.
PASSWORD_KEYS = re.compile(r"^(pass(word|wd)?|pwd|pin|secret)$", re.I)

# One key=value pair inside a query string (also works on a whole log line,
# because the URL sits inside it). A value ends at &, ;, #, a space or a quote.
_PAIR = re.compile(r"(?P<sep>[?&;])(?P<key>[^=&;#\s\"']+)=(?P<val>[^&;#\s\"']*)")


def has_secret(text: str) -> bool:
    """True if the text carries a password-like value in a URL query."""
    return any(PASSWORD_KEYS.match(m.group("key")) and m.group("val")
               for m in _PAIR.finditer(text or ""))


def mask_secrets(text: str) -> str:
    """Replace the value of every password-like query key with ***."""
    if not text:
        return text

    def hide(m):
        if PASSWORD_KEYS.match(m.group("key")) and m.group("val"):
            return f"{m.group('sep')}{m.group('key')}={HIDDEN}"
        return m.group(0)
    return _PAIR.sub(hide, text)


def mask_all(obj):
    """mask_secrets() on every string inside a dict / list (a whole finding)."""
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, dict):
        return {k: mask_all(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask_all(v) for v in obj]
    return obj

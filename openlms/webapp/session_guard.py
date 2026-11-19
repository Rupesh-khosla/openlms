"""Session lifetime helpers shared by the UI and API auth dependencies.

Starlette's SessionMiddleware only refreshes a sliding cookie; it does not
enforce an absolute lifetime. These helpers add a server-side ``login_at``
check so a stolen session cannot be used indefinitely.
"""
from __future__ import annotations

import time

from fastapi import Request

from .. import config

LOGIN_AT_KEY = "login_at"


def mark_login(request: Request) -> None:
    """Record the authentication time for a newly logged-in session."""
    request.session[LOGIN_AT_KEY] = time.time()


def session_is_valid(request: Request) -> bool:
    """True when the session is anonymous or still inside its idle window.

    The window is ``SESSION_TTL_SECONDS``. Active requests renew the stored
    login time (at most once per ``SESSION_REFRESH_SECONDS``) so a session in
    daily use does not expire mid-task, while an abandoned one still ages out.
    Sessions created before this feature shipped have no ``login_at``; they are
    grandfathered once and start the clock now.
    """
    if not request.session.get("user"):
        return True
    raw = request.session.get(LOGIN_AT_KEY)
    now = time.time()
    if raw is None:
        request.session[LOGIN_AT_KEY] = now
        return True
    try:
        login_at = float(raw)
    except (TypeError, ValueError):
        return False
    age = now - login_at
    if age > config.SESSION_TTL_SECONDS:
        return False
    refresh = config.SESSION_REFRESH_SECONDS
    if refresh > 0 and age >= refresh:
        request.session[LOGIN_AT_KEY] = now
    return True

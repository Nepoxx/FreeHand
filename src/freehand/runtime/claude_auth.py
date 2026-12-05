"""Sign in with Claude: the OAuth flow Claude Code uses for a Claude Pro/Max subscription.

Claude Code's public client ID, a PKCE authorization-code grant and a loopback callback. The access token
(`sk-ant-oat...`) is a Bearer token for the `api.anthropic.com` Messages endpoint and draws on the user's
Claude subscription; the request must carry Claude Code's identity (user-agent, x-app, betas and the billing
header, in providers.py) for Anthropic to classify it as Claude Code usage.

Credentials live in $FREEHAND_HOME/auth.json (default ~/.freehand), under the subject `anthropic:<email>`,
written atomically with mode 0600. Tokens are never logged or printed. Standard library only, Python 3.9+.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

try:                                   # imported as freehand.runtime.claude_auth
    from . import auth as _auth
except ImportError:                    # run as a script (container mode)
    import auth as _auth  # noqa: E402

CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"     # Claude Code's public OAuth client
AUTH_BASE = "https://console.anthropic.com"
# The authorize page moved to platform.claude.com (console.anthropic.com now 404s it); the token endpoint
# stayed on the console's API.
AUTHORIZE_URL = "https://platform.claude.com/oauth/authorize"
TOKEN_URL = AUTH_BASE + "/v1/oauth/token"
API_BASE = "https://api.anthropic.com"
SCOPE = "user:inference user:profile"
CALLBACK_PATH = "/oauth/callback"
# The redirect URI is registered with Claude Code's OAuth client, so the port is fixed (the one Claude Code
# itself uses) and the host is localhost: a different address fails with "not supported by client".
DEFAULT_PORT = 8427
USAGE_URL = "https://claude.ai/settings/usage"
REFRESH_MARGIN_S = 300           # refresh this close to expiry so no request starts with a token about to lapse
# Refresh errors after which the token set is unusable: clear it and sign in again.
TERMINAL_REFRESH_ERRORS = {"invalid_grant", "invalid_request", "invalid_client", "unauthorized_client",
                           "invalid_refresh_token", "refresh_token_expired", "refresh_token_invalidated"}


def plan_line() -> str:
    return f"Using Claude subscription · Manage usage: {USAGE_URL}"


def b64url(data: bytes) -> str:
    return _auth.b64url(data)


# ----------------------------------------------------------------------------------------------------------------- #
class _Callback:
    """Loopback listener for the browser redirect. It is started before the browser opens."""

    def __init__(self, state: str, port: int) -> None:
        self.state = state
        self.result: dict[str, str] = {}
        self.done = threading.Event()
        cb = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _page(self, status: int, text: str) -> None:
                body = (f"<!doctype html><meta charset=utf-8><title>Freehand</title>"
                        f"<body style='font-family:system-ui;padding:3em'><p>{text}</p></body>").encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                url = urllib.parse.urlsplit(self.path)
                if url.path != CALLBACK_PATH:
                    self._page(404, "Not found.")
                    return
                q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
                if q.get("state") != cb.state:              # validate state before anything else
                    self._page(400, "This sign-in link does not match the pending Freehand sign-in.")
                    return
                if q.get("error"):
                    self._page(400, "Claude was not connected. You can close this window.")
                elif not q.get("code"):
                    self._page(400, "The callback did not contain an authorization code.")
                    q = {"error": "missing_code"}
                else:
                    self._page(200, "Signed in. You can close this window and return to the terminal.")
                cb.result = q
                cb.done.set()

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        except OSError as exc:
            raise _auth.AuthError(f"port {port} is in use on this machine; the sign-in needs it (it is the one "
                                  f"registered with Claude's OAuth client)") from exc
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def redirect_uri(self) -> str:
        return f"http://localhost:{self.port}{CALLBACK_PATH}"   # exactly as registered with the client

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Paste:
    """The browser's redirect, pasted in: on a machine the browser cannot reach (a container, an SSH session)
    the redirect lands on a dead localhost and the address bar shows the full URL; pasting it here ends the
    sign-in the same way the loopback callback would."""

    def __init__(self, use_stdin: bool | None = None) -> None:
        self.text: str | None = None
        self.cancelled = False
        self.active = bool(sys.stdin.isatty()) if use_stdin is None else use_stdin
        if self.active:
            threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        try:
            line = sys.stdin.readline()
        except (OSError, ValueError):
            return
        if line:
            self.text = line.strip()

    def feed(self, text: str) -> None:
        """A redirect typed or pasted somewhere else (the in-session UI) ends the sign-in the same way."""
        if self.text is None:
            self.text = text

    def take(self) -> dict[str, str] | None:
        """The pasted redirect's query, or None. A paste without a code is an error, not a miss."""
        if not self.text:
            return None
        text = self.text
        self.text = None
        if text.startswith("http"):
            query = urllib.parse.urlsplit(text).query
        else:
            query = text.lstrip("?")
        return {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}


def _me(token: str, timeout: float = 30) -> dict[str, Any]:
    """Who this token is: the account's email (and organization), from the API itself."""
    req = urllib.request.Request(API_BASE + "/v1/me",
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError):
        return {}


def login(store: _auth.Store, *, new_account: bool = False,
          open_browser: Callable[[str], Any] | None = None, notify: Callable[[str], Any] = print,
          timeout: float = 600, paste: "_Paste | None" = None) -> tuple[dict[str, Any], bool]:
    """Run the browser sign-in. Returns (account record, first_sign_in). *paste* is the sign-in's paste handle
    (a UI that keeps its own input active creates one and feeds a pasted redirect into it). The callback port is
    fixed (DEFAULT_PORT): it is part of the redirect URI registered with the client."""
    existing = None if new_account else store.active_anthropic()
    verifier = b64url(secrets.token_bytes(32))
    state = secrets.token_urlsafe(32)
    cb = _Callback(state, DEFAULT_PORT)
    paste = paste if paste is not None else _Paste()
    try:
        params = {"client_id": CLIENT_ID, "response_type": "code", "redirect_uri": cb.redirect_uri,
                  "scope": SCOPE, "state": state,
                  "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()),
                  "code_challenge_method": "S256"}
        url = f"{AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"
        notify(f"Continue with Claude in your browser. If it does not open, visit:\n{url}")
        if open_browser is None:
            import webbrowser
            open_browser = webbrowser.open
        open_browser(url)
        if paste.active:
            notify("If your browser cannot reach this machine (a container), it will show a connection error; "
                   "copy that full address from the browser's address bar and paste it here.")
        deadline = time.time() + timeout
        while not cb.done.is_set():
            if paste.cancelled:
                raise _auth.AuthError("sign-in cancelled")
            if time.time() > deadline:
                raise _auth.AuthError("timed out waiting for the browser sign-in")
            if paste.text:
                q = paste.take()
                if q is None:
                    continue
                if q.get("state") != state:
                    raise _auth.AuthError("the pasted address does not match the pending Freehand sign-in")
                cb.result = q
                cb.done.set()
            time.sleep(0.2)
        result = cb.result
    finally:
        cb.close()
    if result.get("error"):
        raise _auth.AuthError(f"Claude sign-in was not completed ({result['error']})")
    try:
        token = _auth.post_form(TOKEN_URL, {
            "grant_type": "authorization_code", "client_id": CLIENT_ID, "code": result["code"],
            "code_verifier": verifier, "redirect_uri": cb.redirect_uri})
    except urllib.error.HTTPError as exc:
        code = _auth.error_code(exc.read().decode("utf-8", "replace"))
        raise _auth.AuthError(f"code exchange failed (HTTP {exc.code}, {code or 'no error code'}); "
                              "run `freehand login claude` again") from None
    if not token.get("access_token") or not token.get("refresh_token"):
        raise _auth.AuthError("the token response was incomplete; run `freehand login claude` again")
    me = _me(token["access_token"])
    email = me.get("email")
    subject = f"anthropic:{email}" if email else f"anthropic:{uuid.uuid4()}"
    data = store.load()
    acct = data["accounts"].get(subject) or {}
    first = not acct.get("refresh_token")
    acct.update(subject=subject, email=email, organization=me.get("organization"),
                access_token=token["access_token"], refresh_token=token["refresh_token"],
                token_type=token.get("token_type") or "Bearer",
                expires_at=time.time() + float(token.get("expires_in") or 3600),
                scopes=str(token.get("scope") or SCOPE).split(),
                saved_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    data["accounts"][subject] = acct
    data["active_anthropic"] = subject
    store.save(data)
    return acct, first


def refresh_account(acct: dict[str, Any], timeout: float = 60) -> None:
    """Replace the account's token set with a fresh one (the refresh token rotates)."""
    token = _auth.post_form(TOKEN_URL, {
        "grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": acct["refresh_token"]},
        timeout=timeout)
    if not token.get("access_token"):
        raise _auth.AuthError("the token response is missing access_token")
    acct.update(access_token=token["access_token"],
                refresh_token=token.get("refresh_token") or acct["refresh_token"],
                expires_at=time.time() + float(token.get("expires_in") or 3600))
    if token.get("scope"):
        acct["scopes"] = str(token["scope"]).split()


def access_token(store: _auth.Store, force_refresh: bool = False, timeout: float = 60) -> str:
    """A valid access token for the active Claude account, refreshing it when it is near expiry (or when forced)."""
    acct = store.active_anthropic()
    if not acct or not acct.get("refresh_token"):
        raise _auth.NeedLogin("not signed in with Claude; run `freehand login claude`")
    if not force_refresh and float(acct.get("expires_at") or 0) - REFRESH_MARGIN_S > time.time():
        return acct["access_token"]
    seen = acct.get("access_token")
    with store._locked():
        data = store.load()                       # another process may have refreshed while we waited
        acct = data["accounts"].get(data.get("active_anthropic")) if data.get("active_anthropic") else None
        if not acct or not acct.get("refresh_token"):
            raise _auth.NeedLogin("not signed in with Claude; run `freehand login claude`")
        fresh = float(acct.get("expires_at") or 0) - REFRESH_MARGIN_S > time.time()
        if fresh and (not force_refresh or acct.get("access_token") != seen):
            return acct["access_token"]
        try:
            refresh_account(acct, timeout=timeout)
        except urllib.error.HTTPError as exc:
            code = _auth.error_code(exc.read().decode("utf-8", "replace"))
            if code in TERMINAL_REFRESH_ERRORS:
                _auth._clear_tokens(acct)
                store.save(data)
                raise _auth.NeedLogin(f"the Claude sign-in is no longer valid ({code}); run `freehand login claude`") from None
            raise _auth.AuthError(f"token refresh failed (HTTP {exc.code}, {code or 'no error code'})") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as exc:
            raise _auth.AuthError(f"token refresh failed ({exc.__class__.__name__})") from None
        store.save(data)
        return acct["access_token"]


def logout(store: _auth.Store) -> bool:
    """Clear the tokens. There is no documented revocation endpoint, so the tokens are discarded locally;
    returns whether there was a sign-in to remove."""
    data = store.load()
    acct = data["accounts"].get(data.get("active_anthropic")) if data.get("active_anthropic") else None
    if not acct or not acct.get("refresh_token"):
        return False
    _auth._clear_tokens(acct)
    store.save(data)
    return True

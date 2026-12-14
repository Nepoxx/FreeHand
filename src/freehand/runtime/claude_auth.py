"""Sign in with Claude: the OAuth flow Claude Code uses for a Claude Pro/Max subscription.

Claude Code's public client, a PKCE authorization-code grant, and the "manual" redirect
(https://platform.claude.com/oauth/code/callback): after signing in, the browser lands on a real
page that shows a code, which the person copies and pastes back. That is the flow for machines a
browser cannot reach (containers, SSH) and works everywhere. The token exchange is a JSON POST to
platform.claude.com/v1/oauth/token, as Claude Code sends it.

The access token (`sk-ant-oat...`) is a Bearer token for the `api.anthropic.com` Messages endpoint
and draws on the user's Claude subscription; the request must carry Claude Code's identity
(user-agent, x-app, betas and the billing header, in providers.py) for Anthropic to classify it as
Claude Code usage.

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
from typing import Any, Callable

try:                                   # imported as freehand.runtime.claude_auth
    from . import auth as _auth
except ImportError:                    # run as a script (container mode)
    import auth as _auth  # noqa: E402

CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"     # Claude Code's public OAuth client
CLAUDE_CODE_VERSION = "2.1.337"
# platform.claude.com sits behind Cloudflare, which bans the default Python client signature (error 1010);
# the identity the API requests carry gets through.
USER_AGENT = f"claude-cli/{CLAUDE_CODE_VERSION} (external, cli)"
# The consumer sign-in page (Claude Pro/Max accounts): it issues the user:inference scope. The
# platform.claude.com page is the developer-side flow and issues only user:profile.
AUTHORIZE_URL = "https://claude.ai/oauth/authorize"
TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
MANUAL_REDIRECT_URL = "https://platform.claude.com/oauth/code/callback"
API_BASE = "https://api.anthropic.com"
SCOPE = "user:inference user:profile"
USAGE_URL = "https://claude.ai/settings/usage"
REFRESH_MARGIN_S = 300           # refresh this close to expiry so no request starts with a token about to lapse
# Refresh errors after which the token set is unusable: clear it and sign in again.
TERMINAL_REFRESH_ERRORS = {"invalid_grant", "invalid_request", "invalid_client", "unauthorized_client",
                           "invalid_refresh_token", "refresh_token_expired", "refresh_token_invalidated"}


def plan_line() -> str:
    return f"Using Claude subscription · Manage usage: {USAGE_URL}"


def b64url(data: bytes) -> str:
    return _auth.b64url(data)


def _post_json(url: str, body: dict[str, str], timeout: float = 60) -> dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


class _Paste:
    """The sign-in code, pasted in: the browser's redirect page shows it (or the address bar shows the full
    callback URL). A UI that keeps its own input active creates one with use_stdin=False and feeds it; a
    terminal reads stdin itself."""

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
        """A code or URL typed or pasted somewhere else (the in-session UI) ends the sign-in the same way."""
        if self.text is None:
            self.text = text

    def take(self) -> dict[str, str] | None:
        """The pasted code as {"code": ...} (with state/error when a full URL was pasted), or None."""
        if not self.text:
            return None
        text = self.text
        self.text = None
        if text.startswith("http"):
            query = urllib.parse.urlsplit(text).query
        elif text.startswith("?"):
            query = text[1:]
        else:
            # the page shows "code#state"
            code, _, state = "".join(text.split()).partition("#")
            return {"code": code, **({"state": state} if state else {})}
        return {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}


def _me(token: str, timeout: float = 30) -> dict[str, Any]:
    """Who this token is: the account's email (and organization), from the API itself. A transient failure
    (a rate limit right after the exchange) must not cost the account its email."""
    for attempt in range(3):
        req = urllib.request.Request(API_BASE + "/v1/me",
                                     headers={"Authorization": f"Bearer {token}", "Accept": "application/json",
                                              "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError):
            time.sleep(1.0 * (attempt + 1))
    return {}


def login(store: _auth.Store, *, new_account: bool = False,
          open_browser: Callable[[str], Any] | None = None, notify: Callable[[str], Any] = print,
          timeout: float = 600, paste: "_Paste | None" = None) -> tuple[dict[str, Any], bool]:
    """Run the sign-in. Returns (account record, first_sign_in). *paste* is the sign-in's paste handle (a UI
    that keeps its own input active creates one and feeds the pasted code into it)."""
    verifier = b64url(secrets.token_bytes(32))
    state = secrets.token_urlsafe(32)
    paste = paste if paste is not None else _Paste()
    params = {"code": "true", "client_id": CLIENT_ID, "response_type": "code",
              "redirect_uri": MANUAL_REDIRECT_URL, "scope": SCOPE,
              "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()),
              "code_challenge_method": "S256", "state": state}
    url = f"{AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"
    notify(f"Continue with Claude in your browser. If it does not open, visit:\n{url}")
    if open_browser is None:
        import webbrowser
        open_browser = webbrowser.open
    open_browser(url)
    notify("After you sign in, the page shows a code. Copy it — or the full address from the browser's address "
           "bar — and paste it here (or type `cancel`).")
    deadline = time.time() + timeout
    while True:
        if paste.cancelled:
            raise _auth.AuthError("sign-in cancelled")
        if time.time() > deadline:
            raise _auth.AuthError("timed out waiting for the sign-in code")
        if paste.text:
            q = paste.take()
            break
        time.sleep(0.2)
    if q is None:
        raise _auth.AuthError("nothing usable was pasted")
    if q.get("state") is not None and q["state"] != state:
        raise _auth.AuthError("the pasted address does not match the pending Freehand sign-in; paste the full "
                              "address the browser landed on")
    if q.get("error"):
        raise _auth.AuthError(f"Claude sign-in was not completed ({q['error']})")
    code = q.get("code")
    if not code:
        raise _auth.AuthError("no code in what was pasted; copy the code the page shows (or the full address)")
    try:
        token = _post_json(TOKEN_URL, {"grant_type": "authorization_code", "code": code,
                                       "redirect_uri": MANUAL_REDIRECT_URL, "client_id": CLIENT_ID,
                                       "code_verifier": verifier, "state": state})
    except urllib.error.HTTPError as exc:
        code_ = _auth.error_code(exc.read().decode("utf-8", "replace"))
        raise _auth.AuthError(f"code exchange failed (HTTP {exc.code}, {code_ or 'no error code'}); "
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
    token = _post_json(TOKEN_URL, {"grant_type": "refresh_token", "client_id": CLIENT_ID,
                                   "refresh_token": acct["refresh_token"]}, timeout=timeout)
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
                raise _auth.NeedLogin(f"the Claude sign-in is no longer valid ({code}); "
                                      "run `freehand login claude`") from None
            raise _auth.AuthError(f"token refresh failed (HTTP {exc.code}, {code or 'no error code'})") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as exc:
            raise _auth.AuthError(f"token refresh failed ({exc.__class__.__name__})") from None
        store.save(data)
        return acct["access_token"]


def logout(store: _auth.Store) -> bool:
    """Revoke the sign-in server-side (the token endpoint's /revoke) and clear the tokens locally; returns
    whether there was a sign-in to remove. A revocation failure does not keep the tokens: they are cleared
    locally either way (the sign-in is unusable from here without them)."""
    data = store.load()
    acct = data["accounts"].get(data.get("active_anthropic")) if data.get("active_anthropic") else None
    if not acct or not acct.get("refresh_token"):
        return False
    try:
        _post_json(TOKEN_URL + "/revoke", {"token": acct["refresh_token"], "token_type_hint": "refresh_token",
                                           "client_id": CLIENT_ID}, timeout=30)
    except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError):
        pass
    _auth._clear_tokens(acct)
    store.save(data)
    return True

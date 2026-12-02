"""Microsoft sign-in without device code (fork addition, ronschaeffer/contact-sync).

Tenants with Entra security defaults (or a Conditional Access policy) block the device-code flow
(AADSTS530035). This helper signs in with the authorization-code flow + PKCE and a paste-back
redirect instead, the same paste-back approach the app already uses for Google.

The app registration needs the platform "Mobile and desktop applications" with redirect URI
https://login.microsoftonline.com/common/oauth2/nativeclient (or set MS_REDIRECT_URI), and "Allow public client flows" on (no client secret).

With MS_REDIRECT_URI set to this site's /ms-callback address (registered in the app registration),
"Sign in to Microsoft" on the dashboard uses this flow directly and no pasting is needed.

Usage (inside the container):
    python /app/ms_login.py start            # prints the sign-in URL
    python /app/ms_login.py finish '<URL>'   # the address the browser landed on (...nativeclient?code=...)

The tokens are saved exactly as the device-code sign-in saves them, so the app refreshes them as usual.
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.parse

import msgraph
import net
import store

# Microsoft's own landing page for native apps: it loads in any browser (an http://localhost redirect
# fails in browsers that refuse localhost), and the code is in its address bar.
REDIRECT = os.environ.get("MS_REDIRECT_URI", "https://login.microsoftonline.com/common/oauth2/nativeclient")
PENDING = os.path.join(store.DATA_DIR, ".ms_login_pending.json")
MAX_AGE = 15 * 60


class LoginError(Exception):
    pass


def start():
    if not msgraph.configured():
        raise LoginError("MS_CLIENT_ID is not set")
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    fd = os.open(PENDING, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"state": state, "verifier": verifier, "at": time.time()}, f)
    q = urllib.parse.urlencode({
        "client_id": msgraph.CLIENT_ID, "response_type": "code", "redirect_uri": REDIRECT,
        "response_mode": "query", "scope": msgraph.SCOPES, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account"})
    return f"{msgraph.LOGIN}/authorize?{q}"


def finish(pasted):
    try:
        with open(PENDING) as f:
            p = json.load(f)
    except OSError:
        raise LoginError("No sign-in in progress. Start again.")
    if time.time() - p.get("at", 0) > MAX_AGE:
        os.remove(PENDING)
        raise LoginError("The sign-in link expired. Start again.")
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(pasted.strip()).query)
    if qs.get("error"):
        raise LoginError(f"Microsoft returned an error: {qs.get('error_description', qs['error'])[0]}")
    if qs.get("state", [""])[0] != p["state"]:
        raise LoginError("This sign-in does not match the one in progress. Start again.")
    code = qs.get("code", [""])[0]
    if not code:
        raise LoginError("No code in that address.")
    tok = net.request("POST", f"{msgraph.LOGIN}/token", form={
        "grant_type": "authorization_code", "client_id": msgraph.CLIENT_ID, "code": code,
        "redirect_uri": REDIRECT, "code_verifier": p["verifier"], "scope": msgraph.SCOPES})
    os.remove(PENDING)
    old = store.load_tokens().get("microsoft", {})
    old.pop("broken", None)
    store.save_token("microsoft", {**old, "signed_in": time.time()})
    msgraph._save(tok)
    me = msgraph.get(f"{msgraph.GRAPH}/me?$select=displayName,mail,userPrincipalName")
    account = me.get("mail") or me.get("userPrincipalName")
    store.save_token("microsoft", {**store.load_tokens()["microsoft"], "account": account})
    return account


def enabled():
    """Use this flow (not device code) when a redirect URI is configured."""
    return bool(os.environ.get("MS_REDIRECT_URI", "").strip())


if __name__ == "__main__":
    try:
        if len(sys.argv) >= 2 and sys.argv[1] == "start":
            print(start())
        elif len(sys.argv) >= 3 and sys.argv[1] == "finish":
            print(f"Signed in to Microsoft as {finish(sys.argv[2])}")
        else:
            sys.exit(__doc__)
    except LoginError as e:
        sys.exit(str(e))

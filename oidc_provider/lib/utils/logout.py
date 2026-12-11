"""
OpenID Connect Front-Channel Logout 1.0 and Back-Channel Logout 1.0.
See https://openid.net/specs/openid-connect-frontchannel-1_0.html
and https://openid.net/specs/openid-connect-backchannel-1_0.html

Only clients with a frontchannel_logout_uri or backchannel_logout_uri take part: they get
a sid in their ID Tokens and are remembered in the user's session, so they can be notified
when the user logs out through the end_session_endpoint.
"""

import logging
import secrets
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode
from urllib.parse import urlsplit

from oidc_provider import settings
from oidc_provider.compat import get_attr_or_callable
from oidc_provider.lib.utils.common import add_params_to_uri
from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.token import encode_logout_token

logger = logging.getLogger(__name__)

# Session keys: the OP session ID and the clients the user logged in to in this session.
SESSION_SID_KEY = "oidc_sid"
SESSION_CLIENTS_KEY = "oidc_logout_clients"

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
# Logout Tokens are only valid for a short time (Back-Channel Logout 1.0, section 2.4).
LOGOUT_TOKEN_EXPIRE = 2 * 60


def remember_logout_client(request, client):
    """
    Remember that the user logged in to client in this session, and return the sid for
    its ID Token. Returns "" for clients without a logout URI, which are not tracked.
    """
    session = getattr(request, "session", None)
    if session is None or not client.has_logout_uri:
        return ""

    sid = session.get(SESSION_SID_KEY)
    if not sid:
        sid = secrets.token_urlsafe(32)
        session[SESSION_SID_KEY] = sid

    client_ids = session.get(SESSION_CLIENTS_KEY, [])
    if client.client_id not in client_ids:
        session[SESSION_CLIENTS_KEY] = client_ids + [client.client_id]

    return sid


def get_logout_clients(request):
    """
    Return (sid, clients) for the clients the user logged in to in this session that have
    a logout URI.
    """
    from oidc_provider.models import Client

    session = getattr(request, "session", None)
    if session is None:
        return "", []

    sid = session.get(SESSION_SID_KEY, "")
    client_ids = session.get(SESSION_CLIENTS_KEY, [])
    if not sid or not client_ids:
        return sid, []

    clients = [
        client
        for client in Client.objects.filter(client_id__in=client_ids)
        if client.has_logout_uri
    ]
    # In the order the user logged in to them.
    clients.sort(key=lambda client: client_ids.index(client.client_id))
    return sid, clients


def frontchannel_logout_uris(request, clients, sid):
    """
    The frontchannel_logout_uri of each client, with iss and sid when the client requires
    them (Front-Channel Logout 1.0, section 3).
    """
    uris = []
    for client in clients:
        if not client.frontchannel_logout_uri:
            continue
        uri = client.frontchannel_logout_uri
        if client.frontchannel_logout_session_required:
            uri = add_params_to_uri(uri, {"iss": get_issuer(request=request), "sid": sid})
        uris.append(uri)
    return uris


def create_logout_token(request, client, sub, sid):
    """
    Create the Logout Token claims (Back-Channel Logout 1.0, section 2.4). It has both sub
    and sid, and never a nonce.
    """
    now = int(time.time())
    payload = {
        "iss": get_issuer(request=request),
        "sub": sub,
        "aud": client.client_id,
        "iat": now,
        "exp": now + LOGOUT_TOKEN_EXPIRE,
        "jti": uuid.uuid4().hex,
        "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
    }
    if sid:
        payload["sid"] = sid
    return payload


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Don't follow redirects: the Logout Token is only for the registered URI."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_backchannel_logout_request(uri, logout_token, timeout):
    """
    POST the Logout Token to the client (Back-Channel Logout 1.0, section 2.5).
    Return the HTTP status code.
    """
    request = urllib.request.Request(
        uri,
        data=urlencode({"logout_token": logout_token}).encode("ascii"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    opener = urllib.request.build_opener(NoRedirectHandler)
    with opener.open(request, timeout=timeout) as response:
        return response.status


def _send(uri, logout_token, timeout, client_id):
    try:
        status = send_backchannel_logout_request(uri, logout_token, timeout)
    except Exception as error:
        logger.warning("[Logout] Back-Channel Logout failed for client %s: %s", client_id, error)
        return
    if status not in (200, 204):
        logger.warning(
            "[Logout] Back-Channel Logout for client %s returned HTTP %s", client_id, status
        )


def send_backchannel_logout(request, user, clients, sid):
    """
    Send a Logout Token to each client with a backchannel_logout_uri. Failures are logged
    and never stop the logout.
    """
    clients = [client for client in clients if client.backchannel_logout_uri]
    if not clients or not get_attr_or_callable(user, "is_authenticated"):
        return

    sub = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(user=user)
    timeout = settings.get("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT")
    requests = []
    for client in clients:
        try:
            logout_token = encode_logout_token(
                create_logout_token(request, client, sub, sid), client
            )
        except Exception as error:
            logger.warning(
                "[Logout] Can't create the Logout Token for client %s: %s",
                client.client_id,
                error,
            )
            continue
        requests.append((client.backchannel_logout_uri, logout_token, timeout, client.client_id))

    # Send them in parallel, so the logout waits for the slowest client at most.
    with ThreadPoolExecutor(max_workers=min(len(requests), 10) or 1) as executor:
        for args in requests:
            executor.submit(_send, *args)


def validate_logout_uri(uri, name, client_type, redirect_uris=None):
    """
    Check a frontchannel_logout_uri or backchannel_logout_uri. Return an error message, or
    None if it's valid. Both must be absolute http(s) URLs without a fragment, and use https
    unless the client is confidential. The front-channel one must also have the scheme, host
    and port of a redirect URI (Front-Channel Logout 1.0, section 2; Back-Channel Logout 1.0,
    section 2.2).
    """
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname or "#" in uri:
        return f"{name} must be an absolute http(s) URL without a fragment."
    if any(c.isspace() for c in uri):
        return f"{name} must not contain whitespace."
    if scheme == "http" and client_type != "confidential":
        return f"{name} must use https for public clients."

    if redirect_uris is not None:
        origin = _origin(parts)
        if not any(_origin(urlsplit(redirect_uri)) == origin for redirect_uri in redirect_uris):
            return f"{name} must have the same scheme, host and port as a redirect URI."
    return None


def _origin(parts):
    try:
        port = parts.port
    except ValueError:
        port = None
    scheme = parts.scheme.lower()
    port = port or {"http": 80, "https": 443}.get(scheme)
    return scheme, (parts.hostname or "").lower(), port

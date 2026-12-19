import time
import uuid
from datetime import timedelta

import jwt
from cryptography.hazmat.primitives import serialization
from django.utils import dateformat
from django.utils import timezone

from oidc_provider import settings
from oidc_provider.lib.claims import StandardScopeClaims
from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.common import run_processing_hook
from oidc_provider.models import Code
from oidc_provider.models import RSAKey
from oidc_provider.models import Token

# Cache for loaded RSA keys to avoid repeated PEM parsing
# Cache is automatically cleaned of stale entries (keys that are gone)
_rsa_key_cache = {}


def create_id_token(
    token,
    user,
    aud,
    nonce="",
    at_hash="",
    request=None,
    scope=None,
    auth_time=None,
    c_hash="",
    sid="",
    include_claims=False,
):
    """
    Creates the id_token dictionary.
    See: http://openid.net/specs/openid-connect-core-1_0.html#IDToken
    Pass auth_time to keep the time of the original authentication (e.g. on refresh).
    Pass sid for clients with a Front-Channel or Back-Channel logout URI.
    Pass include_claims to add the user claims even if OIDC_IDTOKEN_INCLUDE_CLAIMS is off.
    Return a dic.
    """
    if scope is None:
        scope = []
    sub = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(user=user)

    expires_in = settings.get("OIDC_IDTOKEN_EXPIRE")

    # Convert datetimes into timestamps.
    now = int(time.time())
    iat_time = now
    exp_time = int(now + expires_in)
    if auth_time is None:
        user_auth_time = user.last_login or user.date_joined
        auth_time = int(dateformat.format(user_auth_time, "U"))

    dic = {
        "iss": get_issuer(request=request),
        "sub": sub,
        "aud": str(aud),
        "exp": exp_time,
        "iat": iat_time,
        "auth_time": auth_time,
    }

    if nonce:
        dic["nonce"] = str(nonce)

    if at_hash:
        dic["at_hash"] = at_hash

    if c_hash:
        dic["c_hash"] = c_hash

    if sid:
        dic["sid"] = sid

    # Inlude (or not) user standard claims in the id_token.
    if include_claims or settings.get("OIDC_IDTOKEN_INCLUDE_CLAIMS"):
        standard_claims = StandardScopeClaims(token)
        dic.update(standard_claims.create_response_dic())

        if settings.get("OIDC_EXTRA_SCOPE_CLAIMS"):
            extra_claims = settings.get("OIDC_EXTRA_SCOPE_CLAIMS", import_str=True)(token)
            dic.update(extra_claims.create_response_dic())

    dic = run_processing_hook(
        dic, "OIDC_IDTOKEN_PROCESSING_HOOK", user=user, token=token, request=request
    )

    return dic


def encode_id_token(payload, client):
    """
    Represent the ID Token as a JSON Web Token (JWT).
    Returns a dict.
    """
    keys = get_client_alg_keys(client)
    # Use the first key for encoding
    # TODO: make key selection more explicit
    key_info = keys[0]

    headers = {}
    if "kid" in key_info:
        headers["kid"] = key_info["kid"]

    return jwt.encode(payload, key_info["key"], algorithm=key_info["algorithm"], headers=headers)


# Logout Tokens use this "typ" header (Back-Channel Logout 1.0, section 2.4).
LOGOUT_TOKEN_JWT_TYPE = "logout+jwt"


def encode_logout_token(payload, client):
    """
    Sign a Logout Token with the same key and algorithm as the client's ID Tokens.
    Returns a str.
    """
    key_info = get_client_alg_keys(client)[0]

    headers = {"typ": LOGOUT_TOKEN_JWT_TYPE}
    if "kid" in key_info:
        headers["kid"] = key_info["kid"]

    return jwt.encode(payload, key_info["key"], algorithm=key_info["algorithm"], headers=headers)


def decode_id_token(token, client):
    """
    Represent the ID Token as a JSON Web Token (JWT).
    Returns a dict.
    """
    # Try decoding with each available key
    for key in get_client_alg_keys(client):
        try:
            return jwt.decode(
                jwt=token,
                # HS256 uses the same key for signing and verifying
                key=key["key"] if key["algorithm"] == "HS256" else key["public_key"],
                algorithms=[key["algorithm"]],
                options={
                    "verify_signature": True,
                    "verify_aud": False,  # Disable audience validation for compatibility
                    "verify_exp": False,  # Disable expiration validation for compatibility
                    "verify_iat": False,  # Disable issued at validation for compatibility
                    "verify_nbf": False,  # Disable not before validation for compatibility
                },
            )
        except jwt.InvalidTokenError:
            continue

    # If we get here, none of the keys worked
    raise jwt.InvalidTokenError("Token could not be decoded with any available key")


def client_id_from_id_token(id_token):
    """
    Extracts the client id from a JSON Web Token (JWT).
    Does NOT verify the token signature or expiration.
    Returns a string or None.
    """
    # Decode without verification to get the payload
    payload = jwt.decode(id_token, options={"verify_signature": False})
    aud = payload.get("aud", None)
    if aud is None:
        return None
    if isinstance(aud, list):
        return aud[0]
    return aud


def create_token(user, client, scope, id_token_dic=None):
    """
    Create and populate a Token object.
    Return a Token object.
    """
    token = Token()
    token.user = user
    token.client = client
    token.access_token = uuid.uuid4().hex

    if id_token_dic is not None:
        token.id_token = id_token_dic

    token.refresh_token = uuid.uuid4().hex
    now = timezone.now()
    token.expires_at = now + timedelta(seconds=settings.get("OIDC_TOKEN_EXPIRE"))
    # Every refresh issues a new token, so this expires refresh tokens after a period
    # of inactivity (RFC 9700 section 4.14.2).
    refresh_expire = settings.get("OIDC_REFRESH_TOKEN_EXPIRE")
    if refresh_expire is not None:
        token.refresh_expires_at = now + timedelta(seconds=refresh_expire)
    token.scope = scope

    return token


def create_code(
    user,
    client,
    scope,
    nonce,
    is_authentication,
    code_challenge=None,
    code_challenge_method=None,
    redirect_uri="",
    sid="",
):
    """
    Create and populate a Code object.
    Return a Code object.
    """
    code = Code()
    code.user = user
    code.client = client

    code.code = uuid.uuid4().hex

    if code_challenge and code_challenge_method:
        code.code_challenge = code_challenge
        code.code_challenge_method = code_challenge_method

    code.expires_at = timezone.now() + timedelta(seconds=settings.get("OIDC_CODE_EXPIRE"))
    code.scope = scope
    code.nonce = nonce
    code.is_authentication = is_authentication
    code.redirect_uri = redirect_uri
    code.sid = sid

    return code


def default_rsa_keys():
    """
    Default OIDC_RSA_KEYS_FUNCTION: the keys stored in the RSAKey model.
    Returns a list of dicts with "kid" and "key" (the private key in PEM format).
    """
    return [{"kid": rsakey.kid, "key": rsakey.key} for rsakey in RSAKey.objects.all()]


def load_rsa_keys():
    """
    Return the keys from OIDC_RSA_KEYS_FUNCTION, parsed and cached.
    The first one signs the tokens, and all of them are published in the JWKS endpoint.
    Returns a list of keys compatible with PyJWT (it can be empty).
    """
    keys = []
    current_kids = set()

    for rsakey in settings.get("OIDC_RSA_KEYS_FUNCTION", import_str=True)():
        kid = rsakey["kid"]
        pem = rsakey["key"]
        if isinstance(pem, str):
            pem = pem.encode("utf-8")

        cache_key = f"rsa_key_{kid}"
        current_kids.add(cache_key)

        cached = _rsa_key_cache.get(cache_key)
        # Parse again if the PEM changed under the same kid.
        if cached is None or cached.get("pem") != pem:
            # Load the RSA private key using cryptography (expensive operation)
            private_key = serialization.load_pem_private_key(pem, password=None)
            # Also cache the public key to avoid repeated .public_key() calls
            _rsa_key_cache[cache_key] = {
                "pem": pem,
                "private_key": private_key,
                "public_key": private_key.public_key(),
            }

        key_pair = _rsa_key_cache[cache_key]
        keys.append(
            {
                "key": key_pair["private_key"],
                "public_key": key_pair["public_key"],
                "kid": kid,
                "algorithm": "RS256",
            }
        )

    # Clean up stale cache entries (keys that are gone)
    stale_keys = set(_rsa_key_cache.keys()) - current_kids
    for stale_key in stale_keys:
        del _rsa_key_cache[stale_key]

    return keys


def get_rsa_keys():
    """
    Return the provider's RSA keys, as published in the JWKS endpoint.
    Returns a list of keys compatible with PyJWT.
    """
    keys = load_rsa_keys()

    if not keys:
        raise Exception("You must add at least one RSA Key.")

    return keys


def get_client_alg_keys(client):
    """
    Takes a client and returns the set of keys associated with it.
    Returns a list of keys compatible with PyJWT.
    """
    if client.jwt_alg == "RS256":
        keys = get_rsa_keys()
    elif client.jwt_alg == "HS256":
        # NOTE: HS256 does not have any expensive key parsing, so we don't need the
        #       same key caching as RS256.
        if client.has_hashed_secret:
            raise Exception(
                "HS256 needs the plain client secret, but this client's secret is hashed."
                " Generate a new secret for the client."
            )
        keys = [{"key": client.client_secret, "algorithm": "HS256"}]
    else:
        raise Exception("Unsupported key algorithm.")

    return keys


# JWT access tokens (RFC 9068) use this "typ" header, so an ID Token can't be used as one.
ACCESS_TOKEN_JWT_TYPE = "at+jwt"


def encode_access_token(token, request=None):
    """
    Return the access token to send to the client.

    With OIDC_ACCESS_TOKEN_JWT it's a JWT signed with the provider's RSA keys (RFC 9068).
    Its jti is the random string stored in Token.access_token, which is used to find
    the token again. Otherwise it's that random string. The JWT is kept on the token
    instance, so the response and the ID Token's at_hash use the same value.
    """
    if not settings.get("OIDC_ACCESS_TOKEN_JWT"):
        return token.access_token

    if getattr(token, "access_token_jwt", None):
        return token.access_token_jwt

    if token.user is not None:
        sub = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(user=token.user)
    else:
        # No resource owner (client_credentials): sub identifies the client (RFC 9068 2.2).
        sub = token.client.client_id

    claims = {
        "iss": get_issuer(request=request),
        "exp": int(token.expires_at.timestamp()),
        "aud": settings.get("OIDC_ACCESS_TOKEN_JWT_AUDIENCE") or token.client.client_id,
        "sub": str(sub),
        "client_id": token.client.client_id,
        "iat": int(time.time()),
        "jti": token.access_token,
        "scope": " ".join(token.scope),
    }
    claims = run_processing_hook(
        claims, "OIDC_ACCESS_TOKEN_JWT_PROCESSING_HOOK", token=token, request=request
    )

    key_info = get_rsa_keys()[0]
    token.access_token_jwt = jwt.encode(
        claims,
        key_info["key"],
        algorithm=key_info["algorithm"],
        headers={"kid": key_info["kid"], "typ": ACCESS_TOKEN_JWT_TYPE},
    )
    return token.access_token_jwt


def access_token_lookup_value(access_token):
    """
    Return the value to look up in Token.access_token for a token sent by a client.

    JWT access tokens (typ at+jwt) are verified and resolved to their jti. Anything
    else is returned unchanged, so random-string tokens keep working whether
    OIDC_ACCESS_TOKEN_JWT is on or off. Returns None for a JWT access token that
    doesn't verify. Expiry is checked against the database, not the JWT.
    """
    if not access_token or access_token.count(".") != 2:
        return access_token

    try:
        header = jwt.get_unverified_header(access_token)
    except jwt.InvalidTokenError:
        return access_token
    if header.get("typ") != ACCESS_TOKEN_JWT_TYPE:
        return access_token

    try:
        keys = get_rsa_keys()
    except Exception:
        return None

    for key in keys:
        try:
            payload = jwt.decode(
                access_token,
                key["public_key"],
                algorithms=["RS256"],
                options={"verify_aud": False, "verify_exp": False, "verify_iat": False},
            )
        except jwt.InvalidTokenError:
            continue
        return payload.get("jti") or None

    return None

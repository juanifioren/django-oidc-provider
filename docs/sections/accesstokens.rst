.. _accesstokens:

Access Tokens
#############

At the end of the login process, an access token is generated. This access token is the thing that is passed along with every API call to the openid connect server (e.g. userinfo endpoint) as proof that the call was made by a specific person from a specific app.

Access tokens generally have a lifetime of only a couple of hours. You can use ``OIDC_TOKEN_EXPIRE`` to set a custom expiration time that suits your needs.

Obtaining an Access Token
=========================

Go to the admin site and create a confidential client with ``response_types = code`` and ``redirect_uri = http://example.org/``.

Open your browser and accept consent at::

    http://localhost:8000/authorize?client_id=651462&redirect_uri=http://example.org/&response_type=code&scope=openid email profile&state=123123

In the redirected URL you should have a ``code`` parameter included as query string::

    http://example.org/?code=b9cedb346ee04f15ab1d3ac13da92002&state=123123

We use the ``code`` value to obtain ``access_token`` and ``refresh_token``::

    curl -X POST \
        -H "Cache-Control: no-cache" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        "http://localhost:8000/token/" \
        -d "client_id=651462" \
        -d "client_secret=37b1c4ff826f8d78bd45e25bad75a2c0" \
        -d "code=b9cedb346ee04f15ab1d3ac13da92002" \
        -d "redirect_uri=http://example.org/" \
        -d "grant_type=authorization_code"

Example response::

    {
        "access_token": "82b35f3d810f4cf49dd7a52d4b22a594",
        "token_type": "bearer",
        "expires_in": 3600,
        "refresh_token": "0bac2d80d75d46658b0b31d3778039bb",
        "id_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6..."
    }

Then you can grab the access token and ask for user data by doing a GET request to the ``/userinfo`` endpoint::

    curl -X GET \
        -H "Authorization: Bearer 82b35f3d810f4cf49dd7a52d4b22a594" \
        "http://localhost:8000/userinfo/"

The access token can be sent in any of the three ways from `RFC 6750 <https://tools.ietf.org/html/rfc6750#section-2>`_. The provider checks them in this order:

* The ``Authorization: Bearer`` header (recommended).
* An ``access_token`` parameter in a POST body with ``Content-Type: application/x-www-form-urlencoded``.
* An ``access_token`` query string parameter. Avoid it if you can: URLs end up in logs and browser history.

The same applies to your own views protected with ``protected_resource_view``.

.. _jwt_access_tokens:

JWT Access Tokens
=================

By default access tokens are random strings, so an API has to ask the provider about each one (userinfo or :ref:`introspection <tokenintrospection>`). With ``OIDC_ACCESS_TOKEN_JWT`` they are signed JWTs following `RFC 9068 <https://datatracker.ietf.org/doc/html/rfc9068>`_, and your APIs can verify them on their own with the provider's public keys::

    # settings.py
    OIDC_ACCESS_TOKEN_JWT = True
    OIDC_ACCESS_TOKEN_JWT_AUDIENCE = "https://api.example.com"

    # Optional: add your own claims.
    OIDC_ACCESS_TOKEN_JWT_PROCESSING_HOOK = "myproject.oidc.access_token_claims"

    # myproject/oidc.py
    def access_token_claims(claims, token, request, **kwargs):
        if token.user:
            claims["roles"] = list(token.user.groups.values_list("name", flat=True))
        return claims

The token response looks the same, but ``access_token`` is now a JWT. Decoded, it looks like this::

    # header
    {"alg": "RS256", "typ": "at+jwt", "kid": "..."}

    # payload
    {
        "iss": "http://localhost:8000/openid",
        "aud": "https://api.example.com",
        "sub": "1",
        "client_id": "651462",
        "scope": "openid email",
        "iat": 1765360000,
        "exp": 1765363600,
        "jti": "82b35f3d810f4cf49dd7a52d4b22a594",
        "roles": ["editors"]
    }

* Tokens are always signed with the provider's RSA keys (RS256), also for HS256 clients, since your APIs don't have the client secret. The keys are published at the ``jwks_uri`` of the discovery document.
* ``sub`` is the user's ``sub``, like in the ID Token. For the client credentials grant it's the ``client_id``.
* ``jti`` is the random string stored in ``Token.access_token``. The provider uses it to find the token, so nothing changes in the database: userinfo, introspection, ``protected_resource_view`` and the admin keep working, and deleting a ``Token`` still revokes it on the provider.
* Turning the setting on or off doesn't break tokens already issued: both kinds are accepted.

An API can verify a token like this, using `PyJWT <https://pyjwt.readthedocs.io/>`_::

    import jwt

    jwks = jwt.PyJWKClient("http://localhost:8000/openid/jwks")  # cached between requests

    def verify(access_token):
        if jwt.get_unverified_header(access_token).get("typ") != "at+jwt":
            raise jwt.InvalidTokenError("Not an access token")
        key = jwks.get_signing_key_from_jwt(access_token).key
        return jwt.decode(
            access_token,
            key,
            algorithms=["RS256"],
            audience="https://api.example.com",
            issuer="http://localhost:8000/openid",
        )

Always check ``typ``: an ID Token is signed with the same keys, and the check stops one from being used as an access token (RFC 9068, section 4).

.. warning::
    An API that only verifies the JWT won't notice a revoked token until it expires. Keep ``OIDC_TOKEN_EXPIRE`` short (e.g. 5 to 15 minutes) and use refresh tokens, or use introspection for sensitive operations.

Expiration and Refresh of Access Tokens
=======================================

If you receive a ``401 Unauthorized`` status when using the access token, this probably means that your access token has expired.

The RP application can request a new access token by using the refresh token. Send a POST request to the ``/token`` endpoint with the following request parameters::

    curl -X POST \
        -H "Cache-Control: no-cache" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        "http://localhost:8000/token/" \
        -d "client_id=651462" \
        -d "client_secret=37b1c4ff826f8d78bd45e25bad75a2c0" \
        -d "grant_type=refresh_token" \
        -d "refresh_token=0bac2d80d75d46658b0b31d3778039bb"

Each refresh returns a new access token and a new refresh token. The old refresh token can't be used again.

Refresh Token Expiration
========================

By default refresh tokens never expire. Set ``OIDC_REFRESH_TOKEN_EXPIRE`` to make them expire after a period without use: every refresh issues a new refresh token with a new expiration, so active clients keep working and inactive ones must authenticate again. Setting it is recommended, especially for public clients (`RFC 9700 section 4.14.2 <https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2>`_).

Tokens issued before the setting was enabled keep a refresh token without expiration until they are refreshed.

Removing Expired Codes and Tokens
=================================

Expired authorization codes and tokens stay in the database. Remove them with the ``cleartokens`` management command, for example from a daily cron job::

    $ python manage.py cleartokens

It deletes expired codes, and tokens whose access token and refresh token have both expired. Tokens without a refresh token expiration are never deleted, since their refresh token can still be used. Use ``--dry-run`` to only report how many rows would be deleted, and ``--batch-size`` (default ``1000``) to control how many rows each query deletes.

If you need history (e.g. usage stats), record it with the ``token_issued`` signal (see :ref:`signals`) instead of keeping old rows.

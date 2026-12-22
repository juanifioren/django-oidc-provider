.. _oauth2:

OAuth2 Server
#############

OpenID Connect is built on top of OAuth 2.0, so the provider is also an OAuth 2.0 authorization server. You can use it to give apps access tokens for your own APIs, with or without logging users in.

A request without the ``openid`` scope is a plain OAuth 2.0 request: the client gets an access token (and a refresh token), but no ID Token.

Supported Grants
================

=========================  ==================================================================
Grant                      Use it for
=========================  ==================================================================
``authorization_code``     Apps acting on behalf of a user. Use it with PKCE.
``refresh_token``          Getting a new access token without asking the user again.
``client_credentials``     A client acting on its own behalf, like a backend service.
``password``               Legacy apps that ask for the user's password. Off by default.
``implicit``               Old browser apps. Prefer ``authorization_code`` with PKCE.
=========================  ==================================================================

The discovery document (``/.well-known/openid-configuration``) lists them in ``grant_types_supported``, and the PKCE methods in ``code_challenge_methods_supported``.

Authorization Code Grant
========================

Create a client with the ``code`` response type and a redirect URI. Use PKCE (`RFC 7636 <https://datatracker.ietf.org/doc/html/rfc7636>`_), especially in public clients (apps that can't keep a secret, like mobile and browser apps). The provider doesn't require it unless you set ``OIDC_PKCE_REQUIRED``, but the OAuth 2.0 security best practices ask clients to use it. Set ``OIDC_PKCE_PLAIN_ENABLE`` to ``False`` to accept only ``S256``.

Send the user to the authorization endpoint with the scopes your API needs, and a ``code_challenge``::

    GET /openid/authorize?response_type=code
        &client_id=651462
        &redirect_uri=https://app.example.com/callback
        &scope=read_books
        &state=af0ifjsldkj
        &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
        &code_challenge_method=S256

After the user logs in and accepts, the provider redirects to ``https://app.example.com/callback?code=...&state=af0ifjsldkj``. Exchange the code for tokens, with the same ``redirect_uri`` and the ``code_verifier``::

    POST /openid/token HTTP/1.1
    Content-Type: application/x-www-form-urlencoded

    grant_type=authorization_code
    &code=b9cedb346ee04f15ab1d3ac13da92002
    &redirect_uri=https://app.example.com/callback
    &client_id=651462
    &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk

Confidential clients also send their ``client_secret``, in the body or with HTTP Basic auth. The response has no ``id_token``, since ``openid`` wasn't requested::

    {
        "access_token": "82b35f3d810f4cf49dd7a52d4b22a594",
        "refresh_token": "0bac2d80d75d46658b0b31d3778039bb",
        "token_type": "bearer",
        "expires_in": 3600
    }

Any scope can be requested. To limit them to the ones in each client's ``scope`` field, enable ``OIDC_RESTRICT_SCOPES_TO_CLIENT``.

Refresh Tokens
==============

Use the refresh token to get a new access token::

    POST /openid/token HTTP/1.1
    Content-Type: application/x-www-form-urlencoded

    grant_type=refresh_token
    &refresh_token=0bac2d80d75d46658b0b31d3778039bb
    &client_id=651462

Every refresh returns a new refresh token, and the old one stops working. Store the new one each time. You can ask for fewer scopes with a ``scope`` parameter, but not more. By default refresh tokens don't expire. Set ``OIDC_REFRESH_TOKEN_EXPIRE`` to expire them after a period without use.

Client Credentials Grant
========================

A confidential client can get an access token with only its client ID and secret, to access its own resources. Public clients get ``unauthorized_client`` (`RFC 6749 section 4.4 <https://www.rfc-editor.org/rfc/rfc6749#section-4.4>`_). The scopes it can get are the ones in its ``scope`` field, which you set in the Django admin or in code::

    client.scope = ['read_books', 'add_books']
    client.save()

The request::

    POST /openid/token HTTP/1.1
    Authorization: Basic NjUxNDYyOjM3YjFjNGZmODI2ZjhkNzhiZDQ1ZTI1YmFkNzVhMmMw
    Content-Type: application/x-www-form-urlencoded

    grant_type=client_credentials&scope=read_books

Without a ``scope`` parameter, the token gets all the client's scopes. The response has no refresh token::

    {
        "access_token": "4ca1a6d6c1f74f1bb3e8b6c2de96e0f1",
        "token_type": "bearer",
        "expires_in": 3600,
        "scope": "read_books"
    }

Password Grant
==============

The client sends the user's username and password to the token endpoint. Avoid it for new apps: the client sees the password, and there's no consent page. Enable it with ``OIDC_GRANT_TYPE_PASSWORD_ENABLE``, and read the warning in that setting about brute force attacks. The requested scopes must be in the client's ``scope`` field.

Protecting Views
================

Protect your API views with ``protected_resource_view`` and the scopes they need. Here, a view that needs the ``read_books`` scope::

    from django.http import JsonResponse
    from django.views.decorators.http import require_http_methods

    from oidc_provider.lib.utils.oauth2 import protected_resource_view


    @require_http_methods(['GET'])
    @protected_resource_view(['read_books'])
    def protected_api(request, *args, **kwargs):
        token = kwargs['token']  # The Token model instance.
        return JsonResponse({'books': [], 'user': token.user_id})

Clients send the access token in the ``Authorization: Bearer`` header (see :ref:`accesstokens` for the other ways). A missing, unknown or expired token gets a ``401``, and a token without the scopes gets a ``403``. Both come with a ``WWW-Authenticate`` header (`RFC 6750 <https://datatracker.ietf.org/doc/html/rfc6750#section-3>`_).

``token.user`` is ``None`` for tokens from the client credentials grant.

Browsers send a CORS preflight (``OPTIONS``) without the access token before calling an API with an ``Authorization`` header. To let it through, pass ``unprotected_methods=['OPTIONS']`` and answer it in your view without touching ``kwargs['token']``, which isn't set for those requests. The userinfo endpoint does this already.

APIs in Other Services
======================

``protected_resource_view`` only works in the Django project that runs the provider. APIs elsewhere can check access tokens in two ways:

* :ref:`Token introspection <tokenintrospection>`: the API asks the provider about each token. The API needs its own client with the ``token_introspection`` scope and, by default, the token's audience (the client ID the token was issued to) in its ``scope`` field.
* :ref:`JWT access tokens <jwt_access_tokens>`: with ``OIDC_ACCESS_TOKEN_JWT``, access tokens are signed JWTs that the API verifies with the provider's public keys, without calling it.

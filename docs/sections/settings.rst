.. _settings:

Settings
########

Customize django-oidc-provider so that it fits your project's needs.

OIDC_LOGIN_URL
==============

OPTIONAL. ``str``. Used to log the user in. By default Django's ``LOGIN_URL`` will be used. `Read more in the Django docs <https://docs.djangoproject.com/en/1.11/ref/settings/#login-url>`_

``str``. Default is ``/accounts/login/`` (Django's ``LOGIN_URL``).

OIDC_GET_LOGIN_URL
==================

OPTIONAL. ``str``. A string with the location of your function. It chooses the login URL for each authorization request, for example to show a branded login page per client.

The function receives the ``client`` (``Client`` instance), ``next_page`` (the URL the user returns to after logging in), the Django ``request`` and ``prompt`` (the ``prompt`` values of the authorization request, e.g. to tell ``login`` from ``select_account``), and returns the login URL as a ``str``.

Default is::

    def default_get_login_url(client, next_page, request, prompt):

        return settings.get("OIDC_LOGIN_URL")

SITE_URL
========

OPTIONAL. ``str``. The OP server url.

If not specified, it will be automatically generated using ``request.scheme`` and ``request.get_host()``.

For example ``http://localhost:8000``.

OIDC_ACCESS_TOKEN_JWT
=====================

OPTIONAL. ``bool``. Issue access tokens as signed JWTs (`RFC 9068 <https://datatracker.ietf.org/doc/html/rfc9068>`_) instead of random strings, so your APIs can verify them without calling the provider. See :ref:`jwt_access_tokens`.

Default is ``False``.

OIDC_ACCESS_TOKEN_JWT_AUDIENCE
==============================

OPTIONAL. ``str`` or ``list``. The ``aud`` claim of JWT access tokens: the API (or APIs) the tokens are meant for, e.g. ``"https://api.example.com"``. Your APIs should reject tokens whose ``aud`` isn't theirs.

Default is ``None``, which uses the ``client_id`` of the client the token was issued to.

OIDC_ACCESS_TOKEN_JWT_PROCESSING_HOOK
=====================================

OPTIONAL. ``str`` or ``(list, tuple)``.

A string with the location of your function hook, or a ``list`` or ``tuple`` of them. Use it to add or change claims of JWT access tokens just before they are signed. Only used when ``OIDC_ACCESS_TOKEN_JWT`` is ``True``.

The hook function receives the following arguments:

 * ``claims``: the claims dictionary (``iss``, ``exp``, ``aud``, ``sub``, ``client_id``, ``iat``, ``jti``, ``scope``). If several hooks are configured, it includes the changes of the previous ones.
 * ``token``: the Token object. ``token.user`` is ``None`` for the client credentials grant.
 * ``request``: Django request object.

The hook function should return the claims dictionary. Don't change ``jti``: it's how the provider finds the token.

Default is::

    def default_access_token_jwt_processing_hook(claims, token, request, **kwargs):

        return claims

OIDC_AFTER_USERLOGIN_HOOK
=========================

OPTIONAL. ``str``. A string with the location of your function. Provide a way to plug into the process after the user has logged in, typically to perform some business logic.

Default is::

    def default_hook_func(request, user, client):
        return None

Return ``None`` if you want to continue with the flow.

The typical situation will be checking some state of the user or maybe redirect him somewhere.
With ``request`` you have access to all OIDC parameters. Remember that if you redirect the user to another place then you need to take him back to the authorize endpoint (use ``request.get_full_path()`` as the value for a "next" parameter).

OIDC_AFTER_END_SESSION_HOOK
===========================

OPTIONAL. ``str``. A string with the location of your function. Provide a way to plug into the log out process just before calling Django's log out function, typically to perform some business logic.

Default is::

    def default_after_end_session_hook(request, id_token=None, post_logout_redirect_uri=None, state=None, client=None, next_page=None):
        return None

Return ``None`` if you want to continue with the flow.

OIDC_BACKCHANNEL_LOGOUT_TIMEOUT
===============================

OPTIONAL. ``int``. Seconds to wait for each client's Back-Channel Logout URI. See :ref:`sessionmanagement`.

Default is ``5``.

OIDC_CODE_EXPIRE
================

OPTIONAL. ``int``. Code object expiration after been delivered.

Expressed in seconds. Default is ``10 mins``.

OIDC_CORS_ENABLE
================

OPTIONAL. ``bool``. Add CORS headers to the discovery, JWKS, token and userinfo responses, so browser apps can call them.

* Discovery and JWKS allow any origin (``Access-Control-Allow-Origin: *``).
* The token endpoint allows any origin without credentials, and answers preflight (``OPTIONS``) requests, so browser apps can exchange the code (`OAuth 2.0 for Browser-Based Applications <https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps#section-6.3.3.4>`_). It doesn't use cookies, so this doesn't let other sites do anything they can't already do from a server.
* Userinfo allows the request's ``Origin`` with credentials, and answers preflight requests, as the `spec <https://openid.net/specs/openid-connect-core-1_0.html#UserInfo>`_ recommends.

Set it to ``False`` when a proxy (like nginx) or `django-cors-headers <https://github.com/adamchainz/django-cors-headers>`_ manages CORS, so responses don't get the headers twice and your CORS policy applies to these endpoints too. The provider then adds no ``Access-Control-*`` headers. Userinfo preflight requests still get a 200 without an access token.

Default is ``True``.

OIDC_DISCOVERY_CACHE_ENABLE
===========================

OPTIONAL. ``bool``. Enable caching the response on the discovery endpoint, by using default cache. Cache key will be a combination of site URL and types supported by the provider, changing any of these will invalidate stored value.

Default is ``False``.

OIDC_DISCOVERY_CACHE_EXPIRE
===========================

OPTIONAL. ``int``. Discovery endpoint cache expiration time expressed in seconds.

Expressed in seconds. Default is ``1 day``.

OIDC_EXTRA_SCOPE_CLAIMS
=======================

OPTIONAL. ``str``. A string with the location of your class. Default is ``oidc_provider.lib.claims.ScopeClaims``.

Used to add extra scopes specific for your app. OpenID Connect RP's will use scope values to specify what access privileges are being requested for Access Tokens.

Read more about how to implement it in :ref:`scopesclaims` section.

OIDC_IDTOKEN_INCLUDE_CLAIMS
==============================

OPTIONAL. ``bool``. If enabled, id_token will include standard (and extra if defined) claims of the user (email, first name, etc.).

Default is ``False``. With ``response_type=id_token`` the claims are always included, as no access token is issued to get them from the userinfo endpoint (`OIDC Core 5.4 <https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims>`_).

OIDC_IDTOKEN_EXPIRE
===================

OPTIONAL. ``int``. ID Token expiration after been delivered.

Expressed in seconds. Default is ``10 mins``.

OIDC_IDTOKEN_PROCESSING_HOOK
============================

OPTIONAL. ``str`` or ``(list, tuple)``.

A string with the location of your function hook or ``list`` or ``tuple`` with hook functions.
Here you can add extra dictionary values specific for your app into id_token.

The ``list`` or ``tuple`` is useful when you want to set multiple hooks, i.e. one for permissions and second for some special field.

The hook function receives following arguments:

 * ``id_token``: the ID token dictionary which contains at least the
   basic claims (``iss``, ``sub``, ``aud``, ``exp``, ``iat``,
   ``auth_time``), but may also contain other claims.  If several
   processing hooks are configured, then the claims of the previous hook
   are also present in the passed dictionary.
 * ``user``: User object of the authenticating user,
 * ``token``: the Token object created for the authentication request, and
 * ``request``: Django request object of the authentication request.

The hook function should return the modified ID token as dictionary.

.. note::
    It is a good idea to add ``**kwargs`` to the hook function argument
    list so that the hook function will work even if new arguments are
    added to the hook function call signature.

Default is::

    def default_idtoken_processing_hook(id_token, user, token, request, **kwargs):

        return id_token

OIDC_IDTOKEN_SUB_GENERATOR
==========================

OPTIONAL. ``str``. A string with the location of your function. ``sub`` is a locally unique and never reassigned identifier within the Issuer for the End-User, which is intended to be consumed by the Client.

The function receives a ``user`` object and returns a unique ``string`` for the given user.

Default is::

    def default_sub_generator(user):

        return str(user.id)

OIDC_INTROSPECTION_PROCESSING_HOOK
==================================

OPTIONAL. ``str`` or ``(list, tuple)``.

A string with the location of your function hook or ``list`` or ``tuple`` with hook functions.
Here you can add extra dictionary values specific to your valid response value for token introspection.

The function receives an ``introspection_response`` dictionary, a ``client`` instance and an ``id_token`` dictionary.

If the token is generated by client_credentials grant then ``id_token`` is ``None``.

Default is::

    def default_introspection_processing_hook(introspection_response, client, id_token):

        return introspection_response


OIDC_INTROSPECTION_VALIDATE_AUDIENCE_SCOPE
==========================================

OPTIONAL ``bool``

A flag which toggles whether the audience is matched against the client resource scope when calling the introspection endpoint.

Must be ``False`` to support introspecting client_crendentials tokens.

Default is ``True``.

OIDC_PKCE_REQUIRED
==================

OPTIONAL. ``bool``. If enabled, every authorization request that returns a code (``code`` and hybrid response types) must include a ``code_challenge`` (`RFC 7636 <https://datatracker.ietf.org/doc/html/rfc7636>`_). Requests without it get an ``invalid_request`` error. Implicit requests aren't affected.

Default is ``False``.

OIDC_PKCE_PLAIN_ENABLE
======================

OPTIONAL. ``bool``. Whether to accept the ``plain`` PKCE method. Set it to ``False`` to accept only ``S256``, as the OAuth 2.0 security best practices recommend. The discovery document's ``code_challenge_methods_supported`` follows this setting.

Default is ``True``.

OIDC_RESTRICT_SCOPES_TO_CLIENT
==============================

OPTIONAL. ``bool``. If enabled, the authorization endpoint drops the requested scopes that aren't in the client's ``scope`` field, in the authorization code, implicit and hybrid flows. The user isn't asked for them and the tokens don't get them, as `RFC 6749 section 3.3 <https://www.rfc-editor.org/rfc/rfc6749#section-3.3>`_ allows.

``openid`` is always kept, since it only marks the request as an OpenID Connect one. Token responses and implicit and hybrid redirects then include the granted ``scope``.

Before enabling it, add the scopes each client should get (``profile``, ``email``, ...) to its ``scope`` field. A client with an empty ``scope`` will only get ``openid``.

Default is ``False``: the scopes come from the request and the user's consent.

OIDC_RSA_KEYS_FUNCTION
======================

OPTIONAL. ``str``. A string with the location of a function that returns the server RSA keys, to load them from a secret store (Vault, AWS Secrets Manager, ...) instead of the ``RSAKey`` model. See :ref:`serverkeys`.

The function takes no arguments and returns a list of dicts with:

* ``kid``: the key ID.
* ``key``: the private key in PEM format (``str`` or ``bytes``).

The first key signs the tokens, and all of them are published in the ``jwks_uri`` endpoint. The function is called on every request that signs or verifies a token, so cache its result if it's slow (parsed keys are already cached by ``kid``).

Example usage::

    def rsa_keys():
        return [
            {'kid': 'key-2027', 'key': read_secret('oidc/key-2027')},
        ]

Default is::

    def default_rsa_keys():
        return [{'kid': rsakey.kid, 'key': rsakey.key} for rsakey in RSAKey.objects.all()]

OIDC_SESSION_MANAGEMENT_ENABLE
==============================

OPTIONAL. ``bool``. Enables OpenID Connect Session Management 1.0 in your provider. See the :ref:`sessionmanagement` section.

Default is ``False``.

OIDC_UNAUTHENTICATED_SESSION_MANAGEMENT_KEY
===========================================

OPTIONAL. Supply a fixed string to use as browser-state key for unauthenticated clients. See the :ref:`sessionmanagement` section.

Default is a string generated at startup.

OIDC_SKIP_CONSENT_EXPIRE
========================

OPTIONAL. ``int``. How soon User Consent expires after being granted.

Expressed in days. Default is ``90 days``.

OIDC_TOKEN_EXPIRE
=================

OPTIONAL. ``int``. Token object (access token) expiration after being created.

Expressed in seconds. Default is ``1 hour``.

OIDC_REFRESH_TOKEN_EXPIRE
=========================

OPTIONAL. ``int``. Refresh token expiration after its last use. Every refresh issues a new refresh token with a new expiration, so refresh tokens expire after this period of inactivity. See :ref:`accesstokens`.

Expressed in seconds. Default is ``None`` (refresh tokens never expire).

OIDC_REGISTRATION_ENABLE
========================

OPTIONAL. ``bool``. Enable the dynamic client registration endpoint (``/register``), so clients can register themselves. See :ref:`dynamicregistration`.

Default is ``False``.

OIDC_REGISTRATION_PROCESSING_HOOK
=================================

OPTIONAL. ``str``. A string with the location of your function. It's called with each new registered client just before it's saved, to change it or to reject the registration by raising ``oidc_provider.lib.errors.ClientRegistrationError``. See :ref:`dynamicregistration`.

The hook function receives the following arguments:

 * ``client``: the unsaved Client object.
 * ``metadata``: the client metadata dictionary sent in the request.
 * ``request``: Django request object.

Default is::

    def default_registration_processing_hook(client, metadata, request, **kwargs):

        return client

OIDC_USERINFO
=============

OPTIONAL. ``str``. A string with the location of your function. See the :ref:`scopesclaims` section.

The function receives a ``claims`` dictionary with all the standard claims and ``user`` instance. Must returns the ``claims`` dict again.

Example usage::

    def userinfo(claims, user):

        claims['name'] = '{0} {1}'.format(user.first_name, user.last_name)
        claims['given_name'] = user.first_name
        claims['family_name'] = user.last_name
        claims['email'] = user.email
        claims['address']['street_address'] = '...'

        return claims

.. note::
    Please **DO NOT** add extra keys or delete the existing ones in the ``claims`` dict. If you want to add extra claims to some scopes you can use the ``OIDC_EXTRA_SCOPE_CLAIMS`` setting.

OIDC_GRANT_TYPE_PASSWORD_ENABLE
===============================
OPTIONAL. A boolean whether to allow the Resource Owner Password
Credentials Grant. https://tools.ietf.org/html/rfc6749#section-4.3

.. important::
    From the specification:
    "Since this access token request utilizes the resource owner's
    password, the authorization server **MUST** protect the endpoint
    against brute force attacks (e.g., using rate-limitation or
    generating alerts)."

    There are many ways to implement brute force attack prevention. We cannot
    decide what works best for you, so you will have to implement a solution for
    this that suits your needs.

OIDC_TEMPLATES
==============
OPTIONAL. A dictionary pointing to templates for the authorize, error and form post pages.
Default is::

    {
        'authorize': 'oidc_provider/authorize.html',
        'error': 'oidc_provider/error.html',
        'form_post': 'oidc_provider/form_post.html',
    }

See the :ref:`templates` section.

The templates that are not specified here will use the default ones.

OIDC_INTROSPECTION_RESPONSE_SCOPE_ENABLE
==========================================

OPTIONAL ``bool``

A flag which toggles whether the scope is returned with successful response on introspection request.

Must be ``True`` to include ``scope`` into the successful response

Default is ``False``.

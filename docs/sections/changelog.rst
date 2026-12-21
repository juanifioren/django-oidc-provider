.. _changelog:

Changelog
#########

All notable changes to this project will be documented in this file.

Unreleased
==========

* Added: ``OIDC_GET_LOGIN_URL`` setting to choose the login URL per client or request (#503).

1.1.0
=====

*2026-12-22*

* Added: ``grant_types_supported`` and ``code_challenge_methods_supported`` in the discovery document. Without them, clients assumed only the ``authorization_code`` and ``implicit`` grants, and MCP clients refuse providers that don't list PKCE support. ``password`` is listed only when ``OIDC_GRANT_TYPE_PASSWORD_ENABLE`` is on.
* Added: Rewrote the OAuth2 Server docs, covering every grant, PKCE, refresh tokens and how APIs check access tokens.
* Added: ``OIDC_PKCE_REQUIRED`` setting to require PKCE in every request that returns a code. Off by default.
* Added: ``OIDC_PKCE_PLAIN_ENABLE`` setting. Set it to ``False`` to accept only the ``S256`` PKCE method.
* Fixed: The ``client_credentials`` grant now requires a confidential client, as RFC 6749 4.4 says. A public client with scopes set got an access token with only its ``client_id``, without any secret (GHSA-wg2h-44xf-5xrj). Thanks @qw3rtyou.
* Fixed: Logout no longer redirects to a registered ``post_logout_redirect_uri`` the RP didn't send, or from the logout prompt, as RP-Initiated Logout 1.0 sections 3 and 4 say. The user sees the logged-out page instead. RPs that want the redirect must send ``post_logout_redirect_uri`` with ``id_token_hint``.
* Fixed: The ``request_not_supported`` error now uses the ``response_mode`` and ``state`` sent inside the Request Object, as their values supersede the query ones (OIDC Core 6.1). With ``response_mode=form_post`` only in the Request Object, the error was sent in the query and without the ``state``.
* Fixed: With ``response_type=id_token``, the claims of the requested scopes are now in the ID Token, as OIDC Core 5.4 says. No access token is issued, so clients had no way to get them unless ``OIDC_IDTOKEN_INCLUDE_CLAIMS`` was on.
* Fixed: ``prompt=select_account`` no longer sends the user to the login page in an endless loop. It's removed from the page the user returns to after logging in, as ``prompt=login`` already was (#388). Thanks @stefanfoulis.
* Fixed: Opening a client in the admin with only the view permission no longer fails with ``KeyError: 'client_id'``. Thanks @hsmajlovic.
* Fixed: A ``code_challenge`` without ``code_challenge_method`` is now accepted as ``plain``, as RFC 7636 4.3 says. It used to be rejected.
* Fixed: The token endpoint now rejects a ``code_verifier`` for a code issued without a ``code_challenge``, which stops PKCE downgrade attacks (RFC 9700 2.1.1).

1.0.1
=====

*2026-12-13*

* Fixed: Two concurrent requests with the same refresh token could both succeed, leaving two valid tokens. The refresh token is now locked while it's rotated, so the second request gets ``invalid_grant``.
* Fixed: Authorization responses without an access token (``response_type`` ``id_token`` or ``code id_token``) no longer include ``token_type`` and ``expires_in``, as OIDC Core 3.2.2.5 says. ``expires_in`` is the access token's lifetime. The ID Token's is its ``exp`` claim (#390).

1.0.0
=====

*2026-12-11*

* Changed: Packaging moved from ``setup.py`` to ``pyproject.toml`` (PEP 517/621), built with Hatchling. The package contents are the same, and now include the test cases (``oidc_provider/tests/cases``), which were left out before. PyPI now shows the README as the project description. ``oidc_provider.version`` is unchanged. Build with ``python -m build`` or ``uv build``. Thanks @akx.
* Added: `OpenID Connect Front-Channel Logout 1.0 <https://openid.net/specs/openid-connect-frontchannel-1_0.html>`_ and `Back-Channel Logout 1.0 <https://openid.net/specs/openid-connect-backchannel-1_0.html>`_. Clients get four new fields (``frontchannel_logout_uri``, ``backchannel_logout_uri`` and their ``*_session_required`` flags), also accepted by dynamic registration. When the user logs out through the ``end_session_endpoint``, the clients they used in that session are notified: in hidden iframes (new ``end_session_frontchannel.html`` template) or with a Logout Token sent by POST. Clients with a logout URI get a ``sid`` claim in their ID Tokens. New ``OIDC_BACKCHANNEL_LOGOUT_TIMEOUT`` setting. Clients without a logout URI work exactly as before (#120, #325).

  **Upgrade note:** migration ``0034`` adds the client fields and a ``sid`` column to ``Code``. ``EndSessionView.logout_user()`` now returns the Front-Channel Logout URIs to load (it used to return ``None``).
* Fixed: With Django's site-wide cache (``UpdateCacheMiddleware``) on Django 3.2 and 4.2, a userinfo GET could be cached and returned for other access tokens, since those versions ignore ``Cache-Control: no-store``. The userinfo and ``form_post`` responses now use Django's never-cache headers (including ``private``), and userinfo also sends ``Vary: Authorization`` (#343).
* Added: Support for ``response_mode=form_post`` (OAuth 2.0 Form Post Response Mode). The authorization response, or error, is sent to the ``redirect_uri`` in an auto-submitted POST form, rendered with the new ``form_post`` template. Other ``response_mode`` values work as before, and discovery now lists ``response_modes_supported``. Thanks @geoff-va.
* Added: ``OIDC_RSA_KEYS_FUNCTION`` setting to load the server RSA keys from somewhere other than the ``RSAKey`` model, like a secret store. The same keys sign the tokens and are published in the JWKS endpoint. Defaults to the ``RSAKey`` model, so nothing changes. Thanks @namanshenoy.
* Added: ``OIDC_RESTRICT_SCOPES_TO_CLIENT`` setting to drop requested scopes that aren't in the client's ``scope`` field in the authorization code, implicit and hybrid flows (``openid`` is always kept). Off by default. The admin help text of ``Client.scope`` now says where it's checked (migration ``0033``, no database changes).
* Changed: Removed compatibility code for Python 2 and old Django versions (import fallbacks, ``__unicode__``, ``unicode_literals`` in migrations) and enabled Ruff's pyupgrade rules. No behavior changes. Thanks @akx.
* Added: CORS on the token endpoint, so browser apps (public clients with PKCE) can exchange the code from their own origin (OAuth 2.0 for Browser-Based Applications, section 6.3.3.4). Any origin is allowed, without credentials, and errors get the header too. Turn it off with ``OIDC_CORS_ENABLE``.

  **Upgrade note:** if a proxy already adds CORS headers to the token endpoint, remove that rule or set ``OIDC_CORS_ENABLE = False``, since browsers reject responses with two ``Access-Control-Allow-Origin`` headers. django-cors-headers replaces the header for the origins it allows, so it needs no change.
* Added: ``OIDC_CORS_ENABLE`` setting. Set it to ``False`` to stop the provider from adding CORS headers to the discovery, JWKS and userinfo endpoints, when a proxy or django-cors-headers manages CORS. On by default, so nothing changes. Thanks @etchegom.
* Added: ``scopes_supported`` and ``claims_supported`` in the discovery document, both RECOMMENDED by OpenID Connect Discovery 1.0. They include the standard scopes and claims, plus the scopes of your ``OIDC_EXTRA_SCOPE_CLAIMS`` class and the claims in its new ``claims_supported`` list. Thanks @geoff-va.
* Added: The authorize endpoint accepts authorization requests by POST, as OIDC Core 3.1.2.1 requires. A POST without the consent form fields (``csrfmiddlewaretoken``, ``allow`` or the new hidden ``oidc_consent_form`` input) is handled like a GET. The view is now CSRF exempt and checks the CSRF token itself on consent submissions, when ``CsrfViewMiddleware`` is enabled.

  **Upgrade note:** custom ``authorize.html`` templates must keep ``{% csrf_token %}`` and ``{{ hidden_inputs }}`` in the form.
* Fixed: Reusing an authorization code now revokes the tokens issued from it, as RFC 6749 section 4.1.2 and OIDC Core 3.1.3.2 recommend.

  **Upgrade note:** migration ``0032`` adds an indexed ``code_hash`` column to ``Token``. On large tables, creating the index can take a while. Tokens issued before the upgrade can't be revoked this way.
* Fixed: ``prompt=none`` with an ``id_token_hint`` for a different user than the logged-in one now returns ``login_required`` (OIDC Core 3.1.2.1). Hints that can't be verified are ignored.
* Fixed: Requests with ``request_uri`` now get a ``request_uri_not_supported`` error instead of the parameter being ignored, and discovery says ``request_uri_parameter_supported: false`` (OIDC Core 6.2).

  **Upgrade note:** clients sending ``request_uri`` will now get an error.
* Fixed: The ``offline_access`` scope is now ignored on implicit requests (no ``code`` in ``response_type``), and it's shown on the consent page (OIDC Core 11).
* Fixed: The token endpoint now checks that ``redirect_uri`` is identical to the one used in the authorization request, instead of accepting any of the client's registered URIs. A wrong ``redirect_uri`` now returns ``invalid_grant`` instead of ``invalid_client`` (RFC 6749 sections 4.1.3 and 5.2, OIDC Core 3.1.3.2).

  **Upgrade note:** migration ``0031`` adds a ``redirect_uri`` column to ``Code``. Codes issued before the upgrade keep the old check until they expire.
* Fixed: Hybrid flow ID Tokens from the authorization endpoint now include ``c_hash`` (REQUIRED for ``code id_token`` and ``code id_token token``), and those response types now require a ``nonce``, as they already did for the implicit flow (OIDC Core 3.3.2.1, 3.3.2.11).

  **Upgrade note:** hybrid ``code id_token`` and ``code id_token token`` requests without a ``nonce`` now get an ``invalid_request`` error. ``code token`` is unchanged.
* Added: Dynamic client registration (OpenID Connect Dynamic Client Registration 1.0, RFC 7591), so clients like MCP clients can register themselves. Enable it with ``OIDC_REGISTRATION_ENABLE`` and use ``OIDC_REGISTRATION_PROCESSING_HOOK`` to require an initial access token or adjust new clients. Off by default, and no database changes. Thanks @wayward710 and @jblemee.
* Fixed: Redirects to the client keep its ``redirect_uri`` exactly as registered. Error responses no longer add a second ``?`` when it has a query string, and ``state`` is now URL-encoded. Custom schemes like ``myapp:///callback`` keep their ``//`` and empty query values are kept, in authorize and end session redirects. Hybrid flow errors now use the fragment (OIDC Core 3.3.2.6) (#355).
* Added: JWT access tokens (RFC 9068) with ``OIDC_ACCESS_TOKEN_JWT``, so APIs can verify access tokens without calling the provider. Also new: ``OIDC_ACCESS_TOKEN_JWT_AUDIENCE`` and ``OIDC_ACCESS_TOKEN_JWT_PROCESSING_HOOK``. Off by default, and no database changes (#299).
* Fixed: CORS preflight (``OPTIONS``) requests to the userinfo endpoint no longer get a 401, so browser apps can send the access token in the ``Authorization`` header. ``protected_resource_view`` has a new ``unprotected_methods`` argument for this. Thanks @zvyn.
* Added: The access token can be sent in a form-encoded POST body to the userinfo endpoint and ``protected_resource_view`` views (RFC 6750, section 2.2) (#243).
* Fixed: ``WWW-Authenticate`` headers on token errors now start with the ``Bearer`` scheme, as RFC 6750 section 3 requires.
* Fixed: The end session endpoint now verifies ``id_token_hint``: its signature, its issuer, and that it belongs to the logged-in user. Before, any JWT with a known ``client_id`` as ``aud`` logged the user out without the confirmation prompt. Invalid hints now show the prompt; expired ones are still accepted (RP-Initiated Logout 1.0, section 2).
* Added: Document how to revoke tokens on logout with ``OIDC_AFTER_END_SESSION_HOOK`` (#298).
* Fixed: Token introspection now describes the access token itself. ``exp`` is the access token's expiry (it was the ID Token's, so tokens showed as expired while still active). Tokens without an ID Token (OAuth2 requests, ``client_credentials``) now include ``sub`` (when they have a user), ``exp``, ``iss`` and ``aud``. ``token_type`` is always included. With ``OIDC_INTROSPECTION_VALIDATE_AUDIENCE_SCOPE``, tokens without an ID Token are checked against their ``client_id`` instead of always being rejected (#324).
* Added: Document how to revoke a client's access to a user's account, since deleting a ``UserConsent`` doesn't remove its tokens (#326).
* Fixed: ``prompt=none`` with an expired ``max_age`` now returns ``login_required`` instead of logging the user out and showing the login page (#316).
* Fixed: Posting the consent form with an invalid ``client_id`` or ``redirect_uri`` renders the error page instead of failing with a 500, and posting it after the session ended sends the user to log in again.
* Fixed: The authorize endpoint now checks the client's allowed response types on OAuth2 requests too (without the ``openid`` scope). Before, any client could get a code or an implicit ``token`` through them. A response type the client isn't configured for now returns ``unauthorized_client`` instead of ``invalid_request``, and errors say what's wrong (#368).

  **Upgrade note:** OAuth2 clients requesting a response type their client isn't configured for will now get an error. ``response_type=token`` was only possible this way, so it's now a response type you can enable per client (migration ``0030``).
* Fixed: ID Tokens from the password grant no longer contain a bogus ``nonce`` claim (the literal string ``"self.code.nonce"``).
* Changed: Client secrets are now stored hashed (SHA-256) and checked in constant time. New secrets are generated with ``secrets.token_urlsafe`` and the admin shows them once. HS256 clients keep a plain secret, since it signs their ID Tokens. Thanks @kellielutze.

  **Upgrade note:** nothing breaks: existing plain secrets keep working. Run ``python manage.py hashclientsecrets`` to hash them; it's one-way, so the admin won't show those secrets anymore. Clients created in code should use ``client.set_secret(raw)``.
* Added: Support for Django 6.0 and 6.1, and Python 3.14.
* Added: ``OIDC_REFRESH_TOKEN_EXPIRE`` setting to expire refresh tokens after a period without use (#230).
* Added: ``cleartokens`` management command to delete expired codes and tokens (#60).
* Added: Indexes on ``Code.expires_at``, ``Token.expires_at`` and ``Token(user, expires_at)`` (#370). On large tables, creating them during migration ``0029`` can take a while.
* Added: ``authorization_granted`` and ``token_issued`` signals, and ``INFO`` logs for successful authorizations and issued tokens (#450).
* Fixed: Debug logs no longer include client secrets, authorization codes, access tokens or refresh tokens.
* Changed: All models now use ``BigAutoField`` primary keys, set on ``OIDCProviderConfig`` so they no longer depend on the project's ``DEFAULT_AUTO_FIELD``. This removes the pending migrations and ``models.W042`` warnings seen with ``BigAutoField`` projects (the default since Django 6.0) (#452).

  **Upgrade note:** migration ``0028`` changes every ``id`` column, and the ``client_id`` / ``responsetype_id`` columns that reference them, from ``int`` to ``bigint``. On PostgreSQL and MySQL this rewrites the tables and locks them while it runs. ``oidc_provider_token`` and ``oidc_provider_code`` can be large, so consider deleting expired rows first, check the SQL with ``python manage.py sqlmigrate oidc_provider 0028``, and run it in a maintenance window. The migration is reversible.
* Added: Document the ``Client.scope`` field in the relying party docs (#460).
* Changed: Example project updated to Python 3.13 and Django 5.2 (POST logout, Bootstrap 5, current settings).
* Removed: Support for Python 3.8 and 3.9 (both end-of-life). ``python_requires`` is now ``>=3.10``.
* Fixed: Test suite no longer depends on ``six``.
* Fixed: ``require_consent`` disabled now skips consent for public clients using ``code`` response types too. Reused consent still does not apply to them (#459).
* Fixed: Refreshed ID Tokens keep the ``auth_time`` of the original authentication instead of the user's latest login. Token responses for non-OpenID grants no longer include an empty ``id_token`` (#378).
* Fixed: Token endpoint transaction now uses the database selected by ``DATABASE_ROUTERS`` instead of always ``default`` (#465).

0.9.0
=====

*2025-09-23*

* Changed: Use PyJWT+cryptography instead of jwkest+Cryptodrome.
* Added: Translation to Russian.
* Changed: Ruff as a fast Python linter and code formatter.
* Fixed: client_id sanitization to prevent database errors.

0.8.4
=====

*2025-05-24*

* Added: test package against Python 3.12 and 3.13.
* Added: test package against Django 5.
* Added: support of max_age parameter on authorization request.
* Added: Passing Request Parameters as JWTs now returning request_not_supported error.
* Added: Simplified chinese translation.
* Changed: ID Token JSON encoder improved using DjangoJSONEncoder.
* Changed: Use unittest.mock in tests. Remove mock library.

0.8.3
=====

*2024-12-06*

* Changed: Improved "OpenID Connect RP-Initiated Logout" implementation.
* Fixed: Fix ID Tokens not including standard claims when using extra scope claims.
* Fixed: RSA server keys random ordering.
* Fixed: Example app working with Django 4.

0.8.2
=====

*2023-12-15*

* Added: Discovery endpoint response caching. Introducing OIDC_DISCOVERY_CACHE_ENABLE.
* Fixed: ResponseType data migration.
* Fixed: correctly verify PKCE secret in token endpoint.

0.8.1
=====

*2023-10-22*

* Changed: create_token and create_code are now methods on base classes to enable customization.
* Changed: extract "is consent skip allowed" decision from the view to the endpoint.
* Fixed: race condition in authorization code, parallel requests may reuse same token.

0.8.0
=====

*2023-05-05*

* Changed: now supporting latest versions of Django.
* Changed: drop support for Python 2 and Django lower than 3.2.
* Added: scope on token and introspection endpoints.
* Changed: Use static instead of deprecated staticfiles template tag.
* Fixed: example in docs for translatable scopes (ugettext).

0.7.0
=====

*2018-10-17*

* Added: support multiple response types per client.
* Added: make version available in code.
* Added: token introspection docs.
* Changed: drop support for Django versions lower than 1.11.
* Changed: create RSA key command. Increment key size to 2048.
* Fixed: OIDC_IDTOKEN_INCLUDE_CLAIMS used with custom claims setting.
* Fixed: bug in prompt parameter (with space-separated values).

0.6.2
=====

*2018-08-03*

* Added: support introspection on client credentials tokens.
* Changed: accept lowercase "bearer" in Authorization header.
* Fixed: ScopeClaims class.
* Fixed: code is not zip safe.

0.6.1
=====

*2018-07-10*

* Added: token instrospection endpoint support (RFC7662).
* Added: request in password grant authenticate call.
* Changed: dropping support for Django versions before 1.8.
* Changed: pass token and request to OIDC_IDTOKEN_PROCESSING_HOOK.
* Fixed: CORS OPTIONS request blocked on userinfo request.
* Fixed: settings to support falsy valued overrides.
* Fixed: token introspection "aud" and "client_id" response.
* Fixed: Token Model str() crashes when using client credentials grant.

0.6.0
=====

*2018-04-13*

* Added: OAuth2 grant_type client_credentials support.
* Added: pep8 compliance and checker.
* Added: Setting OIDC_IDTOKEN_INCLUDE_CLAIMS supporting claims inside id_token.
* Changed: Test suit now uses pytest.
* Fixed: Infinite callback loop in the check-session iframe.

0.5.3
=====

*2018-03-09*

* Fixed: Update project to support Django 2.0

0.5.2
=====

*2017-08-22*

* Fixed: infinite login loop if "prompt=login" (#198)
* Fixed: Django 2.0 deprecation warnings (#185)

0.5.1
=====

*2017-07-11*

* Changed: Documentation template changed to Read The Docs.
* Fixed: install_requires has not longer pinned versions.
* Fixed: Removed infinity loop during authorization stage when prompt=login has been send.
* Fixed: Changed prompt handling as set of options instead of regular string.
* Fixed: Redirect URI must match exactly with given in query parameter.
* Fixed: Stored user consent are useful for public clients too.
* Fixed: documentation for custom scopes handling.
* Fixed: Scopes during refresh and code exchange are being taken from authorization request and not from query parameters.

0.5.0
=====

*2017-05-18*

* Added: signals when user accept/decline the authorization page.
* Added: OIDC_AFTER_END_SESSION_HOOK setting for additional business logic.
* Added: feature granttype password.
* Added: require_consent and reuse_consent are added to Client model.
* Changed: OIDC_SKIP_CONSENT_ALWAYS and OIDC_SKIP_CONSENT_ENABLE are removed from settings.
* Fixed: timestamps with unixtime (instead of django timezone).
* Fixed: field refresh_token cannot be primary key if null.
* Fixed: create_uri_exceptions are now being logged at Exception level not DEBUG.

0.4.4
=====

*2016-11-29*

* Fixed: Bug in Session Management middleware when using Python 3.
* Fixed: Translations handling.

0.4.3
=====

*2016-11-02*

* Added: Session Management 1.0 support.
* Added: post_logout_redirect_uris into admin.
* Changed: Package url names.
* Changed: Rename /logout/ url to /end-session/.
* Fixed: bug when trying authorize with response_type id_token without openid scope.

0.4.2
=====

*2016-10-13*

* Added: support for client redirect URIs with query strings.
* Fixed: bug when generating secret_key value using admin.
* Changed: client is available to OIDC_EXTRA_SCOPE_CLAIMS implementations via self.client.
* Changed: the constructor signature for ScopeClaims has changed, it now is called with the Token as its single argument.

0.4.1
=====

*2016-10-03*

* Changed: update pyjwkest to version 1.3.0.
* Changed: use Cryptodome instead of Crypto lib.

0.4.0
=====

*2016-09-12*

* Added: support for Hybrid Flow.
* Added: new attributes for Clients: Website url, logo, contact email, terms url.
* Added: polish translations.
* Added: examples section in documentation.
* Fixed: CORS in discovery and userinfo endpoint.
* Fixed: client type public bug when created using the admin.
* Fixed: missing OIDC_TOKEN_EXPIRE setting on implicit flow.

0.3.7
=====

*2016-08-31*

* Added: support for Django 1.10.
* Added: initial translation files (ES, FR).
* Added: support for at_hash parameter.
* Fixed: empty address dict in userinfo response.

0.3.6
=====

*2016-07-07*

* Changed: OIDC_USERINFO setting.

0.3.5
=====

*2016-06-21*

* Added: field date_given in UserConsent model.
* Added: verbose names to all model fields.
* Added: customize scopes names and descriptions on authorize template.
* Changed: OIDC_EXTRA_SCOPE_CLAIMS setting.

0.3.4
=====

*2016-06-10*

* Changed: Make SITE_URL setting optional.
* Fixed: Missing migration.

0.3.3
=====

*2016-05-03*

* Fixed: Important bug with PKCE and form submit in Auth Request.

0.3.2
=====

*2016-04-26*

* Added: choose type of client on creation.
* Added: implement Proof Key for Code Exchange by OAuth Public Clients.
* Added: support for prompt parameter.
* Added: support for different client JWT tokens algorithm.
* Fixed: not auto-approve requests for non-confidential clients (publics).

0.3.1
=====

*2016-03-09*

* Fixed: response_type was not being validated (OpenID request).

0.3.0
=====

*2016-02-23*

* Added: support OAuth2 requests.
* Added: decorator for protecting views with OAuth2.
* Added: setting OIDC_IDTOKEN_PROCESSING_HOOK.

0.2.5
=====

*2016-02-03*

* Added: Setting OIDC_SKIP_CONSENT_ALWAYS.
* Changed: Removing OIDC_RSA_KEY_FOLDER setting. Moving RSA Keys to the database.
* Changed: Update pyjwkest to version 1.1.0.
* Fixed: Nonce parameter missing on the decide form.
* Fixed: Set Allow-Origin header to jwks endpoint.

0.2.4
=====

*2016-01-20*

* Added: Auto-generation of client ID and SECRET using the admin.
* Added: Validate nonce parameter when using Implicit Flow.
* Fixed: generating RSA key by ignoring value of OIDC_RSA_KEY_FOLDER.
* Fixed: make OIDC_AFTER_USERLOGIN_HOOK and OIDC_IDTOKEN_SUB_GENERATOR to be lazy imported by the location of the function.
* Fixed: problem with a function that generate urls for the /.well-known/openid-configuration/ endpoint.

0.2.3
=====

*2016-01-06*

* Added: Make user and client unique on UserConsent model.
* Added: Support for URL's without end slash.
* Changed: Upgrade pyjwkest to version 1.0.8.
* Fixed: String format error in models.
* Fixed: Redirect to non http urls fail (for Mobile Apps).

0.2.1
=====

*2015-10-21*

* Added: refresh token flow.
* Changed: upgrade pyjwkest to version >= 1.0.6.
* Fixed: Unicode error in Client model.
* Fixed: Bug in creatersakey command (when using Python 3).
* Fixed: Bug when updating pyjwkest version.

0.2.0
=====

*2015-09-25*

* Changed: UserInfo model was removed. Now you can add your own model using OIDC_USERINFO setting.
* Fixed: ID token does NOT contain kid.

0.1.2
=====

*2015-08-04*

* Added: add token_endpoint_auth_methods_supported to discovery.
* Fixed: missing commands folder in setup file.

0.1.1
=====

*2015-07-31*

* Added: sending access_token as query string parameter in UserInfo Endpoint.
* Added: support HTTP Basic client authentication.
* Changed: use models setting instead of User.
* Fixed: in python 2: "aud" and "nonce" parameters didn't appear in id_token.

0.1.0
=====

*2015-07-17*

* Added: now id tokens are signed/encrypted with RS256.
* Added: command for easily generate random RSA key.
* Added: jwks uri to discovery endpoint.
* Added: id_token_signing_alg_values_supported to discovery endpoint.
* Fixed: nonce support for both Code and Implicit flow.

0.0.7
=====

*2015-07-06*

****

* Added: support for Python 3.
* Added: way of remember user consent and skipt it (OIDC_SKIP_CONSENT_ENABLE).
* Added: setting OIDC_SKIP_CONSENT_EXPIRE.
* Changed: now OIDC_EXTRA_SCOPE_CLAIMS must be a string, to be lazy imported.

0.0.6
=====

*2015-06-16*

* Added: better naming for models in the admin.
* Changed: now tests run without the need of a project configured.
* Fixed: error when returning address_formatted claim.

0.0.5
=====

*2015-05-09*

* Added: support for Django 1.8.
* Fixed: validation of scope in UserInfo endpoint.

0.0.4
=====

*2015-04-22*

* Added: initial migrations.
* Fixed: important bug with id_token when using implicit flow.
* Fixed: validate Code expiration in Auth Code Flow.
* Fixed: validate Access Token expiration in UserInfo endpoint.

0.0.3
=====

*2015-04-15*

* Added: normalize gender field in UserInfo.
* Changed: make address_formatted a property inside UserInfo.
* Fixed: important bug in claims response.

0.0.2
=====

*2015-03-26*

* Added: setting OIDC_AFTER_USERLOGIN_HOOK.
* Fixed: tests failing because an incorrect tag in one template.

0.0.1
=====

*2015-03-13*

* Added: provider Configuration Information endpoint.
* Added: setting OIDC_IDTOKEN_SUB_GENERATOR.
* Changed: now use setup in OIDC_EXTRA_SCOPE_CLAIMS setting.

0.0.0
=====

*2015-02-26*

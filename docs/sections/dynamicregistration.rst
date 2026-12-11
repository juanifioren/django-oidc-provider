.. _dynamicregistration:

Dynamic Client Registration
###########################

Clients can register themselves by posting their metadata to the registration endpoint, instead of an admin creating them. This follows `OpenID Connect Dynamic Client Registration 1.0 <https://openid.net/specs/openid-connect-registration-1_0.html>`_ and `OAuth 2.0 Dynamic Client Registration (RFC 7591) <https://datatracker.ietf.org/doc/html/rfc7591>`_, which is also what MCP clients use to register with an authorization server.

It's off by default. Enable it in your settings::

    OIDC_REGISTRATION_ENABLE = True

This adds the ``/register`` endpoint and advertises it as ``registration_endpoint`` in the discovery document.

.. warning::
    With only this setting, **anyone** can register a client. Registered clients always ask users for consent and can't use scopes set on the client (see below), but you should still protect the endpoint: require an initial access token with ``OIDC_REGISTRATION_PROCESSING_HOOK`` (see the example below), rate limit it, or both.

Registering a client
====================

Send a ``POST`` with a JSON body::

    POST /openid/register HTTP/1.1
    Content-Type: application/json

    {
        "client_name": "My App",
        "redirect_uris": ["https://app.example.com/callback"],
        "post_logout_redirect_uris": ["https://app.example.com/logged-out"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_basic"
    }

The response is ``201 Created`` with the new client::

    {
        "client_id": "482913",
        "client_secret": "dGhpcyBpcyBub3QgYSByZWFsIHNlY3JldA...",
        "client_secret_expires_at": 0,
        "client_id_issued_at": 1765360000,
        "client_name": "My App",
        "redirect_uris": ["https://app.example.com/callback"],
        "post_logout_redirect_uris": ["https://app.example.com/logged-out"],
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
        "application_type": "web",
        "token_endpoint_auth_method": "client_secret_basic",
        "id_token_signed_response_alg": "RS256"
    }

The ``client_secret`` is only returned here: it's stored hashed (except for ``HS256`` clients, which need it to sign ID Tokens), so the client must keep it.

Supported metadata
==================

* ``redirect_uris``: REQUIRED. Absolute URIs, without a fragment.
* ``application_type``: ``web`` (default) or ``native``.

  * ``web`` clients must use ``http`` or ``https`` redirect URIs. If they use an implicit or hybrid response type, they must be ``https`` and not ``localhost``.
  * ``native`` clients can use custom schemes (``com.example.app:/callback``), ``http`` only with ``localhost``, ``127.0.0.1`` or ``[::1]``, or ``https``.

* ``token_endpoint_auth_method``: ``client_secret_basic`` (default) or ``client_secret_post`` create a confidential client with a secret. ``none`` creates a public client without one, which should use PKCE.
* ``response_types``: default ``["code"]``. Any of the response types in :ref:`relyingparties`.
* ``id_token_signed_response_alg``: ``RS256`` (default) or ``HS256``. ``HS256`` needs a secret, so it can't be used with ``none``.
* ``client_name``, ``client_uri``, ``tos_uri``: saved as the client's name, website URL and terms URL.
* ``contacts``: the first one is saved as the client's contact email.
* ``post_logout_redirect_uris``: see :ref:`sessionmanagement`.
* ``frontchannel_logout_uri``, ``frontchannel_logout_session_required``, ``backchannel_logout_uri``, ``backchannel_logout_session_required``: see Front-Channel and Back-Channel Logout in :ref:`sessionmanagement`. They're returned in the response when set.

Metadata the provider can't honor, like ``jwks``, ``jwks_uri``, ``request_uris``, encryption algorithms, ``private_key_jwt`` or a ``pairwise`` ``subject_type``, is rejected with ``invalid_client_metadata``, so the client doesn't expect a behavior it won't get. Other informational metadata (``logo_uri``, ``policy_uri``, ``software_id``...) is ignored.

Errors use the format of RFC 7591, section 3.2.2, with status 400::

    {
        "error": "invalid_redirect_uri",
        "error_description": "redirect_uris must be a non-empty list."
    }

What a registered client can't choose
=====================================

* ``require_consent`` is always ``True``: nobody has vetted the client, so users always approve it.
* The client's ``scope`` field is never set from the request (a ``scope`` in the metadata is ignored). It's what allows the ``client_credentials`` grant and token introspection, so it's left empty. Clients can still request any scope in the authorization request, as usual.

Use the processing hook if you want to change these for some clients.

Processing hook
===============

``OIDC_REGISTRATION_PROCESSING_HOOK`` is called with each new client just before it's saved. Use it to reject the registration by raising ``ClientRegistrationError``, or to change the client (set its ``owner``, ``scope``, ``require_consent``...).

It receives:

* ``client``: the unsaved ``Client``.
* ``metadata``: the JSON metadata sent by the client.
* ``request``: the Django request.

Example: only allow registrations with an initial access token (RFC 7591, section 3)::

    # myproject/oidc_provider_settings.py
    from django.conf import settings

    from oidc_provider.lib.errors import ClientRegistrationError


    def registration_hook(client, metadata, request, **kwargs):
        expected = "Bearer " + settings.OIDC_REGISTRATION_TOKEN
        if request.META.get("HTTP_AUTHORIZATION") != expected:
            raise ClientRegistrationError(
                "invalid_token", "A valid initial access token is required.", status=401
            )
        return client

And in your settings::

    OIDC_REGISTRATION_PROCESSING_HOOK = "myproject.oidc_provider_settings.registration_hook"

Use ``hmac.compare_digest`` to compare tokens in constant time in production.

Not supported yet
=================

* Reading, updating or deleting a registered client (`RFC 7592 <https://datatracker.ietf.org/doc/html/rfc7592>`_). Manage registered clients in the admin.
* Software statements, which are ignored.

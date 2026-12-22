.. _relyingparties:

Relying Parties
###############

Relying Parties (RP) creation is up to you. This is because is out of the scope in the core implementation of OIDC.
So, there are different ways to create your Clients (RP). By displaying a HTML form or maybe if you have internal trusted Clients you can create them programatically.
Out of the box, django-oidc-provider enables you to create them by hand in the django admin.

OAuth defines two client types, based on their ability to maintain the confidentiality of their client credentials:

* ``confidential``: Clients capable of maintaining the confidentiality of their credentials (e.g., client implemented on a secure server with restricted access to the client credentials).
* ``public``: Clients incapable of maintaining the confidentiality of their credentials (e.g., clients executing on the device used by the resource owner, such as an installed native application or a web browser-based application), and incapable of secure client authentication via any other means.

Properties
==========

* ``name``: Human-readable name for your client.
* ``client_type``: Values are ``confidential`` and ``public``.
* ``client_id``: Client unique identifier.
* ``client_secret``: Client secret for confidential applications. Stored hashed, see :ref:`client_secrets`.
* ``response_types``: The flows and associated ``response_type`` values that can be used by the client. Requests with any other ``response_type`` get an ``unauthorized_client`` error, with or without the ``openid`` scope. ``token`` (OAuth2 Implicit Flow) is only for legacy OAuth2 clients; `RFC 9700 <https://www.rfc-editor.org/rfc/rfc9700#section-2.1.2>`_ recommends the code flow instead.

  Authentication requests (with the ``openid`` scope) need a ``nonce`` when the response includes an ID Token from the authorization endpoint: the implicit flow, ``code id_token`` and ``code id_token token``. Hybrid ID Tokens include ``c_hash`` (and ``at_hash`` when an access token is returned) so the client can check the code wasn't swapped.
* ``jwt_alg``: Clients can choose which algorithm will be used to sign id_tokens. Values are ``HS256`` and ``RS256``.
* ``date_created``: Date automatically added when created.
* ``redirect_uris``: List of redirect URIs.
* ``scope``: List of scopes the client is allowed to use. It is only checked in these cases (see :ref:`oauth2` and :ref:`tokenintrospection`):

  * ``client_credentials`` and ``password`` grants: requested scopes must be in this list, otherwise ``invalid_scope`` is returned. If no ``scope`` is requested, the token gets all of them. ``client_credentials`` requires it to be non-empty, and a confidential client.
  * Token introspection: it must include ``token_introspection``, and also the token audience when ``OIDC_INTROSPECTION_VALIDATE_AUDIENCE_SCOPE`` is enabled.

  By default it is **not** checked in the authorization code, implicit or hybrid flows, where the scopes come from the request and the user's consent. Enable ``OIDC_RESTRICT_SCOPES_TO_CLIENT`` to also drop requested scopes that aren't in this list there.
* ``require_consent``: If disabled, the Server will never ask the user for consent (unless the request uses ``prompt=consent``). This applies to public clients too. Public clients cannot authenticate, so disabling consent for one means any app that can use its ``client_id`` and a registered redirect URI gets authorized without the user being asked (see `RFC 6749 section 10.2 <https://www.rfc-editor.org/rfc/rfc6749#section-10.2>`_). Only disable it for public clients you trust, ideally with ``https`` redirect URIs.
* ``frontchannel_logout_uri`` and ``frontchannel_logout_session_required``: see Front-Channel Logout in :ref:`sessionmanagement`.
* ``backchannel_logout_uri`` and ``backchannel_logout_session_required``: see Back-Channel Logout in :ref:`sessionmanagement`.
* ``reuse_consent``: If enabled, the Server will save the user consent given to a specific client, so that user won't be prompted for the same authorization multiple times. For public clients this only applies to the implicit flow (``id_token``, ``id_token token``), because a public client using ``code`` can't prove it is the client the user approved before (`RFC 8252 section 8.6 <https://www.rfc-editor.org/rfc/rfc8252#section-8.6>`_).

Optional information:

* ``website_url``: Website URL of your client.
* ``terms_url``: External reference to the privacy policy of the client.
* ``contact_email``: Contact email.
* ``logo``: Logo image.

Using the admin
===============

We suggest you to use Django admin to easily manage your clients:

.. image:: ../images/client_creation.png
    :align: center

When you create a confidential client, the admin shows its secret once. Copy it then: only a hash is stored, so it can't be seen again.

For re-generating ``client_secret``, when you are in the Client editing view, select "Client type" to be ``public``. Then after saving, select back to be ``confidential`` and save again. The new secret is shown once, like on creation.

Custom view
===========

If for some reason you need to create your own view to manage them, you can grab the form class that the admin makes use of. Located in ``oidc_provider.admin.ClientForm``.

Some built-in logic that comes with it:

* Automatic ``client_id`` and ``client_secret`` generation. The plain secret is in ``form.new_secret`` after validation, so your view can show it once.
* Empty ``client_secret`` when ``client_type`` is equal to ``public``.

Programmatically
================

You can create a Client programmatically with Django shell ``python manage.py shell``::

    >>> from oidc_provider.models import Client, ResponseType
    >>> c = Client(name='Some Client', client_id='123', redirect_uris=['http://example.com/'])
    >>> c.set_secret('456')
    >>> c.save()
    >>> c.response_types.add(ResponseType.objects.get(value='code'))

.. _client_secrets:

Client secrets
==============

Client secrets are stored as a SHA-256 hash, so a leaked database doesn't leak them. Use ``client.set_secret(raw)`` to store one and ``client.check_secret(raw)`` to check one.

A fast hash is enough here, unlike passwords: generated secrets are long and random, so they can't be guessed, and a slow hasher would add its cost to every token request.

**HS256 clients keep a plain secret**, because HS256 signs ID Tokens with the client secret itself (`OIDC Core §10.1 <https://openid.net/specs/openid-connect-core-1_0.html#Signing>`_). Prefer ``RS256`` when you can. A client with a hashed secret can't switch to HS256 until you generate a new secret.

Secrets stored before this change are plain text. They keep working, and the relying parties don't have to change anything. To hash them, run::

    $ python manage.py hashclientsecrets --dry-run
    $ python manage.py hashclientsecrets

This is one-way: you won't be able to read those secrets anymore, so make sure every relying party has its secret first. HS256 clients are skipped.

`Read more about client creation in the OAuth2 spec <http://tools.ietf.org/html/rfc6749#section-2>`_

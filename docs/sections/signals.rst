.. _signals:

Signals
#######

Use signals in your application to get notified when some actions occur.

For example::

    from django.dispatch import receiver

    from oidc_provider.signals import user_decline_consent


    @receiver(user_decline_consent)
    def my_callback(sender, **kwargs):
        print(kwargs)
        print('Ups! Some user has declined the consent.')

user_accept_consent
===================

Sent when a user accept the authorization page for some client.

user_decline_consent
====================

Sent when a user decline the authorization page for some client.

authorization_granted
=====================

Sent when the authorization endpoint redirects the user back to the client with a successful response, both after the user accepts the consent page and when consent is skipped (``require_consent`` disabled or reused consent).

Arguments: ``request``, ``user``, ``client``, ``scope`` (list) and ``response_type``.

token_issued
============

Sent when the token endpoint issues a token, for every grant type.

Arguments: ``request``, ``user`` (``None`` for ``client_credentials``), ``client``, ``scope`` (list) and ``grant_type``.

Logging
=======

The same two events are also logged at ``INFO`` level by the ``oidc_provider.views`` logger, with the user id, client id, scope and response or grant type. Tokens, codes and secrets are never logged. Enable it in your ``LOGGING`` settings::

    LOGGING = {
        "version": 1,
        "handlers": {"console": {"class": "logging.StreamHandler"}},
        "loggers": {"oidc_provider": {"handlers": ["console"], "level": "INFO"}},
    }

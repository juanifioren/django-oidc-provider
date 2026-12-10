.. _logging:

Logging
#######

The package logs through standard Python loggers under the ``oidc_provider`` namespace:

* ``INFO``: successful authorizations and issued tokens, with the user id, client id, scope and response or grant type.
* ``DEBUG``: why a request was rejected (unknown client, invalid redirect URI, expired code, etc.).

Tokens, codes and client secrets are never logged.

Nothing is shown unless you configure it in your ``LOGGING`` settings, for example::

    LOGGING = {
        "version": 1,
        "handlers": {"console": {"class": "logging.StreamHandler"}},
        "loggers": {"oidc_provider": {"handlers": ["console"], "level": "INFO"}},
    }

To react to these events in code, use :ref:`signals` instead.

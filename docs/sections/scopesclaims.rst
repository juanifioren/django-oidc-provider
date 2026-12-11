.. _scopesclaims:

Scopes and Claims
#################

This subset of OpenID Connect defines a set of standard Claims. They are returned in the UserInfo Response.

The package comes with a setting called ``OIDC_USERINFO``, basically it refers to a function that will be called with ``claims`` (dict) and ``user`` (user instance). It returns the ``claims`` dict with all the claims populated.

List of all the ``claims`` keys grouped by scopes:

+--------------------+----------------+-----------------------+------------------------+
| profile            | email          | phone                 | address                |
+====================+================+=======================+========================+
| name               | email          | phone_number          | formatted              |
+--------------------+----------------+-----------------------+------------------------+
| given_name         | email_verified | phone_number_verified | street_address         |
+--------------------+----------------+-----------------------+------------------------+
| family_name        |                |                       | locality               |
+--------------------+----------------+-----------------------+------------------------+
| middle_name        |                |                       | region                 |
+--------------------+----------------+-----------------------+------------------------+
| nickname           |                |                       | postal_code            |
+--------------------+----------------+-----------------------+------------------------+
| preferred_username |                |                       | country                |
+--------------------+----------------+-----------------------+------------------------+
| profile            |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| picture            |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| website            |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| gender             |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| birthdate          |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| zoneinfo           |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| locale             |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+
| updated_at         |                |                       |                        |
+--------------------+----------------+-----------------------+------------------------+

How to populate standard claims
===============================

Somewhere in your Django ``settings.py``::

    OIDC_USERINFO = 'myproject.oidc_provider_settings.userinfo'


Then inside your ``oidc_provider_settings.py`` file create the function for the ``OIDC_USERINFO`` setting::

    def userinfo(claims, user):
        # Populate claims dict.
        claims['name'] = '{0} {1}'.format(user.first_name, user.last_name)
        claims['given_name'] = user.first_name
        claims['family_name'] = user.last_name
        claims['email'] = user.email
        claims['address']['street_address'] = '...'

        return claims

Now test an Authorization Request using these scopes ``openid profile email`` and see how user attributes are returned.

.. note::
    Please **DO NOT** add extra keys or delete the existing ones in the ``claims`` dict. If you want to add extra claims to some scopes you can use the ``OIDC_EXTRA_SCOPE_CLAIMS`` setting.

How to add custom scopes and claims
===================================

The ``OIDC_EXTRA_SCOPE_CLAIMS`` setting is used to add extra scopes specific for your app. Is just a class that inherit from ``oidc_provider.lib.claims.ScopeClaims``. You can create or modify scopes by adding this methods into it:

* ``info_scopename`` class property for setting the verbose name and description.
* ``scope_scopename`` method for returning some information related.

Let's say that you want add your custom ``foo`` scope for your OAuth2/OpenID provider. So when a client (RP) makes an Authorization Request containing ``foo`` in the list of scopes, it will be listed in the consent page (``templates/oidc_provider/authorize.html``) and then some specific claims like ``bar`` will be returned from the ``/userinfo`` response.

Somewhere in your Django ``settings.py``::

    OIDC_EXTRA_SCOPE_CLAIMS = 'yourproject.oidc_provider_settings.CustomScopeClaims'

Inside your oidc_provider_settings.py file add the following class::

    from django.utils.translation import gettext_lazy as _
    from oidc_provider.lib.claims import ScopeClaims

    class CustomScopeClaims(ScopeClaims):

        # Claims returned by your scope_ methods, listed in discovery.
        claims_supported = ['bar']

        info_foo = (
            _(u'Foo'),
            _(u'Some description for the scope.'),
        )

        def scope_foo(self):
            # self.user - Django user instance.
            # self.userinfo - Dict returned by OIDC_USERINFO function.
            # self.scopes - List of scopes requested.
            # self.client - Client requesting this claims.
            dic = {
                'bar': 'Something dynamic here',
            }

            return dic

        # If you want to change the description of the profile scope, you can redefine it.
        info_profile = (
            _(u'Profile'),
            _(u'Another description.'),
        )

.. note::
    If a field is empty or ``None`` inside the dictionary you return on the ``scope_scopename`` method, it will be cleaned from the response.

.. note::
    ``OIDC_USERINFO`` only fills the standard claims listed above, and the standard scopes are always returned, so you don't need to redefine ``scope_profile``. Other keys you add to that dict are not returned: put custom claims in a ``scope_`` method like ``scope_foo``.

Scopes and claims in discovery
==============================

The discovery document lists your scopes in ``scopes_supported`` and your claims in ``claims_supported`` (`spec <https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata>`_). You don't have to configure anything for the standard ones.

* ``scopes_supported`` has ``openid``, the standard scopes, and every scope with a ``scope_`` method or an ``info_`` property in your ``OIDC_EXTRA_SCOPE_CLAIMS`` class.
* ``claims_supported`` has the ID Token claims (``sub``, ``iss``, ``aud``, ...), the standard claims, and the ``claims_supported`` list of your ``OIDC_EXTRA_SCOPE_CLAIMS`` class. Custom claims are built per user, so they can't be found automatically: list them there, as in the example above. Claims added with ``OIDC_IDTOKEN_PROCESSING_HOOK`` can go there too.

Include claims in the ID Token
==============================

The draft specifies that ID Tokens MAY include additional claims. You can add claims to the ID Token using ``OIDC_IDTOKEN_INCLUDE_CLAIMS``. Note that the claims will be filtered based on the token's scope.

.. note::
    Any extra claims defined with ``OIDC_EXTRA_SCOPE_CLAIMS`` will also be included. 
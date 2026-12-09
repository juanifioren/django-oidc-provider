.. _installation:

Installation
############

Requirements
============

* Python: ``3.10`` ``3.11`` ``3.12`` ``3.13`` ``3.14``
* Django: ``3.2`` ``4.2`` ``5.2`` ``6.0`` ``6.1``

Quick Installation
==================

If you want to get started fast see our `/example <https://github.com/juanifioren/django-oidc-provider/tree/master/example>`_ folder in your local installation.

Install the package using pip::

    $ pip install django-oidc-provider

Add it to your apps in your project's django settings::

    INSTALLED_APPS = [
        # ...
        'oidc_provider',
        # ...
    ]

Include our urls to your project's ``urls.py``::

    urlpatterns = [
        # ...
        path('openid/', include('oidc_provider.urls', namespace='oidc_provider')),
        # ...
    ]

Run the migrations and generate a server RSA key::

    $ python manage.py migrate
    $ python manage.py creatersakey

Add this required variable to your project's django settings::

    LOGIN_URL = '/accounts/login/'

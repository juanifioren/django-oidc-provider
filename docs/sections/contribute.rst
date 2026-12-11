.. _contribute:

Contribute
##########

We love contributions, so please feel free to fix bugs, improve things, provide documentation. These are the steps:

* Create an issue and explain your feature/bugfix.
* Wait for comments from collaborators.
* Fork the project and create a new branch from ``develop``.
* Make your feature addition or bug fix.
* Add tests and documentation if needed.
* Add an entry under ``Unreleased`` in ``docs/sections/changelog.rst``.
* Create a pull request for the issue to the ``develop`` branch.
* Wait for reviews from collaborators.

To try your changes with a real provider, use the example project in the ``example/`` folder. Its ``README.md`` explains how to run it.

Running Tests
=============

Use `tox <https://pypi.org/project/tox/>`_ to run the tests in each of the environments::

    # Run all tests.
    $ tox

    # Run all tests in parallel (faster).
    $ tox -p auto

    # Run with Python 3.11 and Django 4.2.
    $ tox -e py311-django42

    # Run a single test method (the path is relative to the oidc_provider folder).
    $ tox -e py311-django42 -- tests/cases/test_authorize_endpoint.py::TestClass::test_some_method

We use `Ruff <https://docs.astral.sh/ruff/>`_ for linting and formatting. Check your code before pushing::

    $ tox -e ruff

    # Or, with Ruff installed, fix the issues it finds.
    $ ruff check --fix .
    $ ruff format .

We use `GitHub Actions <https://github.com/juanifioren/django-oidc-provider/actions>`_ to automatically test every commit to the project.

Improve Documentation
=====================

We use `Sphinx <https://www.sphinx-doc.org/>`_ to generate this documentation. To build it once, the same way as our CI does::

    $ tox -e docs

To preview your changes while you write:

* Install Sphinx and the auto-build tool (``pip install sphinx sphinx_rtd_theme sphinx-autobuild``).
* Move inside the docs folder. ``cd docs/``
* Generate and watch docs by running ``sphinx-autobuild . _build/``.
* Open ``http://127.0.0.1:8000`` in a browser.

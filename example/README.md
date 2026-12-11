# Example Project

A Django project with django-oidc-provider already set up, so you can run your own
OpenID Connect provider in a minute. It installs the package from the `develop` branch.

## Run with Docker

```bash
docker build -t django-oidc-provider .
docker run --rm -p 8000:8000 django-oidc-provider
```

## Run without Docker

Needs Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py creatersakey
DJANGO_SUPERUSER_PASSWORD=admin python manage.py createsuperuser --noinput --username admin --email admin@example.com
python manage.py runserver
```

Go to http://localhost:8000 and log in with `admin` / `admin`. The home page shows how
to register a client and try the flow.

## Use your local copy of the package

To test your own changes instead of the `develop` branch, install the repository in
editable mode (from this folder):

```bash
pip install -e ..
```

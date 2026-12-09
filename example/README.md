# Example Project

On this example you'll be running your own OIDC provider in a second. This is a Django app with all the necessary things to work with `django-oidc-provider` package.

It uses Python 3.13 and Django 5.2, and installs the package from the `develop` branch.

## Setup & running using Docker

Build and run the container.

```bash
$ docker build -t django-oidc-provider .
$ docker run -p 8000:8000 --name django-oidc-provider-app django-oidc-provider
```

Go to http://localhost:8000/ and create your Client. Use `admin:admin` to login.

## Setup & running without Docker

```bash
$ python3.13 -m venv .venv
$ source .venv/bin/activate
$ pip install -r requirements.txt
$ python manage.py migrate
$ python manage.py creatersakey
$ python manage.py createsuperuser
$ python manage.py runserver
```

## Install package for development

```bash
# Remove the package installed from requirements.txt.
$ pip uninstall django-oidc-provider

# Go back to django-oidc-provider/ folder and add the package on editable mode.
$ cd ..
$ pip install -e .
```

from io import StringIO

from django.apps import apps
from django.core.management import call_command
from django.db import models
from django.test import TestCase


class CommandsTest(TestCase):
    def test_creatersakey_output(self):
        out = StringIO()
        call_command("creatersakey", stdout=out)
        self.assertIn("RSA key successfully created", out.getvalue())

    def test_makemigrations_output(self):
        out = StringIO()
        # --dry-run so a failure doesn't leave a generated migration behind.
        call_command("makemigrations", "oidc_provider", "--check", "--dry-run", stdout=out)
        self.assertIn("No changes detected in app", out.getvalue())

    def test_models_use_big_auto_field(self):
        # The app sets default_auto_field, so primary keys don't depend on the
        # project's DEFAULT_AUTO_FIELD (#452).
        for model in apps.get_app_config("oidc_provider").get_models():
            self.assertIsInstance(model._meta.pk, models.BigAutoField, model.__name__)

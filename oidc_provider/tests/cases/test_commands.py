from datetime import timedelta
from io import StringIO

from django.apps import apps
from django.core.management import call_command
from django.db import models
from django.test import TestCase
from django.utils import timezone

from oidc_provider.lib.utils.token import create_code
from oidc_provider.lib.utils.token import create_token
from oidc_provider.models import Client
from oidc_provider.models import Code
from oidc_provider.models import Token
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user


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


class ClearTokensCommandTest(TestCase):
    def setUp(self):
        self.user = create_fake_user()
        self.client = create_fake_client(response_type="code")
        now = timezone.now()
        self.past = now - timedelta(minutes=1)
        self.future = now + timedelta(days=1)

    def _code(self, expires_at):
        code = create_code(
            user=self.user, client=self.client, scope=["openid"], nonce="", is_authentication=True
        )
        code.expires_at = expires_at
        code.save()
        return code

    def _token(self, expires_at, refresh_expires_at):
        token = create_token(user=self.user, client=self.client, scope=["openid"])
        token.expires_at = expires_at
        token.refresh_expires_at = refresh_expires_at
        token.save()
        return token

    def _create_rows(self):
        self.expired_code = self._code(self.past)
        self.valid_code = self._code(self.future)
        self.fully_expired = self._token(self.past, self.past)
        self.refreshable = self._token(self.past, self.future)
        self.never_expiring_refresh = self._token(self.past, None)
        self.valid = self._token(self.future, self.future)

    def test_cleartokens(self):
        self._create_rows()
        out = StringIO()
        call_command("cleartokens", "--batch-size", "1", stdout=out)

        self.assertIn("Deleted 1 expired codes.", out.getvalue())
        self.assertIn("Deleted 1 expired tokens.", out.getvalue())
        self.assertEqual(list(Code.objects.all()), [self.valid_code])
        # Tokens whose refresh token can still be used are kept.
        self.assertEqual(
            set(Token.objects.all()),
            {self.refreshable, self.never_expiring_refresh, self.valid},
        )

    def test_cleartokens_dry_run(self):
        self._create_rows()
        out = StringIO()
        call_command("cleartokens", "--dry-run", stdout=out)

        self.assertIn("Would delete 1 expired codes.", out.getvalue())
        self.assertIn("Would delete 1 expired tokens.", out.getvalue())
        self.assertEqual(Code.objects.count(), 2)
        self.assertEqual(Token.objects.count(), 4)


class HashClientSecretsCommandTest(TestCase):
    def setUp(self):
        self.rs256 = Client.objects.create(name="RS256", client_id="1", client_secret="plain-1")
        self.hs256 = Client.objects.create(
            name="HS256", client_id="2", client_secret="plain-2", jwt_alg="HS256"
        )
        self.public = Client.objects.create(name="Public", client_id="3", client_type="public")
        self.hashed = Client.objects.create(name="Hashed", client_id="4")
        self.hashed.set_secret("plain-4")
        self.hashed.save()
        self.hashed_value = self.hashed.client_secret

    def _run(self, *args):
        out = StringIO()
        call_command("hashclientsecrets", *args, stdout=out)
        for client in (self.rs256, self.hs256, self.public, self.hashed):
            client.refresh_from_db()
        return out.getvalue()

    def test_hashes_plain_secrets_and_old_secret_still_works(self):
        output = self._run()
        self.assertIn("Hashed 1 client secrets", output)
        self.assertIn("Skipped 1 HS256 clients", output)
        self.assertTrue(self.rs256.has_hashed_secret)
        self.assertTrue(self.rs256.check_secret("plain-1"))
        self.assertEqual(self.hs256.client_secret, "plain-2")
        self.assertEqual(self.public.client_secret, "")
        self.assertEqual(self.hashed.client_secret, self.hashed_value)

    def test_running_twice_changes_nothing(self):
        self._run()
        value = self.rs256.client_secret
        self.assertIn("Hashed 0 client secrets", self._run())
        self.assertEqual(self.rs256.client_secret, value)

    def test_dry_run(self):
        self.assertIn("Would hash 1 client secrets", self._run("--dry-run"))
        self.assertEqual(self.rs256.client_secret, "plain-1")

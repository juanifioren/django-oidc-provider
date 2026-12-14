from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.messages import get_messages
from django.contrib.messages.storage.fallback import FallbackStorage
from django.test import RequestFactory
from django.test import TestCase
from django.urls import reverse

from oidc_provider.admin import ClientAdmin
from oidc_provider.admin import ClientForm
from oidc_provider.models import Client
from oidc_provider.models import ResponseType
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user

User = get_user_model()


class ClientFormTest(TestCase):
    """
    Test cases for ClientForm in admin.
    """

    def setUp(self):
        self.user = create_fake_user()
        self.code_response_type, _ = ResponseType.objects.get_or_create(
            value="code", defaults={"description": "code (Authorization Code Flow)"}
        )

    def test_creates_client_without_client_id_generates_random_one(self):
        """Test that creating a client without client_id generates a random 6-digit one."""
        form_data = {
            "name": "Test Client",
            "owner": self.user.pk,
            "client_type": "public",
            "response_types": [self.code_response_type.pk],
            "_redirect_uris": "http://example.com/callback",
        }

        form = ClientForm(data=form_data)
        self.assertTrue(form.is_valid(), f"Form errors: {form.errors}")

        # The form should generate a client_id
        client_id = form.clean_client_id()
        self.assertIsNotNone(client_id)
        self.assertEqual(len(client_id), 6)
        self.assertTrue(client_id.isdigit())
        self.assertTrue(1 <= int(client_id) <= 999999)

    def test_creates_client_with_custom_client_id_preserves_it(self):
        """Test that providing a custom client_id preserves it for new clients."""
        # Create and save a client first
        client = Client.objects.create(
            name="Existing Client",
            owner=self.user,
            client_type="public",
            client_id="custom-client-123",
        )
        client.response_types.add(self.code_response_type)

        form_data = {
            "name": "Existing Client Updated",
            "owner": self.user.pk,
            "client_type": "public",
            "response_types": [self.code_response_type.pk],
            "_redirect_uris": "http://example.com/callback",
            "client_id": "custom-client-123",
        }

        # Test updating existing client
        form = ClientForm(data=form_data, instance=client)
        self.assertTrue(form.is_valid(), f"Form errors: {form.errors}")

        # Should return the sanitized version of existing client_id
        client_id = form.clean_client_id()
        self.assertEqual(client_id, "custom-client-123")

    def test_sanitizes_existing_client_id_with_control_characters(self):
        """Test that existing client_id with control characters gets sanitized."""
        # Create a client with problematic client_id
        client = Client.objects.create(
            name="Problematic Client",
            owner=self.user,
            client_type="public",
            client_id="normalclient",  # Start with normal client_id
        )
        client.response_types.add(self.code_response_type)

        # Manually set problematic client_id to test sanitization
        client.client_id = "client\x00\x01test"  # Contains null byte and control char

        form_data = {
            "name": "Problematic Client",
            "owner": self.user.pk,
            "client_type": "public",
            "response_types": [self.code_response_type.pk],
            "_redirect_uris": "http://example.com/callback",
        }

        form = ClientForm(data=form_data, instance=client)
        self.assertTrue(form.is_valid(), f"Form errors: {form.errors}")

        # Should return sanitized client_id
        client_id = form.clean_client_id()
        self.assertEqual(client_id, "clienttest")  # Control characters removed


class ClientFormSecretTest(TestCase):
    def setUp(self):
        self.user = create_fake_user()
        self.code_response_type, _ = ResponseType.objects.get_or_create(
            value="code", defaults={"description": "code (Authorization Code Flow)"}
        )

    def _form(self, instance=None, **data):
        form_data = {
            "name": "Test Client",
            "client_type": "confidential",
            "jwt_alg": "RS256",
            "response_types": [self.code_response_type.pk],
            "_redirect_uris": "http://example.com/callback",
        }
        form_data.update(data)
        return ClientForm(data=form_data, instance=instance)

    def test_new_confidential_client_gets_hashed_secret(self):
        form = self._form()
        self.assertTrue(form.is_valid(), form.errors)
        client = form.save()
        self.assertTrue(client.has_hashed_secret)
        self.assertGreaterEqual(len(form.new_secret), 43)
        self.assertNotIn(form.new_secret, client.client_secret)
        self.assertTrue(client.check_secret(form.new_secret))

    def test_new_hs256_client_keeps_plain_secret(self):
        form = self._form(jwt_alg="HS256")
        self.assertTrue(form.is_valid(), form.errors)
        client = form.save()
        self.assertFalse(client.has_hashed_secret)
        self.assertEqual(client.client_secret, form.new_secret)

    def test_new_public_client_has_no_secret(self):
        form = self._form(client_type="public")
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(form.save().client_secret, "")

    def test_existing_plain_secret_is_kept(self):
        client = Client.objects.create(name="Old", client_id="111111", client_secret="old-plain")
        form = self._form(instance=client, name="Renamed")
        self.assertTrue(form.is_valid(), form.errors)
        client = form.save()
        self.assertEqual(client.client_secret, "old-plain")
        self.assertEqual(form.new_secret, "")

    def test_switching_hashed_client_to_hs256_is_refused(self):
        client = Client.objects.create(name="Hashed", client_id="222222")
        client.set_secret("raw-secret")
        client.save()
        form = self._form(instance=client, jwt_alg="HS256")
        self.assertFalse(form.is_valid())
        self.assertIn("jwt_alg", form.errors)

    def test_regenerate_secret_by_saving_as_public_then_confidential(self):
        client = Client.objects.create(name="Hashed", client_id="333333")
        client.set_secret("raw-secret")
        client.save()
        form = self._form(instance=client, client_type="public")
        self.assertTrue(form.is_valid(), form.errors)
        client = form.save()
        self.assertEqual(client.client_secret, "")

        # Switching back to confidential can also move the client to HS256.
        form = self._form(instance=client, jwt_alg="HS256")
        self.assertTrue(form.is_valid(), form.errors)
        client = form.save()
        self.assertEqual(client.client_secret, form.new_secret)
        self.assertFalse(client.check_secret("raw-secret"))

    def _request(self):
        request = RequestFactory().post("/")
        request.user = self.user
        request.session = {}
        request._messages = FallbackStorage(request)
        return request

    def test_admin_shows_new_secret_once(self):
        request = self._request()
        model_admin = ClientAdmin(Client, admin.site)

        form = self._form()
        self.assertTrue(form.is_valid(), form.errors)
        model_admin.save_model(request, form.save(commit=False), form, change=False)
        messages = [str(m) for m in get_messages(request)]
        self.assertEqual(len(messages), 1)
        self.assertIn(form.new_secret, messages[0])

        # Editing the client later doesn't show (or change) the secret.
        client = Client.objects.get(name="Test Client")
        request = self._request()
        form = self._form(instance=client, name="Renamed")
        self.assertTrue(form.is_valid(), form.errors)
        model_admin.save_model(request, form.save(commit=False), form, change=True)
        self.assertEqual(len(list(get_messages(request))), 0)
        client.refresh_from_db()
        self.assertTrue(client.has_hashed_secret)


class ClientAdminViewOnlyTest(TestCase):
    def test_view_only_user_can_open_client(self):
        """A staff user with only the view permission can open a client (#365)."""
        user = create_fake_user()
        user.is_staff = True
        user.save()
        user.user_permissions.add(Permission.objects.get(codename="view_client"))
        client = create_fake_client(response_type="code")
        self.client.force_login(user)

        response = self.client.get(reverse("admin:oidc_provider_client_change", args=[client.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, client.client_id)

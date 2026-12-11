import importlib
import json
from base64 import b64encode
from urllib.parse import parse_qs
from urllib.parse import urlsplit

from django.contrib.auth.models import AnonymousUser
from django.core.management import call_command
from django.test import Client as HttpClient
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import NoReverseMatch
from django.urls import clear_url_caches
from django.urls import reverse

from oidc_provider.models import Client
from oidc_provider.tests.app.utils import FAKE_CODE_CHALLENGE
from oidc_provider.tests.app.utils import FAKE_CODE_VERIFIER
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import AuthorizeView
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import RegistrationView
from oidc_provider.views import TokenView


def reload_urls():
    import oidc_provider.tests.app.urls
    import oidc_provider.urls

    importlib.reload(oidc_provider.urls)
    importlib.reload(oidc_provider.tests.app.urls)
    clear_url_caches()


class RegistrationEndpointTestCase(TestCase):
    """
    Dynamic client registration.
    See https://openid.net/specs/openid-connect-registration-1_0.html
    and https://datatracker.ietf.org/doc/html/rfc7591
    """

    def setUp(self):
        self.factory = RequestFactory()

    def _register(self, metadata, content_type="application/json", **extra):
        body = metadata if isinstance(metadata, (str, bytes)) else json.dumps(metadata)
        request = self.factory.post(
            "/openid/register", data=body, content_type=content_type, **extra
        )
        response = RegistrationView.as_view()(request)
        return response, json.loads(response.content.decode("utf-8"))

    def _assert_error(self, metadata, error, **kwargs):
        count = Client.objects.count()
        response, dic = self._register(metadata, **kwargs)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(dic["error"], error)
        self.assertIn("error_description", dic)
        self.assertEqual(Client.objects.count(), count)

    def test_register_confidential_client(self):
        response, dic = self._register(
            {
                "client_name": "My App",
                "redirect_uris": ["https://app.example.com/callback"],
                "post_logout_redirect_uris": ["https://app.example.com/bye"],
                "client_uri": "https://app.example.com",
                "tos_uri": "https://app.example.com/tos",
                "contacts": ["admin@example.com"],
            }
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response["Cache-Control"], "no-store")
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.name, "My App")
        self.assertEqual(client.client_type, "confidential")
        self.assertEqual(client.redirect_uris, ["https://app.example.com/callback"])
        self.assertEqual(client.post_logout_redirect_uris, ["https://app.example.com/bye"])
        self.assertEqual(client.website_url, "https://app.example.com")
        self.assertEqual(client.terms_url, "https://app.example.com/tos")
        self.assertEqual(client.contact_email, "admin@example.com")
        self.assertEqual([rt.value for rt in client.response_types.all()], ["code"])
        self.assertEqual(client.jwt_alg, "RS256")
        self.assertTrue(client.require_consent)

        # The secret is returned once and stored hashed.
        self.assertTrue(client.has_hashed_secret)
        self.assertTrue(client.check_secret(dic["client_secret"]))
        self.assertEqual(dic["client_secret_expires_at"], 0)
        self.assertIsInstance(dic["client_id_issued_at"], int)
        self.assertEqual(dic["token_endpoint_auth_method"], "client_secret_basic")
        self.assertEqual(dic["response_types"], ["code"])
        self.assertEqual(dic["grant_types"], ["authorization_code", "refresh_token"])
        self.assertEqual(dic["application_type"], "web")
        self.assertEqual(dic["contacts"], ["admin@example.com"])

    def test_register_public_client(self):
        response, dic = self._register(
            {
                "redirect_uris": ["http://localhost:3000/callback"],
                "token_endpoint_auth_method": "none",
            }
        )

        self.assertEqual(response.status_code, 201)
        self.assertNotIn("client_secret", dic)
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.client_type, "public")
        self.assertEqual(client.client_secret, "")

    def test_register_hs256_client_keeps_plain_secret(self):
        response, dic = self._register(
            {
                "redirect_uris": ["https://app.example.com/callback"],
                "id_token_signed_response_alg": "HS256",
            }
        )

        self.assertEqual(response.status_code, 201)
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.jwt_alg, "HS256")
        self.assertEqual(client.client_secret, dic["client_secret"])

    def test_hs256_public_client_is_rejected(self):
        self._assert_error(
            {
                "redirect_uris": ["https://app.example.com/callback"],
                "token_endpoint_auth_method": "none",
                "id_token_signed_response_alg": "HS256",
            },
            "invalid_client_metadata",
        )

    def test_scope_and_consent_are_never_taken_from_the_request(self):
        response, dic = self._register(
            {
                "redirect_uris": ["https://app.example.com/callback"],
                "scope": "openid email admin",
                "require_consent": False,
            }
        )

        self.assertEqual(response.status_code, 201)
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.scope, [])
        self.assertTrue(client.require_consent)

    def test_response_types_are_normalized(self):
        response, dic = self._register(
            {
                "redirect_uris": ["https://app.example.com/callback"],
                "response_types": ["code", "token id_token", "code"],
            }
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(dic["response_types"], ["code", "id_token token"])
        self.assertEqual(dic["grant_types"], ["authorization_code", "refresh_token", "implicit"])
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(
            sorted(rt.value for rt in client.response_types.all()), ["code", "id_token token"]
        )

    def test_unknown_response_type_is_rejected(self):
        self._assert_error(
            {"redirect_uris": ["https://app.example.com/cb"], "response_types": ["code foo"]},
            "invalid_client_metadata",
        )

    def test_missing_redirect_uris(self):
        self._assert_error({"client_name": "My App"}, "invalid_redirect_uri")
        self._assert_error({"redirect_uris": []}, "invalid_redirect_uri")
        self._assert_error({"redirect_uris": "https://app.example.com/cb"}, "invalid_redirect_uri")

    def test_invalid_redirect_uris(self):
        for uri in [
            "/relative/callback",
            "https://app.example.com/cb#fragment",
            "https://app.example.com/cb\nhttps://evil.example.com/",
            "com.example.app:/callback",  # Custom schemes are for native clients.
        ]:
            with self.subTest(uri=uri):
                self._assert_error({"redirect_uris": [uri]}, "invalid_redirect_uri")

    def test_web_implicit_client_needs_https_without_localhost(self):
        for uri in ["http://app.example.com/cb", "https://localhost/cb"]:
            with self.subTest(uri=uri):
                self._assert_error(
                    {"redirect_uris": [uri], "response_types": ["id_token"]},
                    "invalid_redirect_uri",
                )

    def test_native_client_redirect_uris(self):
        response, dic = self._register(
            {
                "application_type": "native",
                "token_endpoint_auth_method": "none",
                "redirect_uris": [
                    "com.example.app:/callback",
                    "http://127.0.0.1:8080/callback",
                    "http://localhost/callback",
                ],
            }
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(dic["application_type"], "native")

        self._assert_error(
            {"application_type": "native", "redirect_uris": ["http://app.example.com/cb"]},
            "invalid_redirect_uri",
        )

    def test_invalid_metadata_values(self):
        for metadata in [
            {"application_type": "desktop"},
            {"token_endpoint_auth_method": "private_key_jwt"},
            {"id_token_signed_response_alg": "ES256"},
            {"subject_type": "pairwise"},
            {"jwks_uri": "https://app.example.com/jwks"},
            {"userinfo_encrypted_response_alg": "RSA-OAEP"},
            {"client_name": "x" * 101},
            {"contacts": "admin@example.com"},
            {"post_logout_redirect_uris": ["/relative"]},
        ]:
            with self.subTest(metadata=metadata):
                metadata["redirect_uris"] = ["https://app.example.com/cb"]
                self._assert_error(metadata, "invalid_client_metadata")

    def test_informational_metadata_is_ignored(self):
        response, dic = self._register(
            {
                "redirect_uris": ["https://app.example.com/cb"],
                "logo_uri": "https://app.example.com/logo.png",
                "software_id": "abc",
                "subject_type": "public",
            }
        )
        self.assertEqual(response.status_code, 201)

    def test_invalid_body(self):
        self._assert_error("not json", "invalid_client_metadata")
        self._assert_error("[1, 2]", "invalid_client_metadata")
        self._assert_error("", "invalid_client_metadata")
        self._assert_error(
            "redirect_uris=https://app.example.com/cb",
            "invalid_client_metadata",
            content_type="application/x-www-form-urlencoded",
        )

    def test_only_post_is_allowed(self):
        request = self.factory.get("/openid/register")
        response = RegistrationView.as_view()(request)
        self.assertEqual(response.status_code, 405)

    @override_settings(
        OIDC_REGISTRATION_PROCESSING_HOOK=(
            "oidc_provider.tests.app.utils.fake_registration_processing_hook"
        )
    )
    def test_processing_hook(self):
        metadata = {"redirect_uris": ["https://app.example.com/cb"]}

        response, dic = self._register(metadata)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(dic["error"], "invalid_token")
        self.assertFalse(Client.objects.exists())

        response, dic = self._register(metadata, HTTP_AUTHORIZATION="Bearer initial-token")
        self.assertEqual(response.status_code, 201)
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.scope, ["openid", "registered"])


class RegistrationUrlsTestCase(TestCase):
    def tearDown(self):
        reload_urls()

    def test_disabled_by_default(self):
        reload_urls()
        with self.assertRaises(NoReverseMatch):
            reverse("oidc_provider:register")
        self.assertEqual(self.client.post("/openid/register").status_code, 404)

        request = RequestFactory().get("/openid/.well-known/openid-configuration")
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))
        self.assertNotIn("registration_endpoint", dic)

    @override_settings(OIDC_REGISTRATION_ENABLE=True)
    def test_enabled(self):
        reload_urls()
        self.assertEqual(reverse("oidc_provider:register"), "/openid/register")

        request = RequestFactory().get("/openid/.well-known/openid-configuration")
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))
        self.assertEqual(dic["registration_endpoint"], "http://localhost:8000/openid/register")

        # csrf is not required.
        http = HttpClient(enforce_csrf_checks=True)
        response = http.post(
            "/openid/register",
            data=json.dumps({"redirect_uris": ["https://app.example.com/cb"]}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)


class RegisteredClientFlowTestCase(TestCase):
    """
    A registered client can complete the authorization code flow.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()

    def test_code_flow(self):
        redirect_uri = "https://app.example.com/callback?tenant=1"
        request = self.factory.post(
            "/openid/register",
            data=json.dumps({"redirect_uris": [redirect_uri]}),
            content_type="application/json",
        )
        registered = json.loads(RegistrationView.as_view()(request).content.decode("utf-8"))

        request = self.factory.post(
            "/openid/authorize",
            data={
                "client_id": registered["client_id"],
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": "openid email",
                "state": "abc",
                "code_challenge": FAKE_CODE_CHALLENGE,
                "code_challenge_method": "S256",
                "allow": "Accept",
            },
        )
        request.user = self.user
        response = AuthorizeView.as_view()(request)
        location = urlsplit(response["Location"])
        code = parse_qs(location.query)["code"][0]

        credentials = "{0}:{1}".format(registered["client_id"], registered["client_secret"])
        request = self.factory.post(
            "/openid/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": FAKE_CODE_VERIFIER,
            },
            HTTP_AUTHORIZATION="Basic " + b64encode(credentials.encode("utf-8")).decode("utf-8"),
        )
        request.user = AnonymousUser()
        response = TokenView.as_view()(request)
        self.assertEqual(response.status_code, 200)
        dic = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", dic)
        self.assertIn("id_token", dic)

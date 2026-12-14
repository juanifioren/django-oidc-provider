import json
from unittest.mock import patch

from django.core.cache import cache
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse

from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.token import create_id_token
from oidc_provider.lib.utils.token import create_token
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import userinfo


class ProviderInfoTestCase(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def tearDown(self):
        cache.clear()

    @patch("oidc_provider.views.ProviderInfoView._build_cache_key")
    def test_response(self, build_cache_key):
        """
        See if the endpoint is returning the corresponding
        server information by checking status, content type, etc.
        """
        url = reverse("oidc_provider:provider-info")

        request = self.factory.get(url)

        response = ProviderInfoView.as_view()(request)

        # Caching not available by default.
        build_cache_key.assert_not_called()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"] == "application/json", True)
        self.assertEqual(bool(response.content), True)

    def test_required_metadata(self):
        """
        The discovery document has the metadata the spec requires, and its issuer
        is the one used in ID Tokens.
        See https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
        """
        request = self.factory.get(reverse("oidc_provider:provider-info"))
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))

        for key in (
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "jwks_uri",
            "response_types_supported",
            "subject_types_supported",
            "id_token_signing_alg_values_supported",
        ):
            self.assertIn(key, dic)
        self.assertEqual(dic["issuer"], get_issuer(request=request))
        self.assertEqual(dic["jwks_uri"], "http://localhost:8000/openid/jwks")
        self.assertIn("code", dic["response_types_supported"])
        self.assertIn("RS256", dic["id_token_signing_alg_values_supported"])
        self.assertEqual(dic["subject_types_supported"], ["public"])
        self.assertFalse(dic["request_parameter_supported"])
        # Defaults to true when missing, so it must be sent.
        self.assertFalse(dic["request_uri_parameter_supported"])

    def _discovery(self):
        request = self.factory.get(reverse("oidc_provider:provider-info"))
        return json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))

    def test_grant_types_supported(self):
        """
        Discovery lists the grant types, so clients don't assume only the default
        authorization_code and implicit. password is listed only when enabled.
        See https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
        """
        self.assertEqual(
            self._discovery()["grant_types_supported"],
            ["authorization_code", "implicit", "refresh_token", "client_credentials"],
        )
        with self.settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True):
            self.assertIn("password", self._discovery()["grant_types_supported"])

    def test_code_challenge_methods_supported(self):
        """
        Discovery lists the PKCE methods. MCP clients refuse providers without it.
        See https://datatracker.ietf.org/doc/html/rfc8414#section-2
        """
        self.assertEqual(self._discovery()["code_challenge_methods_supported"], ["S256", "plain"])
        with self.settings(OIDC_PKCE_PLAIN_ENABLE=False):
            self.assertEqual(self._discovery()["code_challenge_methods_supported"], ["S256"])

    def test_scopes_and_claims_supported(self):
        """
        Discovery lists the supported scopes and claims, both RECOMMENDED.
        See https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
        """
        dic = self._discovery()

        self.assertEqual(
            dic["scopes_supported"],
            ["openid", "address", "email", "offline_access", "phone", "profile"],
        )
        for claim in ("sub", "iss", "auth_time", "nonce", "name", "email", "address"):
            self.assertIn(claim, dic["claims_supported"])
        self.assertEqual(len(dic["claims_supported"]), len(set(dic["claims_supported"])))

    @override_settings(OIDC_EXTRA_SCOPE_CLAIMS="oidc_provider.tests.app.utils.FakeScopeClaims")
    def test_extra_scopes_and_claims_supported(self):
        dic = self._discovery()

        self.assertEqual(dic["scopes_supported"][0], "openid")
        self.assertIn("pizza", dic["scopes_supported"])
        self.assertIn("email", dic["scopes_supported"])
        self.assertIn("pizza", dic["claims_supported"])
        self.assertIn("email", dic["claims_supported"])

    @override_settings(
        OIDC_USERINFO="oidc_provider.tests.app.utils.full_userinfo",
        OIDC_EXTRA_SCOPE_CLAIMS="oidc_provider.tests.app.utils.FakeScopeClaims",
        OIDC_IDTOKEN_INCLUDE_CLAIMS=True,
    )
    def test_claims_supported_lists_every_claim_returned(self):
        """
        Every claim the userinfo endpoint and the ID Token can return is listed.
        """
        claims_supported = self._discovery()["claims_supported"]
        user = create_fake_user()
        client = create_fake_client(response_type="code")
        scope = ["openid", "profile", "email", "phone", "address", "pizza"]
        token = create_token(user=user, client=client, scope=scope)
        token.id_token = create_id_token(
            token=token,
            user=user,
            aud=client.client_id,
            nonce="nonce",
            at_hash="at_hash",
            c_hash="c_hash",
            scope=scope,
        )
        token.save()

        request = self.factory.get(reverse("oidc_provider:userinfo"))
        request.META["HTTP_AUTHORIZATION"] = "Bearer " + token.access_token
        userinfo_dic = json.loads(userinfo(request).content.decode("utf-8"))

        self.assertIn("phone_number", userinfo_dic)
        self.assertEqual(set(userinfo_dic) - set(claims_supported), set())
        self.assertIn("c_hash", token.id_token)
        self.assertEqual(set(token.id_token) - set(claims_supported), set())

    @override_settings(OIDC_DISCOVERY_CACHE_ENABLE=True)
    @patch("oidc_provider.views.ProviderInfoView._build_cache_key")
    def test_response_with_cache_enabled(self, build_cache_key):
        """
        Enable caching on the discovery endpoint and ensure data is being saved on cache.
        """
        build_cache_key.return_value = "key"

        url = reverse("oidc_provider:provider-info")

        request = self.factory.get(url)

        response = ProviderInfoView.as_view()(request)
        self.assertEqual(response.status_code, 200)
        build_cache_key.assert_called_once()

        assert "authorization_endpoint" in cache.get("key")

        response = ProviderInfoView.as_view()(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"] == "application/json", True)
        self.assertEqual(bool(response.content), True)

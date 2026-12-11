import json
from unittest.mock import patch

from django.core.cache import cache
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings

try:
    from django.urls import reverse
except ImportError:
    from django.core.urlresolvers import reverse

from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.views import ProviderInfoView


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

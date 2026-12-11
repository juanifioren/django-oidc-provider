import json

from django.core.management import call_command
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings

try:
    from django.urls import reverse
except ImportError:
    from django.core.urlresolvers import reverse

from oidc_provider.lib.utils.token import create_code
from oidc_provider.lib.utils.token import create_token
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import JwksView
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import TokenView
from oidc_provider.views import userinfo

ORIGIN = "https://rp.example.com"


class CorsTestCase(TestCase):
    """
    CORS headers on the discovery, JWKS and userinfo endpoints, and OIDC_CORS_ENABLE
    to leave them to a proxy or django-cors-headers.
    See https://openid.net/specs/openid-connect-core-1_0.html#UserInfo
    """

    def setUp(self):
        self.factory = RequestFactory()

    def _request(self, method, url_name, **extra):
        return getattr(self.factory, method)(
            reverse("oidc_provider:" + url_name), HTTP_ORIGIN=ORIGIN, **extra
        )

    def _discovery(self):
        return ProviderInfoView.as_view()(self._request("get", "provider-info"))

    def _jwks(self):
        return JwksView.as_view()(self._request("get", "jwks"))

    def _userinfo(self):
        token = create_token(
            user=create_fake_user(),
            client=create_fake_client(response_type="code"),
            scope=["openid", "email"],
        )
        token.id_token = {"sub": "1"}
        token.save()
        return userinfo(
            self._request("get", "userinfo", HTTP_AUTHORIZATION="Bearer " + token.access_token)
        )

    def _userinfo_preflight(self):
        return userinfo(
            self._request(
                "options",
                "userinfo",
                HTTP_ACCESS_CONTROL_REQUEST_METHOD="GET",
                HTTP_ACCESS_CONTROL_REQUEST_HEADERS="authorization",
            )
        )

    def _token(self, data=None):
        return TokenView.as_view()(self._request("post", "token", data=data or {}))

    def _token_preflight(self):
        return TokenView.as_view()(
            self._request(
                "options",
                "token",
                HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST",
                HTTP_ACCESS_CONTROL_REQUEST_HEADERS="authorization, content-type",
            )
        )

    def _cors_headers(self, response):
        return {key: value for key, value in response.items() if key.startswith("Access-Control-")}

    def test_discovery_and_jwks_allow_any_origin(self):
        for response in (self._discovery(), self._jwks()):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self._cors_headers(response), {"Access-Control-Allow-Origin": "*"})

    def test_userinfo_allows_the_origin(self):
        response = self._userinfo()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self._cors_headers(response),
            {
                "Access-Control-Allow-Origin": ORIGIN,
                "Access-Control-Allow-Credentials": "true",
            },
        )

    def test_userinfo_preflight(self):
        response = self._userinfo_preflight()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self._cors_headers(response),
            {
                "Access-Control-Allow-Origin": ORIGIN,
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Headers": "authorization",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            },
        )

    def test_token_endpoint_allows_any_origin(self):
        """
        Browser apps exchange the code from their own origin, so the token endpoint
        sends CORS headers, also on errors so the app can read them.
        See https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps#section-6.3.3.4
        """
        call_command("creatersakey")
        user = create_fake_user()
        client = create_fake_client(response_type="code", is_public=True)
        code = create_code(
            user=user,
            client=client,
            scope=["openid"],
            nonce="",
            is_authentication=True,
            redirect_uri=client.default_redirect_uri,
        )
        code.save()
        success = self._token(
            {
                "grant_type": "authorization_code",
                "client_id": client.client_id,
                "redirect_uri": client.default_redirect_uri,
                "code": code.code,
            }
        )
        error = self._token({"grant_type": "authorization_code", "client_id": "unknown"})

        self.assertEqual(success.status_code, 200)
        self.assertIn("access_token", json.loads(success.content.decode("utf-8")))
        self.assertEqual(error.status_code, 400)
        for response in (success, error):
            # No Access-Control-Allow-Credentials: the endpoint doesn't use cookies.
            self.assertEqual(self._cors_headers(response), {"Access-Control-Allow-Origin": "*"})

    def test_token_endpoint_preflight(self):
        response = self._token_preflight()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self._cors_headers(response),
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "POST, OPTIONS",
                "Access-Control-Allow-Headers": "authorization, content-type",
            },
        )

    @override_settings(OIDC_CORS_ENABLE=False)
    def test_disabled_adds_no_cors_headers(self):
        for name, response in (
            ("discovery", self._discovery()),
            ("jwks", self._jwks()),
            ("userinfo", self._userinfo()),
            ("userinfo preflight", self._userinfo_preflight()),
            ("token preflight", self._token_preflight()),
        ):
            with self.subTest(endpoint=name):
                # Preflights still get a 200 without a token, so a proxy can forward them.
                self.assertEqual(response.status_code, 200)
                self.assertEqual(self._cors_headers(response), {})
        self.assertEqual(self._cors_headers(self._token()), {})

    @override_settings(OIDC_CORS_ENABLE=False, OIDC_DISCOVERY_CACHE_ENABLE=True)
    def test_disabled_with_discovery_cache(self):
        for _ in range(2):
            response = self._discovery()
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self._cors_headers(response), {})

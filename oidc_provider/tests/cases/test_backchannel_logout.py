import json
import threading
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs
from urllib.parse import urlsplit

import jwt
from django.core.management import call_command
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse

from oidc_provider.lib.utils.logout import BACKCHANNEL_LOGOUT_EVENT
from oidc_provider.lib.utils.logout import send_backchannel_logout_request
from oidc_provider.lib.utils.logout import validate_logout_uri
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.models import Client
from oidc_provider.tests.app.utils import FAKE_NONCE
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import RegistrationView

ISSUER = "http://localhost:8000/openid"
BACKCHANNEL_URI = "http://example.com/backchannel-logout"


class BackChannelLogoutTestCase(TestCase):
    """
    See https://openid.net/specs/openid-connect-backchannel-1_0.html
    """

    def setUp(self):
        call_command("creatersakey")
        self.user = create_fake_user()
        self.client.force_login(self.user)
        self.oidc_client = create_fake_client("code", require_consent=False)
        self.oidc_client.backchannel_logout_uri = BACKCHANNEL_URI
        self.oidc_client.post_logout_redirect_uris = ["http://example.com/bye"]
        self.oidc_client.save()

    def _login(self, oidc_client):
        """Authorize the client and return the ID Token claims and the encoded ID Token."""
        response = self.client.get(
            reverse("oidc_provider:authorize"),
            {
                "client_id": oidc_client.client_id,
                "redirect_uri": oidc_client.redirect_uris[0],
                "response_type": "code",
                "scope": "openid email",
                "state": "abc",
                "nonce": FAKE_NONCE,
            },
        )
        code = parse_qs(urlsplit(response.headers["Location"]).query)["code"][0]
        response = self.client.post(
            reverse("oidc_provider:token"),
            {
                "client_id": oidc_client.client_id,
                "client_secret": oidc_client.client_secret,
                "redirect_uri": oidc_client.redirect_uris[0],
                "grant_type": "authorization_code",
                "code": code,
            },
        )
        id_token = json.loads(response.content.decode("utf-8"))["id_token"]
        return decode_id_token(id_token, oidc_client), id_token

    def _logout(self, id_token):
        return self.client.get(
            reverse("oidc_provider:end-session"),
            {"id_token_hint": id_token, "post_logout_redirect_uri": "http://example.com/bye"},
        )

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_logout_sends_logout_token(self, send):
        claims, id_token = self._login(self.oidc_client)

        response = self._logout(id_token)

        # Back-channel only: the usual redirect is kept.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "http://example.com/bye")
        self.assertNotIn("_auth_user_id", self.client.session)

        send.assert_called_once()
        uri, logout_token, timeout = send.call_args[0]
        self.assertEqual(uri, BACKCHANNEL_URI)
        self.assertEqual(timeout, 5)

        header = jwt.get_unverified_header(logout_token)
        self.assertEqual(header["typ"], "logout+jwt")
        self.assertEqual(header["alg"], "RS256")
        self.assertIn("kid", header)

        payload = decode_id_token(logout_token, self.oidc_client)
        self.assertEqual(payload["iss"], ISSUER)
        self.assertEqual(payload["aud"], self.oidc_client.client_id)
        self.assertEqual(payload["sub"], claims["sub"])
        self.assertEqual(payload["sid"], claims["sid"])
        self.assertEqual(payload["events"], {BACKCHANNEL_LOGOUT_EVENT: {}})
        self.assertLessEqual(payload["exp"] - payload["iat"], 120)
        self.assertTrue(payload["jti"])
        self.assertNotIn("nonce", payload)

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_each_logout_token_has_its_own_jti(self, send):
        other = create_fake_client("code", require_consent=False)
        other.backchannel_logout_uri = "http://example.com/other-logout"
        other.save()
        _, id_token = self._login(self.oidc_client)
        self._login(other)

        self._logout(id_token)

        self.assertEqual(send.call_count, 2)
        uris = sorted(call[0][0] for call in send.call_args_list)
        self.assertEqual(uris, [BACKCHANNEL_URI, "http://example.com/other-logout"])
        tokens = [
            jwt.decode(c[0][1], options={"verify_signature": False}) for c in send.call_args_list
        ]
        self.assertNotEqual(tokens[0]["jti"], tokens[1]["jti"])
        self.assertEqual({t["aud"] for t in tokens}, {self.oidc_client.client_id, other.client_id})

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_hs256_client(self, send):
        self.oidc_client.jwt_alg = "HS256"
        self.oidc_client.save()
        claims, id_token = self._login(self.oidc_client)

        self._logout(id_token)

        logout_token = send.call_args[0][1]
        header = jwt.get_unverified_header(logout_token)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(header["typ"], "logout+jwt")
        self.assertEqual(decode_id_token(logout_token, self.oidc_client)["sid"], claims["sid"])

    @patch(
        "oidc_provider.lib.utils.logout.send_backchannel_logout_request",
        side_effect=OSError("Connection refused"),
    )
    def test_failures_dont_block_logout(self, send):
        _, id_token = self._login(self.oidc_client)

        with self.assertLogs("oidc_provider.lib.utils.logout", "WARNING") as logs:
            response = self._logout(id_token)

        self.assertEqual(response.status_code, 302)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertIn("Connection refused", logs.output[0])

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=500)
    def test_error_status_is_logged(self, send):
        _, id_token = self._login(self.oidc_client)

        with self.assertLogs("oidc_provider.lib.utils.logout", "WARNING") as logs:
            self._logout(id_token)

        self.assertIn("HTTP 500", logs.output[0])

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_logout_from_prompt(self, send):
        self._login(self.oidc_client)

        self.client.post(
            reverse("oidc_provider:end-session-prompt")
            + "?client_id="
            + self.oidc_client.client_id,
            {"allow": "1"},
        )

        send.assert_called_once()

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_denied_logout_sends_nothing(self, send):
        self._login(self.oidc_client)

        self.client.post(
            reverse("oidc_provider:end-session-prompt") + "?client_id=" + self.oidc_client.client_id
        )

        send.assert_not_called()
        self.assertIn("_auth_user_id", self.client.session)

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_clients_not_used_in_the_session_are_not_notified(self, send):
        other = create_fake_client("code", require_consent=False)
        other.backchannel_logout_uri = "http://example.com/other-logout"
        other.save()
        _, id_token = self._login(self.oidc_client)

        self._logout(id_token)

        send.assert_called_once()
        self.assertEqual(send.call_args[0][0], BACKCHANNEL_URI)

    @override_settings(OIDC_BACKCHANNEL_LOGOUT_TIMEOUT=1)
    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request", return_value=200)
    def test_timeout_setting(self, send):
        _, id_token = self._login(self.oidc_client)

        self._logout(id_token)

        self.assertEqual(send.call_args[0][2], 1)


class LogoutTokenReceiver(BaseHTTPRequestHandler):
    """A client Back-Channel Logout endpoint, to test the real HTTP request."""

    requests = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode("ascii")
        LogoutTokenReceiver.requests.append((self.path, self.headers["Content-Type"], body))
        self.send_response(self.status)
        if self.status in (301, 302):
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
        self.end_headers()

    def log_message(self, *args):
        pass


class BackChannelLogoutRequestTestCase(TestCase):
    def setUp(self):
        LogoutTokenReceiver.requests = []
        LogoutTokenReceiver.status = 200
        self.server = HTTPServer(("127.0.0.1", 0), LogoutTokenReceiver)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.uri = f"http://127.0.0.1:{self.server.server_port}/logout"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_post_is_form_encoded(self):
        status = send_backchannel_logout_request(self.uri, "a.b.c", 5)

        self.assertEqual(status, 200)
        path, content_type, body = LogoutTokenReceiver.requests[0]
        self.assertEqual(path, "/logout")
        self.assertEqual(content_type, "application/x-www-form-urlencoded")
        self.assertEqual(parse_qs(body), {"logout_token": ["a.b.c"]})

    def test_redirects_are_not_followed(self):
        LogoutTokenReceiver.status = 302

        with self.assertRaises(Exception):
            send_backchannel_logout_request(self.uri, "a.b.c", 5)
        self.assertEqual(len(LogoutTokenReceiver.requests), 1)


class BackChannelLogoutMetadataTestCase(TestCase):
    def test_discovery(self):
        request = RequestFactory().get(reverse("oidc_provider:provider-info"))
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))

        self.assertTrue(dic["backchannel_logout_supported"])
        self.assertTrue(dic["backchannel_logout_session_supported"])

    def test_validate_logout_uri(self):
        name = "backchannel_logout_uri"
        # Any host: the back-channel URI doesn't have to match a redirect URI.
        self.assertIsNone(validate_logout_uri("https://api.example.com/logout", name, "public"))
        self.assertIsNone(
            validate_logout_uri("http://api.example.com/logout", name, "confidential")
        )
        self.assertIsNotNone(validate_logout_uri("http://api.example.com/logout", name, "public"))
        self.assertIsNotNone(
            validate_logout_uri("https://api.example.com/logout#x", name, "public")
        )

    def _register(self, metadata):
        request = RequestFactory().post(
            "/openid/register", data=json.dumps(metadata), content_type="application/json"
        )
        response = RegistrationView.as_view()(request)
        return response, json.loads(response.content.decode("utf-8"))

    def test_registration(self):
        response, dic = self._register(
            {
                "redirect_uris": ["https://app.example.com/callback"],
                "backchannel_logout_uri": "https://api.example.com/logout",
                "backchannel_logout_session_required": True,
            }
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(dic["backchannel_logout_uri"], "https://api.example.com/logout")
        self.assertTrue(dic["backchannel_logout_session_required"])
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.backchannel_logout_uri, "https://api.example.com/logout")
        self.assertTrue(client.backchannel_logout_session_required)

    def test_registration_rejects_invalid_metadata(self):
        for metadata in (
            {"backchannel_logout_uri": "not a uri"},
            {"backchannel_logout_uri": "https://api.example.com/logout#x"},
            {"backchannel_logout_uri": "http://api.example.com/logout"},
            {"backchannel_logout_session_required": 1},
        ):
            metadata["redirect_uris"] = ["https://app.example.com/callback"]
            metadata["token_endpoint_auth_method"] = "none"
            response, dic = self._register(metadata)
            self.assertEqual(response.status_code, 400, metadata)
            self.assertEqual(dic["error"], "invalid_client_metadata")

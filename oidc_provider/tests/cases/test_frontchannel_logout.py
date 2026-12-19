import json
from unittest.mock import patch
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlsplit

from django.core.management import call_command
from django.test import RequestFactory
from django.test import TestCase
from django.urls import reverse

from oidc_provider.admin import ClientForm
from oidc_provider.lib.utils.logout import SESSION_CLIENTS_KEY
from oidc_provider.lib.utils.logout import SESSION_SID_KEY
from oidc_provider.lib.utils.logout import validate_logout_uri
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.models import Client
from oidc_provider.tests.app.utils import FAKE_NONCE
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import RegistrationView

ISSUER = "http://localhost:8000/openid"


class FrontChannelLogoutTestCase(TestCase):
    """
    See https://openid.net/specs/openid-connect-frontchannel-1_0.html
    """

    def setUp(self):
        call_command("creatersakey")
        self.user = create_fake_user()
        self.client.force_login(self.user)
        self.oidc_client = create_fake_client("code", require_consent=False)
        self.oidc_client.frontchannel_logout_uri = "http://example.com/frontchannel-logout"
        self.oidc_client.frontchannel_logout_session_required = True
        self.oidc_client.post_logout_redirect_uris = ["http://example.com/bye"]
        self.oidc_client.save()

    def _login(self, oidc_client, response_type="code"):
        """Authorize the client and return the ID Token claims and the encoded ID Token."""
        response = self.client.get(
            reverse("oidc_provider:authorize"),
            {
                "client_id": oidc_client.client_id,
                "redirect_uri": oidc_client.redirect_uris[0],
                "response_type": response_type,
                "scope": "openid email",
                "state": "abc",
                "nonce": FAKE_NONCE,
            },
        )
        self.assertEqual(response.status_code, 302)
        location = urlsplit(response.headers["Location"])
        if response_type != "code":
            id_token = parse_qs(location.fragment)["id_token"][0]
            return decode_id_token(id_token, oidc_client), id_token

        code = parse_qs(location.query)["code"][0]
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
        dic = json.loads(response.content.decode("utf-8"))
        self.refresh_token = dic["refresh_token"]
        return decode_id_token(dic["id_token"], oidc_client), dic["id_token"]

    def test_id_token_has_sid(self):
        claims, _ = self._login(self.oidc_client)

        self.assertEqual(claims["sid"], self.client.session[SESSION_SID_KEY])
        self.assertEqual(self.client.session[SESSION_CLIENTS_KEY], [self.oidc_client.client_id])

    def test_implicit_id_token_has_sid(self):
        self.oidc_client.response_types.clear()
        self.oidc_client.response_types.add(*create_fake_client("id_token").response_types.all())

        claims, _ = self._login(self.oidc_client, response_type="id_token")

        self.assertEqual(claims["sid"], self.client.session[SESSION_SID_KEY])

    def test_refreshed_id_token_keeps_sid(self):
        claims, _ = self._login(self.oidc_client)

        response = self.client.post(
            reverse("oidc_provider:token"),
            {
                "client_id": self.oidc_client.client_id,
                "client_secret": self.oidc_client.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": self.refresh_token,
            },
        )
        dic = json.loads(response.content.decode("utf-8"))
        self.assertEqual(decode_id_token(dic["id_token"], self.oidc_client)["sid"], claims["sid"])

    def test_same_sid_for_every_client_in_the_session(self):
        other = create_fake_client("code", require_consent=False)
        other.backchannel_logout_uri = "http://example.com/backchannel-logout"
        other.save()

        claims, _ = self._login(self.oidc_client)
        other_claims, _ = self._login(other)

        self.assertEqual(claims["sid"], other_claims["sid"])
        self.assertEqual(
            self.client.session[SESSION_CLIENTS_KEY],
            [self.oidc_client.client_id, other.client_id],
        )

    def test_clients_without_logout_uri_are_unchanged(self):
        other = create_fake_client("code", require_consent=False)

        claims, _ = self._login(other)

        self.assertNotIn("sid", claims)
        self.assertNotIn(SESSION_SID_KEY, self.client.session)
        self.assertNotIn(SESSION_CLIENTS_KEY, self.client.session)

    def test_logout_loads_frontchannel_logout_uri(self):
        claims, id_token = self._login(self.oidc_client)

        response = self.client.get(
            reverse("oidc_provider:end-session"),
            {
                "id_token_hint": id_token,
                "post_logout_redirect_uri": "http://example.com/bye",
                "state": "xyz",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "oidc_provider/end_session_frontchannel.html")
        self.assertIn("no-store", response["Cache-Control"])
        uri = "http://example.com/frontchannel-logout?" + urlencode(
            {"iss": ISSUER, "sid": claims["sid"]}
        )
        self.assertEqual(response.context["logout_uris"], [uri])
        self.assertEqual(response.context["next_page"], "http://example.com/bye?state=xyz")
        self.assertContains(response, '<iframe src="{}"'.format(uri.replace("&", "&amp;")))
        self.assertContains(response, 'href="http://example.com/bye?state=xyz"')
        # The user is logged out, and the session forgets the clients.
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertNotIn(SESSION_CLIENTS_KEY, self.client.session)

    def test_logout_without_session_required(self):
        self.oidc_client.frontchannel_logout_session_required = False
        self.oidc_client.save()
        _, id_token = self._login(self.oidc_client)

        response = self.client.get(
            reverse("oidc_provider:end-session"), {"id_token_hint": id_token}
        )

        self.assertEqual(
            response.context["logout_uris"], ["http://example.com/frontchannel-logout"]
        )

    def test_logout_notifies_every_client_in_the_session(self):
        other = create_fake_client("code", require_consent=False)
        other.frontchannel_logout_uri = "http://example.com/other-logout"
        other.save()
        unrelated = create_fake_client("code", require_consent=False)
        unrelated.frontchannel_logout_uri = "http://example.com/unrelated-logout"
        unrelated.save()

        _, id_token = self._login(self.oidc_client)
        self._login(other)

        response = self.client.get(
            reverse("oidc_provider:end-session"), {"id_token_hint": id_token}
        )

        uris = response.context["logout_uris"]
        self.assertEqual(len(uris), 2)
        self.assertTrue(uris[0].startswith("http://example.com/frontchannel-logout?"))
        self.assertEqual(uris[1], "http://example.com/other-logout")

    def test_logout_without_post_logout_redirect_uri(self):
        self.oidc_client.post_logout_redirect_uris = []
        self.oidc_client.save()
        _, id_token = self._login(self.oidc_client)

        response = self.client.get(
            reverse("oidc_provider:end-session"), {"id_token_hint": id_token}
        )

        self.assertTemplateUsed(response, "oidc_provider/end_session_frontchannel.html")
        self.assertIsNone(response.context["next_page"])
        self.assertNotContains(response, 'oidc-continue" href')
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_logout_from_prompt(self):
        self._login(self.oidc_client)

        response = self.client.post(
            reverse("oidc_provider:end-session-prompt")
            + "?"
            + urlencode({"client_id": self.oidc_client.client_id}),
            {"allow": "1"},
        )

        self.assertTemplateUsed(response, "oidc_provider/end_session_frontchannel.html")
        # The prompt never redirects back to the client (RP-Initiated Logout 1.0, 3 and 4).
        self.assertIsNone(response.context["next_page"])
        self.assertEqual(len(response.context["logout_uris"]), 1)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_logout_denied_from_prompt_notifies_nobody(self):
        self._login(self.oidc_client)

        response = self.client.post(
            reverse("oidc_provider:end-session-prompt")
            + "?"
            + urlencode({"client_id": self.oidc_client.client_id}),
        )

        self.assertTemplateUsed(response, "oidc_provider/end_session_failed.html")
        self.assertIn("_auth_user_id", self.client.session)

    def test_logout_without_logged_in_clients_is_unchanged(self):
        # Only clients without a logout URI were used: the existing pages are kept.
        other = create_fake_client("code", require_consent=False)
        _, id_token = self._login(other)

        response = self.client.get(
            reverse("oidc_provider:end-session"), {"id_token_hint": id_token}
        )
        self.assertTemplateUsed(response, "oidc_provider/end_session_completed.html")
        self.assertNotIn("_auth_user_id", self.client.session)

        other.post_logout_redirect_uris = ["http://example.com/bye"]
        other.save()
        self.client.force_login(self.user)
        _, id_token = self._login(other)

        response = self.client.get(
            reverse("oidc_provider:end-session"),
            {"id_token_hint": id_token, "post_logout_redirect_uri": "http://example.com/bye"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "http://example.com/bye")

    def test_deleted_client_is_skipped(self):
        _, id_token = self._login(self.oidc_client)
        other = create_fake_client("code", require_consent=False)
        other.frontchannel_logout_uri = "http://example.com/other-logout"
        other.save()
        self._login(other)
        other.delete()

        response = self.client.get(
            reverse("oidc_provider:end-session"), {"id_token_hint": id_token}
        )

        self.assertEqual(len(response.context["logout_uris"]), 1)

    @patch("oidc_provider.lib.utils.logout.send_backchannel_logout_request")
    def test_frontchannel_only_client_gets_no_logout_token(self, send):
        _, id_token = self._login(self.oidc_client)

        self.client.get(reverse("oidc_provider:end-session"), {"id_token_hint": id_token})

        send.assert_not_called()


class FrontChannelLogoutMetadataTestCase(TestCase):
    def test_discovery(self):
        request = RequestFactory().get(reverse("oidc_provider:provider-info"))
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))

        self.assertTrue(dic["frontchannel_logout_supported"])
        self.assertTrue(dic["frontchannel_logout_session_supported"])
        self.assertIn("sid", dic["claims_supported"])

    def test_validate_logout_uri(self):
        redirect_uris = ["https://app.example.com/callback"]
        name = "frontchannel_logout_uri"

        for uri in (
            "https://app.example.com/logout",
            "https://app.example.com:443/logout?x=1",
            "HTTPS://APP.EXAMPLE.COM/logout",
        ):
            self.assertIsNone(validate_logout_uri(uri, name, "public", redirect_uris), uri)

        for uri in (
            "https://other.example.com/logout",
            "https://app.example.com:8443/logout",
            "http://app.example.com/logout",
            "https://app.example.com/logout#frag",
            "app.example.com/logout",
            "ftp://app.example.com/logout",
        ):
            self.assertIsNotNone(validate_logout_uri(uri, name, "public", redirect_uris), uri)

        # http is only allowed for confidential clients.
        self.assertIsNone(
            validate_logout_uri(
                "http://app.example.com/logout",
                name,
                "confidential",
                ["http://app.example.com/callback"],
            )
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
                "frontchannel_logout_uri": "https://app.example.com/logout",
                "frontchannel_logout_session_required": True,
            }
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(dic["frontchannel_logout_uri"], "https://app.example.com/logout")
        self.assertTrue(dic["frontchannel_logout_session_required"])
        self.assertNotIn("backchannel_logout_uri", dic)
        client = Client.objects.get(client_id=dic["client_id"])
        self.assertEqual(client.frontchannel_logout_uri, "https://app.example.com/logout")
        self.assertTrue(client.frontchannel_logout_session_required)

    def test_registration_without_logout_metadata(self):
        _, dic = self._register({"redirect_uris": ["https://app.example.com/callback"]})

        self.assertNotIn("frontchannel_logout_uri", dic)
        self.assertNotIn("frontchannel_logout_session_required", dic)

    def test_registration_rejects_invalid_metadata(self):
        for metadata in (
            {"frontchannel_logout_uri": "https://other.example.com/logout"},
            {"frontchannel_logout_uri": "https://app.example.com/logout#x"},
            {"frontchannel_logout_uri": ["https://app.example.com/logout"]},
            {"frontchannel_logout_session_required": "yes"},
        ):
            metadata["redirect_uris"] = ["https://app.example.com/callback"]
            response, dic = self._register(metadata)
            self.assertEqual(response.status_code, 400, metadata)
            self.assertEqual(dic["error"], "invalid_client_metadata")

    def test_admin_form(self):
        data = {
            "name": "App",
            "client_type": "public",
            "client_id": "123456",
            "client_secret": "",
            "jwt_alg": "RS256",
            "_redirect_uris": "https://app.example.com/callback",
            "_post_logout_redirect_uris": "",
            "_scope": "",
            "frontchannel_logout_uri": "https://other.example.com/logout",
        }
        form = ClientForm(data=data)
        self.assertFalse(form.is_valid())
        self.assertIn("frontchannel_logout_uri", form.errors)

        data["frontchannel_logout_uri"] = "https://app.example.com/logout"
        form = ClientForm(data=data)
        self.assertNotIn("frontchannel_logout_uri", form.errors)

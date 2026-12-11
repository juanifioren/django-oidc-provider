from unittest.mock import patch

try:
    from urllib import urlencode
except ImportError:
    from urllib.parse import urlencode

import jwt
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

try:
    from django.urls import reverse
except ImportError:
    from django.core.urlresolvers import reverse

from oidc_provider.lib.utils.token import create_id_token
from oidc_provider.lib.utils.token import create_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user


class EndSessionTestCase(TestCase):
    """
    See: http://openid.net/specs/openid-connect-session-1_0.html#RPLogout
    """

    def setUp(self):
        call_command("creatersakey")
        self.user = create_fake_user()
        self.client.force_login(self.user)

        # Create a client with a custom logout URL.
        self.oidc_client = create_fake_client("id_token")
        self.url_logout = "http://example.com/logged-out/"
        self.oidc_client.post_logout_redirect_uris = [self.url_logout]
        self.oidc_client.save()

        # Create a valid ID Token for the user.
        token = create_token(self.user, self.oidc_client, [])
        id_token_dic = create_id_token(token=token, user=self.user, aud=self.oidc_client.client_id)
        self.id_token = encode_id_token(id_token_dic, self.oidc_client)

        self.url = reverse("oidc_provider:end-session")
        self.url_prompt = reverse("oidc_provider:end-session-prompt")

    def test_id_token_hint_not_present_user_prompted(self):
        response = self.client.get(self.url)
        # We should display a logout consent prompt if id_token_hint parameter is not present.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_prompt)
        # User still logged in.
        self.assertIn("_auth_user_id", self.client.session)

    @patch("oidc_provider.views.after_end_session_hook")
    def test_id_token_hint_is_present_user_redirected_to_client_logout_url(
        self, after_end_session_hook
    ):
        query_params = {
            "id_token_hint": self.id_token,
        }
        response = self.client.get(self.url, query_params)
        # ID Token is valid so user was redirected to registered uri.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_logout)
        # User logged out.
        self.assertNotIn("_auth_user_id", self.client.session)
        # End session hook should be called.
        self.assertTrue(after_end_session_hook.called)
        self.assertTrue(after_end_session_hook.call_count == 1)

    @patch("oidc_provider.views.after_end_session_hook")
    def test_id_token_hint_is_present_user_redirected_to_client_logout_url_with_post(
        self, after_end_session_hook
    ):
        data = {
            "id_token_hint": self.id_token,
        }
        response = self.client.post(self.url, data)
        # ID Token is valid so user was
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_logout)
        # User logged out.
        self.assertNotIn("_auth_user_id", self.client.session)
        # End session hook should be called.
        self.assertTrue(after_end_session_hook.called)
        self.assertTrue(after_end_session_hook.call_count == 1)

    def test_state_is_present_and_being_passed_to_logout_url(self):
        query_params = {
            "id_token_hint": self.id_token,
            "state": "ABCDE",
        }
        response = self.client.get(self.url, query_params)
        # Let's ensure state is being passed to the logout url.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.headers["Location"], "{0}?state={1}".format(self.url_logout, "ABCDE")
        )

    def test_post_logout_uri_not_in_client_urls(self):
        query_params = {
            "id_token_hint": self.id_token,
            "post_logout_redirect_uri": "http://other.com/bye/",
        }
        response = self.client.get(self.url, query_params)
        # We prompt the user since the post logout url is not from client urls.
        # Also ensure client_id is present since we could validate id_token_hint.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.headers["Location"],
            "{0}?client_id={1}".format(self.url_prompt, self.oidc_client.client_id),
        )

    def test_prompt_view_redirecting_to_client_post_logout_since_user_unauthenticated(self):
        self.client.logout()
        query_params = {
            "client_id": self.oidc_client.client_id,
        }
        response = self.client.get(self.url_prompt, query_params)
        # Since user is unauthenticated on the backend, we send it back to client post logout
        # registered uri.
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_logout)

    def test_prompt_view_show_completed_since_user_unauthenticated_and_no_client(self):
        self.client.logout()
        response = self.client.get(self.url_prompt)
        # Since user is unauthenticated and no client information is present, we just show
        # a page explaining session is closed already.
        self.assertContains(
            response,
            "You've been logged out.",
            status_code=200,
            html=True,
        )

    def test_prompt_view_displaying_logout_decision_form_to_user(self):
        query_params = {
            "client_id": self.oidc_client.client_id,
        }
        response = self.client.get(self.url_prompt, query_params)
        # User is prompted to logout with client information displayed.
        self.assertContains(
            response,
            "<p>Hi <strong>johndoe@example.com</strong>, are you sure you want to log out from <strong>Some Client</strong> app?</p>",  # noqa
            status_code=200,
            html=True,
        )

    def test_prompt_view_displaying_logout_decision_form_to_user_no_client(self):
        response = self.client.get(self.url_prompt)
        # User is prompted to logout without client information displayed.
        self.assertContains(
            response,
            "<p>Hi <strong>johndoe@example.com</strong>, are you sure you want to log out?</p>",
            status_code=200,
            html=True,
        )

    @patch("oidc_provider.views.after_end_session_hook")
    def test_prompt_view_user_logged_out_after_form_allowed(self, after_end_session_hook):
        self.assertIn("_auth_user_id", self.client.session)
        # We want to POST to /end-session-prompt/?client_id=ABC endpoint.
        url_prompt_with_client = (
            self.url_prompt
            + "?"
            + urlencode(
                {
                    "client_id": self.oidc_client.client_id,
                }
            )
        )
        data = {
            "allow": "Anything",  # This means user allowed being logged out.
        }
        response = self.client.post(url_prompt_with_client, data)
        # Ensure user is now logged out and redirected to client post logout uri.
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_logout)
        # End session hook should be called.
        self.assertTrue(after_end_session_hook.called)
        self.assertTrue(after_end_session_hook.call_count == 1)

    @patch("oidc_provider.views.after_end_session_hook")
    def test_prompt_view_user_logged_out_after_form_not_allowed(self, after_end_session_hook):
        self.assertIn("_auth_user_id", self.client.session)
        # We want to POST to /end-session-prompt/?client_id=ABC endpoint.
        url_prompt_with_client = (
            self.url_prompt
            + "?"
            + urlencode(
                {
                    "client_id": self.oidc_client.client_id,
                }
            )
        )
        response = self.client.post(url_prompt_with_client)  # No data.
        # Ensure user is still logged in and redirected to client post logout uri.
        self.assertIn("_auth_user_id", self.client.session)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_logout)
        # End session hook should not be called.
        self.assertFalse(after_end_session_hook.called)

    @patch("oidc_provider.views.after_end_session_hook")
    def test_prompt_view_user_still_logged_in_after_form_not_allowed_no_client(
        self, after_end_session_hook
    ):
        self.assertIn("_auth_user_id", self.client.session)
        response = self.client.post(self.url_prompt)  # No data.
        # Ensure user is still logged in and 404 NOT FOUND was raised.
        self.assertIn("_auth_user_id", self.client.session)
        self.assertContains(
            response,
            "You can now close this window.",
            status_code=200,
            html=True,
        )
        # End session hook should not be called.
        self.assertFalse(after_end_session_hook.called)

    def test_custom_scheme_post_logout_redirect_uri(self):
        """
        Native apps use custom URI schemes, which Django's HttpResponseRedirect
        rejects with DisallowedRedirect (#273).
        """
        native_uri = "com.example.app:/logged-out"
        self.oidc_client.post_logout_redirect_uris = [native_uri]
        self.oidc_client.save()
        prompt_url = self.url_prompt + "?" + urlencode({"client_id": self.oidc_client.client_id})

        # Prompt POST, user allows the logout.
        response = self.client.post(prompt_url, {"allow": "Anything"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], native_uri)

        # Prompt GET, user already logged out.
        response = self.client.get(prompt_url)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], native_uri)

        # End session with id_token_hint and state.
        self.client.force_login(self.user)
        response = self.client.get(
            self.url,
            {
                "id_token_hint": self.id_token,
                "post_logout_redirect_uri": native_uri,
                "state": "ABCDE",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], native_uri + "?state=ABCDE")

    def test_state_keeps_post_logout_redirect_uri_as_registered(self):
        """
        The state is added without rewriting the URI: its own query is kept and
        myapp:///logout keeps its three slashes (#355).
        """
        for uri in ["https://example.com/bye/?lang=en&empty=", "myapp:///logout"]:
            self.client.force_login(self.user)
            self.oidc_client.post_logout_redirect_uris = [uri]
            self.oidc_client.save()

            response = self.client.get(
                self.url,
                {"id_token_hint": self.id_token, "post_logout_redirect_uri": uri, "state": "a b"},
            )

            separator = "&" if "?" in uri else "?"
            self.assertEqual(response.headers["Location"], uri + separator + "state=a+b")

    def _assert_prompted(self, id_token_hint):
        response = self.client.get(self.url, {"id_token_hint": id_token_hint})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url_prompt)
        self.assertIn("_auth_user_id", self.client.session)

    def _id_token(self, user=None, client=None, **claims):
        client = client or self.oidc_client
        user = user or self.user
        token = create_token(user, client, [])
        id_token_dic = create_id_token(token=token, user=user, aud=client.client_id)
        id_token_dic.update(claims)
        return encode_id_token(id_token_dic, client)

    def test_forged_id_token_hint_user_prompted(self):
        # RP-Initiated Logout 1.0 section 2: the OP MUST validate it issued the ID Token.
        id_token_dic = jwt.decode(self.id_token, options={"verify_signature": False})
        forged = jwt.encode(id_token_dic, "attacker-key", algorithm="HS256")
        self._assert_prompted(forged)

    def test_id_token_hint_from_another_issuer_user_prompted(self):
        self._assert_prompted(self._id_token(iss="https://other-op.example"))

    def test_id_token_hint_of_another_user_user_prompted(self):
        other_user = get_user_model().objects.create_user("other", "other@example.com", "x")
        self._assert_prompted(self._id_token(user=other_user))

    def test_malformed_id_token_hint_user_prompted(self):
        self._assert_prompted("not-a-jwt")

    def test_expired_id_token_hint_is_accepted(self):
        response = self.client.get(self.url, {"id_token_hint": self._id_token(exp=1)})
        self.assertEqual(response.headers["Location"], self.url_logout)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_hs256_id_token_hint_is_verified_with_client_secret(self):
        self.oidc_client.jwt_alg = "HS256"
        self.oidc_client.save()
        response = self.client.get(self.url, {"id_token_hint": self._id_token()})
        self.assertEqual(response.headers["Location"], self.url_logout)
        self.assertNotIn("_auth_user_id", self.client.session)

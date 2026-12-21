import json
import time
import uuid
from datetime import datetime
from datetime import timedelta
from html.parser import HTMLParser
from unittest.mock import Mock
from unittest.mock import patch
from urllib.parse import parse_qs
from urllib.parse import quote
from urllib.parse import urlencode
from urllib.parse import urlsplit

import jwt
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import Client as HttpClient
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from freezegun import freeze_time

from oidc_provider import settings
from oidc_provider.lib.endpoints.authorize import AuthorizeEndpoint
from oidc_provider.lib.errors import RedirectUriError
from oidc_provider.lib.utils.authorize import strip_prompt_login
from oidc_provider.lib.utils.token import create_id_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.models import Code
from oidc_provider.models import Token
from oidc_provider.models import UserConsent
from oidc_provider.models import left_half_hash
from oidc_provider.signals import authorization_granted
from oidc_provider.tests.app.utils import FAKE_CODE_CHALLENGE
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.tests.app.utils import is_code_valid
from oidc_provider.views import AuthorizeView
from oidc_provider.views import ProviderInfoView
from oidc_provider.views import TokenView
from oidc_provider.views import userinfo


def get_branded_login_url(client, next_page, request, prompt):
    return f"/login/{client.client_id}/"


def get_recording_login_url(client, next_page, request, prompt):
    return "/login/{}/".format("-".join(sorted(prompt)))


class AuthorizeEndpointMixin:
    def _auth_request(self, method, data=None, is_user_authenticated=False, consent_form=True):
        """
        GET sends an authorization request. POST submits the consent form, which always
        includes the hidden inputs, unless consent_form is False: then it's an
        authorization request sent with POST.
        """
        if data is None:
            data = {}
        url = reverse("oidc_provider:authorize")
        if method.lower() == "post" and consent_form:
            data = dict(data, oidc_consent_form="1")

        if method.lower() == "get":
            query_str = urlencode(data).replace("+", "%20")
            if query_str:
                url += "?" + query_str
            request = self.factory.get(url)
        elif method.lower() == "post":
            request = self.factory.post(url, data=data)
        else:
            raise Exception("Method unsupported for an Authorization Request.")

        # Simulate that the user is logged.
        request.user = self.user if is_user_authenticated else AnonymousUser()

        response = AuthorizeView.as_view()(request)

        return response


class AuthorizationCodeFlowTestCase(TestCase, AuthorizeEndpointMixin):
    """
    Test cases for Authorize Endpoint using Code Flow.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client_code = create_fake_client(response_type="code")
        self.client_with_no_consent = create_fake_client(
            response_type="code", require_consent=False
        )
        self.client_public = create_fake_client(response_type="code", is_public=True)
        self.client_public_with_no_consent = create_fake_client(
            response_type="code", is_public=True, require_consent=False
        )
        self.state = uuid.uuid4().hex
        self.nonce = uuid.uuid4().hex

    def test_missing_parameters(self):
        """
        If the request fails due to a missing, invalid, or mismatching
        redirection URI, or if the client identifier is missing or invalid,
        the authorization server SHOULD inform the resource owner of the error.

        See: https://tools.ietf.org/html/rfc6749#section-4.1.2.1
        """
        response = self._auth_request("get")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(bool(response.content), True)

    def test_invalid_response_type(self):
        """
        The OP informs the RP by using the Error Response parameters defined
        in Section 4.1.2.1 of OAuth 2.0.

        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthError
        """
        # Create an authorize request with an unsupported response_type.
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "something_wrong",
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.has_header("Location"), True)

        # Should be an 'error' component in query.
        self.assertIn("error=unsupported_response_type", response["Location"])

    def test_passing_request_parameters_as_jwt_not_supported(self):
        """
        The OP MUST return the request_not_supported error if the parameter value is a
        Request Object value.

        See: https://openid.net/specs/openid-connect-core-1_0.html#JWTRequests
        """
        # Create an authorize request with an unsupported response_type.
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "request": "eyJhbGciOiJub25lIn0...",
        }

        response = self._auth_request("get", data)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.has_header("Location"), True)

        # Should be an 'error' component in query.
        self.assertIn("error=request_not_supported", response["Location"])

    def test_user_not_logged(self):
        """
        The Authorization Server attempts to Authenticate the End-User by
        redirecting to the login view.

        See: http://openid.net/specs/openid-connect-core-1_0.html#Authenticates
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)

        # Check if user was redirected to the login view.
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])

    def test_user_consent_inputs(self):
        """
        Once the End-User is authenticated, the Authorization Server MUST
        obtain an authorization decision before releasing information to
        the Client.

        See: http://openid.net/specs/openid-connect-core-1_0.html#Consent
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            # PKCE parameters.
            "code_challenge": FAKE_CODE_CHALLENGE,
            "code_challenge_method": "S256",
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        # Check if hidden inputs exists in the form,
        # also if their values are valid.
        input_html = '<input name="{0}" type="hidden" value="{1}" />'

        to_check = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "code_challenge": FAKE_CODE_CHALLENGE,
            "code_challenge_method": "S256",
        }

        for key, value in iter(to_check.items()):
            is_input_ok = input_html.format(key, value) in response.content.decode("utf-8")
            self.assertEqual(is_input_ok, True, msg='Hidden input for "' + key + '" fails.')

    def test_user_consent_response(self):
        """
        First,
        if the user denied the consent we must ensure that
        the error response parameters are added to the query component
        of the Redirection URI.

        Second,
        if the user allow the RP then the server MUST return
        the parameters defined in Section 4.1.2 of OAuth 2.0 [RFC6749]
        by adding them as query parameters to the redirect_uri.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            # PKCE parameters.
            "code_challenge": FAKE_CODE_CHALLENGE,
            "code_challenge_method": "S256",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        # Because user doesn't allow app, SHOULD exists an error parameter
        # in the query.
        self.assertIn("error=", response["Location"], msg="error param is missing in query.")
        self.assertIn(
            "access_denied", response["Location"], msg='"access_denied" code is missing in query.'
        )

        # Simulate user authorization.
        data["allow"] = "Accept"  # Will be the value of the button.

        response = self._auth_request("post", data, is_user_authenticated=True)

        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_code
        )
        self.assertEqual(is_code_ok, True, msg="Code returned is invalid.")

        # Check if the state is returned.
        state = (response["Location"].split("state="))[1].split("&")[0]
        self.assertEqual(state, self.state, msg="State change or is missing.")

    def test_code_stores_redirect_uri(self):
        """
        The code remembers the redirect_uri of the request, so the token endpoint can
        check it's the same one (RFC 6749 section 4.1.3).
        """
        redirect_uri = "http://example.com/other"
        self.client_code.redirect_uris = [self.client_code.default_redirect_uri, redirect_uri]
        self.client_code.save()
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        code = parse_qs(urlsplit(response["Location"]).query)["code"][0]
        self.assertEqual(Code.objects.get(code=code).redirect_uri, redirect_uri)

    def test_user_consent_skipped(self):
        """
        If users previously gave consent to some client (for a specific
        list of scopes) and because they might be prompted for the same
        authorization multiple times, the server skip it.
        """
        data = {
            "client_id": self.client_with_no_consent.client_id,
            "redirect_uri": self.client_with_no_consent.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "allow": "Accept",
        }

        request = self.factory.post(reverse("oidc_provider:authorize"), data=data)
        # Simulate that the user is logged.
        request.user = self.user

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("code", response["Location"], msg="Code is missing in the returned url.")

        response = self._auth_request("post", data, is_user_authenticated=True)

        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_with_no_consent
        )
        self.assertEqual(is_code_ok, True, msg="Code returned is invalid.")

        del data["allow"]
        response = self._auth_request("get", data, is_user_authenticated=True)

        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_with_no_consent
        )
        self.assertEqual(is_code_ok, True, msg="Code returned is invalid or missing.")

    def test_response_uri_is_properly_constructed(self):
        """
        Check that the redirect_uri matches the one configured for the client.
        Only 'state' and 'code' should be appended.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        parsed = urlsplit(response["Location"])
        params = parse_qs(parsed.query or parsed.fragment)
        state = params["state"][0]
        self.assertEqual(self.state, state, msg="State returned is invalid or missing")

        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_code
        )
        self.assertTrue(is_code_ok, msg="Code returned is invalid or missing")

        self.assertEqual(
            set(params.keys()),
            {"state", "code"},
            msg="More than state or code appended as query params",
        )

        self.assertTrue(
            response["Location"].startswith(self.client_code.default_redirect_uri),
            msg="Different redirect_uri returned",
        )

    def test_unknown_redirect_uris_are_rejected(self):
        """
        If a redirect_uri is not registered with the client the request must be rejected.
        See http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest.
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": "http://neverseenthis.com",
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)
        self.assertIn(
            RedirectUriError.error, response.content.decode("utf-8"), msg="No redirect_uri error"
        )

    def test_manipulated_redirect_uris_are_rejected(self):
        """
        If a redirect_uri does not exactly match the registered uri it must be rejected.
        See http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest.
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": self.client_code.default_redirect_uri + "?some=query",
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)
        self.assertIn(
            RedirectUriError.error, response.content.decode("utf-8"), msg="No redirect_uri error"
        )

    def test_public_client_auto_approval(self):
        """
        Disabling require_consent is an administrative consent decision, so it
        also applies to public clients using Authorization Code.
        See: https://github.com/juanifioren/django-oidc-provider/issues/459
        """
        data = {
            "client_id": self.client_public_with_no_consent.client_id,
            "response_type": "code",
            "redirect_uri": self.client_public_with_no_consent.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertEqual(response.status_code, 302)
        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_public_with_no_consent
        )
        self.assertTrue(is_code_ok, msg="Code returned is invalid or missing.")

    def test_authorization_granted_signal(self):
        """
        authorization_granted is sent whenever the user is redirected back with a
        response: after accepting consent and when consent is skipped.
        See: https://github.com/juanifioren/django-oidc-provider/issues/450
        """
        received = []

        def receiver(sender, **kwargs):
            received.append(kwargs)

        authorization_granted.connect(receiver)
        self.addCleanup(authorization_granted.disconnect, receiver)

        # Consent skipped: no consent page, so user_accept_consent is not sent.
        data = {
            "client_id": self.client_public_with_no_consent.client_id,
            "response_type": "code",
            "redirect_uri": self.client_public_with_no_consent.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }
        with self.assertLogs("oidc_provider.views", "INFO") as logs:
            self._auth_request("get", data, is_user_authenticated=True)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["user"], self.user)
        self.assertEqual(received[0]["client"], self.client_public_with_no_consent)
        self.assertEqual(received[0]["scope"], ["openid", "email"])
        self.assertEqual(received[0]["response_type"], "code")
        self.assertIn("Authorization granted", logs.output[0])

        # Consent accepted.
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "allow": "Accept",
        }
        self._auth_request("post", data, is_user_authenticated=True)
        self.assertEqual(len(received), 2)
        self.assertEqual(received[1]["client"], self.client_code)

        # Consent declined: not sent.
        del data["allow"]
        self._auth_request("post", data, is_user_authenticated=True)
        self.assertEqual(len(received), 2)

    def test_public_client_auto_approval_prompt_consent_still_asks(self):
        """
        prompt=consent forces the consent screen even if the client does not
        require consent.
        """
        data = {
            "client_id": self.client_public_with_no_consent.client_id,
            "response_type": "code",
            "redirect_uri": self.client_public_with_no_consent.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "consent",
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn("Request for Permission", response.content.decode("utf-8"))

    def test_public_client_consent_is_not_reused(self):
        """
        A public client using Authorization Code cannot prove it is the client
        the user approved before, so previous consent is not reused.
        See: https://www.rfc-editor.org/rfc/rfc8252#section-8.6
        """
        data = {
            "client_id": self.client_public.client_id,
            "response_type": "code",
            "redirect_uri": self.client_public.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }
        self.assertTrue(self.client_public.reuse_consent)

        # The user accepts once, which stores a UserConsent.
        response = self._auth_request(
            "post", dict(data, allow="Accept"), is_user_authenticated=True
        )
        self.assertTrue(is_code_valid(response["Location"], self.user, self.client_public))
        self.assertTrue(
            UserConsent.objects.filter(user=self.user, client=self.client_public).exists()
        )

        # The next request still asks for consent.
        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn("Request for Permission", response.content.decode("utf-8"))

    def test_prompt_none_parameter(self):
        """
        Specifies whether the Authorization Server prompts the End-User for
        reauthentication and consent.
        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "none",
        }

        response = self._auth_request("get", data)

        # An error is returned if an End-User is not already authenticated.
        self.assertIn("login_required", response["Location"])

        response = self._auth_request("get", data, is_user_authenticated=True)

        # An error is returned if the Client does not have pre-configured
        # consent for the requested Claims.
        self.assertIn("consent_required", response["Location"])

    @patch("oidc_provider.views.django_user_logout")
    def test_prompt_login_parameter(self, logout_patched):
        """
        Specifies whether the Authorization Server prompts the End-User for
        reauthentication and consent.
        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "login",
        }

        response = self._auth_request("get", data)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        self.assertNotIn(
            quote("prompt=login"),
            response["Location"],
            "Found prompt=login, this leads to infinite login loop.",
        )

        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        logout_patched.assert_called_once()
        self.assertNotIn(
            quote("prompt=login"),
            response["Location"],
            "Found prompt=login, this leads to infinite login loop.",
        )

    def test_prompt_login_none_parameter(self):
        """
        Specifies whether the Authorization Server prompts the End-User for
        reauthentication and consent.
        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "login none",
        }

        response = self._auth_request("get", data)
        self.assertIn("login_required", response["Location"])

        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn("login_required", response["Location"])

    @patch("oidc_provider.views.django_user_logout")
    def test_prompt_select_account_parameter(self, logout_patched):
        """
        prompt=select_account asks the user to pick an account again: the user is
        logged out and sent to the login page. With prompt=none it returns
        account_selection_required.
        See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "select_account",
        }

        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        logout_patched.assert_called_once()
        self.assertNotIn(
            quote("select_account"),
            response["Location"],
            "Found prompt=select_account, this leads to infinite login loop.",
        )

        response = self._auth_request("get", data)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        self.assertNotIn(quote("select_account"), response["Location"])

        data["prompt"] = "none select_account"
        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn("error=account_selection_required", response["Location"])
        self.assertTrue(response["Location"].startswith(self.client_code.default_redirect_uri))

    def test_prompt_select_account_ends_after_login(self):
        """
        After logging in, the user goes on to consent instead of being sent to the
        login page again (#388).
        """
        self.client.force_login(self.user)
        url = (
            reverse("oidc_provider:authorize")
            + "?"
            + urlencode(
                {
                    "client_id": self.client_code.client_id,
                    "response_type": "code",
                    "redirect_uri": self.client_code.default_redirect_uri,
                    "scope": "openid email",
                    "state": self.state,
                    "prompt": "select_account consent",
                }
            )
        )

        response = self.client.get(url)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        next_page = parse_qs(urlsplit(response["Location"]).query)["next"][0]
        self.assertIn("consent", parse_qs(urlsplit(next_page).query)["prompt"][0])

        self.client.force_login(self.user)
        response = self.client.get(next_page)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, settings.get("OIDC_TEMPLATES")["authorize"])

    @patch("oidc_provider.views.render")
    def test_prompt_consent_parameter(self, render_patched):
        """
        Specifies whether the Authorization Server prompts the End-User for
        reauthentication and consent.
        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "consent",
        }

        response = self._auth_request("get", data)
        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])

        response = self._auth_request("get", data, is_user_authenticated=True)
        render_patched.assert_called_once()
        self.assertTrue(render_patched.call_args[0][1], settings.get("OIDC_TEMPLATES")["authorize"])

    def test_prompt_consent_none_parameter(self):
        """
        Specifies whether the Authorization Server prompts the End-User for
        reauthentication and consent.
        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "consent none",
        }

        response = self._auth_request("get", data)
        self.assertIn("login_required", response["Location"])

        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn("consent_required", response["Location"])

    @patch("oidc_provider.views.django_user_logout")
    @freeze_time("2024-01-20 00:00:00", tz_offset=0, as_kwarg="frozen_time")
    def test_max_age_should_re_authenticate_user(self, logout_patched, frozen_time):
        """
        Authentication age is greater than the max_age value present in the
        Authorization request, the OP MUST attempt to actively re-authenticate the End-User.
        See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        self.user.last_login = datetime.now()
        self.user.save()

        frozen_time.move_to("2024-01-20 00:15:00")

        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "max_age": "600",
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn(settings.get("OIDC_LOGIN_URL"), response["Location"])
        logout_patched.assert_called_once()

    @patch("oidc_provider.views.django_user_logout")
    @freeze_time("2024-01-20 00:00:00", tz_offset=0, as_kwarg="frozen_time")
    def test_max_age_with_prompt_none_returns_login_required(self, logout_patched, frozen_time):
        """
        With prompt=none the OP must not show a login page, so an expired max_age
        returns login_required and keeps the session (OIDC Core 3.1.2.1).
        """
        self.user.last_login = datetime.now()
        self.user.save()

        frozen_time.move_to("2024-01-20 00:15:00")

        data = {
            "client_id": self.client_code.client_id,
            "response_type": "code",
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "max_age": "600",
            "prompt": "none",
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn("error=login_required", response["Location"])
        self.assertTrue(response["Location"].startswith(self.client_code.default_redirect_uri))
        logout_patched.assert_not_called()

    def test_post_with_invalid_client_or_redirect_uri_renders_error_page(self):
        base = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "allow": "Accept",
        }
        for override in ({"client_id": "unknown"}, {"redirect_uri": "http://evil.example/"}):
            response = self._auth_request("post", {**base, **override}, is_user_authenticated=True)
            self.assertEqual(response.status_code, 200, override)
            self.assertNotIn("Location", response)

    def test_post_without_session_redirects_to_login(self):
        """
        If the session ends on the consent page, Accept sends the user to log in
        and then back to the consent page with the same parameters.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
            "csrfmiddlewaretoken": "x",
            "allow": "Accept",
        }

        response = self._auth_request("post", data)

        location = response["Location"]
        self.assertTrue(location.startswith(settings.get("OIDC_LOGIN_URL")))
        next_page = parse_qs(urlsplit(location).query)["next"][0]
        params = parse_qs(urlsplit(next_page).query)
        self.assertEqual(params["client_id"], [self.client_code.client_id])
        self.assertEqual(params["state"], [self.state])
        self.assertNotIn("allow", params)
        self.assertNotIn("csrfmiddlewaretoken", params)
        self.assertFalse(UserConsent.objects.exists())

    @freeze_time("2024-01-20 00:00:00", tz_offset=0, as_kwarg="frozen_time")
    @patch("oidc_provider.views.render")
    @patch("oidc_provider.views.django_user_logout")
    def test_max_age_should_not_re_authenticate_user(
        self, logout_patched, render_patched, frozen_time
    ):
        self.user.last_login = datetime.now()
        self.user.save()

        frozen_time.move_to("2024-01-20 00:08:00")

        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "max_age": "600",
        }

        self._auth_request("get", data, is_user_authenticated=True)

        logout_patched.assert_not_called()
        render_patched.assert_called_once()
        self.assertTrue(render_patched.call_args[0][1], settings.get("OIDC_TEMPLATES")["authorize"])

    @override_settings(
        OIDC_GET_LOGIN_URL="oidc_provider.tests.cases.test_authorize_endpoint.get_branded_login_url"
    )
    def test_get_login_url_hook_chooses_login_url(self):
        """
        OIDC_GET_LOGIN_URL receives the client, the next page and the request,
        and the user is sent to the login URL it returns.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)

        self.assertEqual(response.status_code, 302)
        location = urlsplit(response["Location"])
        self.assertEqual(location.path, f"/login/{self.client_code.client_id}/")
        next_page = parse_qs(location.query)["next"][0]
        self.assertEqual(parse_qs(urlsplit(next_page).query)["state"], [self.state])

    @override_settings(
        OIDC_GET_LOGIN_URL="oidc_provider.tests.cases.test_authorize_endpoint.get_recording_login_url"
    )
    @patch("oidc_provider.views.django_user_logout")
    def test_get_login_url_hook_receives_prompt(self, logout_patched):
        """
        The hook gets the prompt values, so the login page can tell
        prompt=login from prompt=select_account.
        """
        for prompt in ("login", "select_account"):
            with self.subTest(prompt=prompt):
                data = {
                    "client_id": self.client_code.client_id,
                    "redirect_uri": self.client_code.default_redirect_uri,
                    "response_type": "code",
                    "scope": "openid email",
                    "state": self.state,
                    "prompt": prompt,
                }

                response = self._auth_request("get", data, is_user_authenticated=True)

                self.assertEqual(response.status_code, 302)
                self.assertEqual(urlsplit(response["Location"]).path, f"/login/{prompt}/")

    def test_login_url_defaults_to_oidc_login_url(self):
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data)

        self.assertTrue(response["Location"].startswith(settings.get("OIDC_LOGIN_URL")))

    def test_strip_prompt_login(self):
        """
        Test for helper method test_strip_prompt_login.
        """
        # Original paths
        path0 = "http://idp.com/?prompt=login"
        path1 = "http://idp.com/?prompt=consent login none"
        path2 = "http://idp.com/?response_type=code&client" + "_id=112233&prompt=consent login"
        path3 = (
            "http://idp.com/?response_type=code&client"
            + "_id=112233&prompt=login none&redirect_uri"
            + "=http://localhost:8000"
        )

        self.assertNotIn("prompt", strip_prompt_login(path0))

        self.assertIn("prompt", strip_prompt_login(path1))
        self.assertIn("consent", strip_prompt_login(path1))
        self.assertIn("none", strip_prompt_login(path1))
        self.assertNotIn("login", strip_prompt_login(path1))

        self.assertIn("prompt", strip_prompt_login(path2))
        self.assertIn("consent", strip_prompt_login(path1))
        self.assertNotIn("login", strip_prompt_login(path2))

        path4 = "http://idp.com/?prompt=select_account"
        path5 = "http://idp.com/?prompt=consent select_account login"
        self.assertNotIn("prompt", strip_prompt_login(path4))
        self.assertIn("consent", strip_prompt_login(path5))
        self.assertNotIn("select_account", strip_prompt_login(path5))
        self.assertNotIn("login", strip_prompt_login(path5))

        self.assertIn("prompt", strip_prompt_login(path3))
        self.assertIn("none", strip_prompt_login(path3))
        self.assertNotIn("login", strip_prompt_login(path3))

    def test_client_id_with_null_char_are_rejected(self):
        """
        Test that client_id parameters containing unexpected characters and
        are properly sanitized and to not cause database errors.
        """
        data = {
            "client_id": "Hello\0World",
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "prompt": "none",
        }

        response = self._auth_request("get", data)

        self.assertEqual(response.status_code, 200)

        self.assertIn("Client ID Error", response.content.decode("utf-8"))


class AuthorizationImplicitFlowTestCase(TestCase, AuthorizeEndpointMixin):
    """
    Test cases for Authorization Endpoint using Implicit Flow.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client_code = create_fake_client(response_type="id_token token")
        self.client_public = create_fake_client(response_type="id_token token", is_public=True)
        self.client_public_no_consent = create_fake_client(
            response_type="id_token token", is_public=True, require_consent=False
        )
        self.client_no_access = create_fake_client(response_type="id_token")
        self.client_public_no_access = create_fake_client(response_type="id_token", is_public=True)
        self.client_multiple_response_types = create_fake_client(
            response_type=("id_token", "id_token token")
        )
        self.state = uuid.uuid4().hex
        self.nonce = uuid.uuid4().hex

    def test_missing_nonce(self):
        """
        The `nonce` parameter is REQUIRED if you use the Implicit Flow.
        """
        data = {
            "client_id": self.client_code.client_id,
            "response_type": next(self.client_code.response_type_values()),
            "redirect_uri": self.client_code.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
        }

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn("#error=invalid_request", response["Location"])
        self.assertIn("nonce%20is%20required", response["Location"])

    def test_idtoken_token_response(self):
        """
        Implicit client requesting `id_token token` receives both id token
        and access token as the result of the authorization request.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": next(self.client_code.response_type_values()),
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

        # same for public client
        data["client_id"] = (self.client_public.client_id,)
        data["redirect_uri"] = (self.client_public.default_redirect_uri,)
        data["response_type"] = (next(self.client_public.response_type_values()),)

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

    def test_idtoken_response(self):
        """
        Implicit client requesting `id_token` receives
        only an id token as the result of the authorization request.
        """
        data = {
            "client_id": self.client_no_access.client_id,
            "redirect_uri": self.client_no_access.default_redirect_uri,
            "response_type": next(self.client_no_access.response_type_values()),
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertNotIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

        # same for public client
        data["client_id"] = (self.client_public_no_access.client_id,)
        data["redirect_uri"] = (self.client_public_no_access.default_redirect_uri,)
        data["response_type"] = (next(self.client_public_no_access.response_type_values()),)

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertNotIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

    def _implicit_id_token(self, client, scope="openid email"):
        data = {
            "client_id": client.client_id,
            "redirect_uri": client.default_redirect_uri,
            "response_type": next(client.response_type_values()),
            "scope": scope,
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }
        response = self._auth_request("post", data, is_user_authenticated=True)
        fragment = parse_qs(urlsplit(response["Location"]).fragment)
        return jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

    def test_idtoken_response_includes_scope_claims(self):
        """
        When no Access Token is issued (response_type=id_token), the claims of the
        requested scopes are returned in the ID Token.

        See: https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims
        """
        id_token = self._implicit_id_token(self.client_no_access)

        self.assertEqual(id_token["email"], "johndoe@example.com")
        # Only the requested scopes.
        self.assertNotIn("given_name", id_token)

    def test_idtoken_token_response_keeps_claims_in_userinfo(self):
        # With an Access Token the claims come from the UserInfo Endpoint, as before.
        id_token = self._implicit_id_token(self.client_code)

        self.assertNotIn("email", id_token)

    def test_idtoken_token_at_hash(self):
        """
        Implicit client requesting `id_token token` receives
        `at_hash` in `id_token`.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": next(self.client_code.response_type_values()),
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("id_token", response["Location"])

        # obtain `id_token` portion of Location
        components = urlsplit(response["Location"])
        fragment = parse_qs(components[4])
        id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

        self.assertIn("at_hash", id_token)

    def test_idtoken_at_hash(self):
        """
        Implicit client requesting `id_token` should not receive
        `at_hash` in `id_token`.
        """
        data = {
            "client_id": self.client_no_access.client_id,
            "redirect_uri": self.client_no_access.default_redirect_uri,
            "response_type": next(self.client_no_access.response_type_values()),
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("id_token", response["Location"])

        # obtain `id_token` portion of Location
        components = urlsplit(response["Location"])
        fragment = parse_qs(components[4])
        id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

        self.assertNotIn("at_hash", id_token)

    def test_public_client_implicit_auto_approval(self):
        """
        Public clients using Implicit Flow should be able to reuse consent.
        """
        data = {
            "client_id": self.client_public_no_consent.client_id,
            "response_type": next(self.client_public_no_consent.response_type_values()),
            "redirect_uri": self.client_public_no_consent.default_redirect_uri,
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
        }

        response = self._auth_request("get", data, is_user_authenticated=True)
        response_text = response.content.decode("utf-8")
        self.assertEqual(response_text, "")
        components = urlsplit(response["Location"])
        fragment = parse_qs(components[4])
        self.assertIn("access_token", fragment)
        self.assertIn("id_token", fragment)
        self.assertIn("expires_in", fragment)

    def test_multiple_response_types(self):
        """
        Clients should be able to be configured for multiple response types.
        """
        data = {
            "client_id": self.client_multiple_response_types.client_id,
            "redirect_uri": self.client_multiple_response_types.default_redirect_uri,
            "response_type": "id_token",
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertNotIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

        # should also support "id_token token" response_type
        data["response_type"] = "id_token token"

        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])

    def test_implicit_response_has_state_and_no_refresh_token(self):
        """
        The implicit response returns state in the fragment and never a refresh token.
        See: https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthResponse
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "id_token token",
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        components = urlsplit(response["Location"])
        self.assertEqual(components.query, "")
        fragment = parse_qs(components.fragment)
        self.assertEqual(fragment["state"], [self.state])
        self.assertEqual(fragment["token_type"], ["bearer"])
        self.assertNotIn("refresh_token", fragment)

    @override_settings(OIDC_TOKEN_EXPIRE=36000, OIDC_IDTOKEN_EXPIRE=600)
    def test_idtoken_response_has_no_token_type_or_expires_in(self):
        """
        `id_token` returns no access token, so no token_type or expires_in either.
        The ID Token lifetime is its own exp claim (#390).
        See: https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthResponse
        """
        data = {
            "client_id": self.client_no_access.client_id,
            "redirect_uri": self.client_no_access.default_redirect_uri,
            "response_type": "id_token",
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        fragment = parse_qs(urlsplit(response["Location"]).fragment)
        self.assertIn("id_token", fragment)
        self.assertEqual(fragment["state"], [self.state])
        self.assertNotIn("access_token", fragment)
        self.assertNotIn("token_type", fragment)
        self.assertNotIn("expires_in", fragment)
        id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})
        self.assertEqual(id_token["exp"] - id_token["iat"], 600)

    @override_settings(OIDC_TOKEN_EXPIRE=36000)
    def test_idtoken_token_response_has_token_type_and_expires_in(self):
        """
        `id_token token` keeps returning token_type and the access token's expires_in.
        """
        data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "id_token token",
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

        response = self._auth_request("post", data, is_user_authenticated=True)

        fragment = parse_qs(urlsplit(response["Location"]).fragment)
        self.assertIn("access_token", fragment)
        self.assertEqual(fragment["token_type"], ["bearer"])
        self.assertEqual(fragment["expires_in"], ["36000"])


class AuthorizationHybridFlowTestCase(TestCase, AuthorizeEndpointMixin):
    """
    Test cases for Authorization Endpoint using Hybrid Flow.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client_code_idtoken_token = create_fake_client(
            response_type="code id_token token", is_public=True
        )
        self.client_code_idtoken = create_fake_client(response_type="code id_token")
        self.client_code_token = create_fake_client(response_type="code token")
        self.state = uuid.uuid4().hex
        self.nonce = uuid.uuid4().hex

        # Base data for the auth request.
        self.data = {
            "client_id": self.client_code_idtoken_token.client_id,
            "redirect_uri": self.client_code_idtoken_token.default_redirect_uri,
            "response_type": next(self.client_code_idtoken_token.response_type_values()),
            "scope": "openid email",
            "state": self.state,
            "nonce": self.nonce,
            "allow": "Accept",
        }

    def test_code_idtoken_token_response(self):
        """
        Implicit client requesting `id_token token` receives both id token
        and access token as the result of the authorization request.
        """
        response = self._auth_request("post", self.data, is_user_authenticated=True)

        self.assertIn("#", response["Location"])
        self.assertIn("access_token", response["Location"])
        self.assertIn("id_token", response["Location"])
        self.assertIn("state", response["Location"])
        self.assertIn("code", response["Location"])

        # Validate code.
        is_code_ok = is_code_valid(
            url=response["Location"], user=self.user, client=self.client_code_idtoken_token
        )
        self.assertEqual(is_code_ok, True, msg="Code returned is invalid.")

    def _hybrid_fragment(self, client, **extra):
        data = dict(
            self.data,
            client_id=client.client_id,
            redirect_uri=client.default_redirect_uri,
            response_type=next(client.response_type_values()),
            **extra,
        )
        response = self._auth_request("post", data, is_user_authenticated=True)
        components = urlsplit(response["Location"])
        self.assertEqual(components.query, "")
        return parse_qs(components.fragment)

    def test_code_idtoken_response(self):
        """
        `code id_token` returns a code and an ID Token in the fragment, but no access token.
        See: https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthResponse
        """
        fragment = self._hybrid_fragment(self.client_code_idtoken)

        self.assertIn("code", fragment)
        self.assertIn("id_token", fragment)
        self.assertNotIn("access_token", fragment)
        self.assertNotIn("token_type", fragment)
        self.assertNotIn("expires_in", fragment)
        self.assertEqual(fragment["state"], [self.state])
        id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})
        self.assertEqual(id_token["nonce"], self.nonce)
        self.assertNotIn("at_hash", id_token)
        self.assertTrue(
            is_code_valid(
                "?code=" + fragment["code"][0], user=self.user, client=self.client_code_idtoken
            )
        )

    def test_code_token_response(self):
        """
        `code token` returns a code and an access token in the fragment, but no ID Token.
        See: https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthResponse
        """
        fragment = self._hybrid_fragment(self.client_code_token)

        self.assertIn("code", fragment)
        self.assertIn("access_token", fragment)
        self.assertEqual(fragment["token_type"], ["bearer"])
        self.assertIn("expires_in", fragment)
        self.assertNotIn("id_token", fragment)
        self.assertEqual(fragment["state"], [self.state])

    def test_hybrid_code_is_redeemed_at_token_endpoint(self):
        """
        The code from a hybrid response is exchanged at the token endpoint, and the
        ID Token returned there is about the same user and keeps the nonce.
        See: https://openid.net/specs/openid-connect-core-1_0.html#HybridTokenEndpoint
        """
        client = self.client_code_idtoken_token
        fragment = self._hybrid_fragment(client)
        front_id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

        request = self.factory.post(
            reverse("oidc_provider:token"),
            data={
                "client_id": client.client_id,
                "grant_type": "authorization_code",
                "code": fragment["code"][0],
                "redirect_uri": client.default_redirect_uri,
            },
        )
        response = TokenView.as_view()(request)

        self.assertEqual(response.status_code, 200)
        dic = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", dic)
        id_token = jwt.decode(dic["id_token"], options={"verify_signature": False})
        self.assertEqual(id_token["sub"], front_id_token["sub"])
        self.assertEqual(id_token["aud"], client.client_id)
        self.assertEqual(id_token["nonce"], self.nonce)

    def test_c_hash(self):
        """
        ID Tokens returned with a code from the authorization endpoint include c_hash,
        and at_hash when an access token is returned too.
        See: https://openid.net/specs/openid-connect-core-1_0.html#HybridIDToken
        """
        for client, has_at_hash in [
            (self.client_code_idtoken, False),
            (self.client_code_idtoken_token, True),
        ]:
            with self.subTest(response_type=next(client.response_type_values())):
                fragment = self._hybrid_fragment(client)
                id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

                self.assertEqual(id_token["c_hash"], left_half_hash(fragment["code"][0]))
                self.assertEqual("at_hash" in id_token, has_at_hash)
                if has_at_hash:
                    self.assertEqual(
                        id_token["at_hash"], left_half_hash(fragment["access_token"][0])
                    )

    def test_nonce_is_required_when_an_id_token_is_returned(self):
        """
        nonce is REQUIRED for code id_token and code id_token token, and OPTIONAL
        for code token.
        See: https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthRequest
        """
        for client in [self.client_code_idtoken, self.client_code_idtoken_token]:
            with self.subTest(response_type=next(client.response_type_values())):
                fragment = self._hybrid_fragment(client, nonce="")
                self.assertEqual(fragment["error"], ["invalid_request"])
                self.assertIn("nonce is required", fragment["error_description"][0])
                self.assertEqual(fragment["state"], [self.state])

        fragment = self._hybrid_fragment(self.client_code_token, nonce="")
        self.assertNotIn("error", fragment)
        self.assertIn("code", fragment)

    def test_hybrid_without_openid_scope_is_rejected(self):
        """
        Hybrid flows return an ID Token, so they need the openid scope.
        """
        data = dict(self.data, scope="email")
        response = self._auth_request("post", data, is_user_authenticated=True)

        self.assertIn("#error=invalid_scope", response["Location"])

    @override_settings(OIDC_TOKEN_EXPIRE=36000)
    def test_access_token_expiration(self):
        """
        Add ten hours of expiration to access_token. Check for the expires_in query in fragment.
        """
        response = self._auth_request("post", self.data, is_user_authenticated=True)

        self.assertIn("expires_in=36000", response["Location"])


class ResponseTypeEnforcementTestCase(TestCase, AuthorizeEndpointMixin):
    """
    A client only gets the response types it is configured for, with or without
    the openid scope (RFC 6749 4.1.2.1).
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()

    def _request(self, client, response_type, scope):
        client.require_consent = False
        client.save()
        data = {
            "client_id": client.client_id,
            "redirect_uri": client.default_redirect_uri,
            "response_type": response_type,
            "scope": scope,
            "state": "abc",
            "nonce": "xyz",
        }
        return self._auth_request("get", data, is_user_authenticated=True)["Location"]

    def _assert_unauthorized(self, location, response_type):
        self.assertIn("error=unauthorized_client", location)
        self.assertIn(
            quote(f"response_type '{response_type}' is not allowed for this client"),
            location,
        )
        self.assertNotIn("code=", location)
        self.assertNotIn("access_token=", location)

    def test_response_type_not_allowed_for_client(self):
        client = create_fake_client(response_type=("code token", "code id_token"))
        location = self._request(client, "code", "openid email")
        self._assert_unauthorized(location, "code")

    def test_oauth2_request_cannot_use_implicit_token_on_code_client(self):
        client = create_fake_client(response_type="code")
        location = self._request(client, "token", "email")
        self._assert_unauthorized(location, "token")
        self.assertFalse(Token.objects.exists())

    def test_oauth2_request_cannot_use_code_on_implicit_client(self):
        client = create_fake_client(response_type="id_token token")
        location = self._request(client, "code", "email")
        self._assert_unauthorized(location, "code")
        self.assertFalse(Code.objects.exists())

    def test_oauth2_request_with_allowed_response_types(self):
        location = self._request(create_fake_client(response_type="code"), "code", "email")
        self.assertIn("code=", location)

        location = self._request(create_fake_client(response_type="token"), "token", "email")
        self.assertIn("#access_token=", location)

    def test_invalid_code_challenge_method_description(self):
        client = create_fake_client(response_type="code")
        client.require_consent = False
        client.save()
        data = {
            "client_id": client.client_id,
            "redirect_uri": client.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": "abc",
            "code_challenge": FAKE_CODE_CHALLENGE,
            "code_challenge_method": "S512",
        }
        location = self._auth_request("get", data, is_user_authenticated=True)["Location"]
        self.assertIn("error=invalid_request", location)
        self.assertIn(quote("code_challenge_method must be plain or S256"), location)

    def _pkce_auth_request(self, response_type="code", **pkce):
        client = create_fake_client(response_type=response_type)
        client.require_consent = False
        client.save()
        data = {
            "client_id": client.client_id,
            "redirect_uri": client.default_redirect_uri,
            "response_type": response_type,
            "scope": "openid email",
            "state": "abc",
            "nonce": "xyz",
            **pkce,
        }
        return self._auth_request("get", data, is_user_authenticated=True)["Location"]

    def test_code_challenge_method_defaults_to_plain(self):
        """
        Without code_challenge_method, the method is plain.
        See https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
        """
        location = self._pkce_auth_request(code_challenge=FAKE_CODE_CHALLENGE)
        self.assertIn("code=", location)
        code = Code.objects.get()
        self.assertEqual(code.code_challenge_method, "plain")

    def test_plain_code_challenge_method_disabled(self):
        """
        With OIDC_PKCE_PLAIN_ENABLE off, only S256 is accepted.
        """
        with self.settings(OIDC_PKCE_PLAIN_ENABLE=False):
            location = self._pkce_auth_request(
                code_challenge=FAKE_CODE_CHALLENGE, code_challenge_method="plain"
            )
            self.assertIn("error=invalid_request", location)
            self.assertIn(quote("code_challenge_method must be S256"), location)

            # Omitted means plain, so it is rejected too.
            location = self._pkce_auth_request(code_challenge=FAKE_CODE_CHALLENGE)
            self.assertIn("error=invalid_request", location)

            location = self._pkce_auth_request(
                code_challenge=FAKE_CODE_CHALLENGE, code_challenge_method="S256"
            )
            self.assertIn("code=", location)

    def test_pkce_required(self):
        """
        With OIDC_PKCE_REQUIRED on, requests that return a code need a code_challenge.
        See https://datatracker.ietf.org/doc/html/rfc7636#section-4.4.1
        """
        with self.settings(OIDC_PKCE_REQUIRED=True):
            location = self._pkce_auth_request()
            self.assertIn("error=invalid_request", location)
            self.assertIn(quote("code_challenge required"), location)
            self.assertFalse(Code.objects.exists())

            location = self._pkce_auth_request(response_type="code id_token")
            self.assertIn("error=invalid_request", location)

            location = self._pkce_auth_request(
                code_challenge=FAKE_CODE_CHALLENGE, code_challenge_method="S256"
            )
            self.assertIn("code=", location)

            # Implicit returns no code, so PKCE doesn't apply.
            location = self._pkce_auth_request(response_type="id_token")
            self.assertIn("id_token=", location)

    def test_pkce_not_required_by_default(self):
        location = self._pkce_auth_request()
        self.assertIn("code=", location)


class TestCreateResponseURI(TestCase):
    def setUp(self):
        url = reverse("oidc_provider:authorize")
        user = create_fake_user()
        client = create_fake_client(response_type="code", is_public=True)

        # Base data to create a uri response
        data = {
            "client_id": client.client_id,
            "redirect_uri": client.default_redirect_uri,
            "response_type": next(client.response_type_values()),
        }

        factory = RequestFactory()
        self.request = factory.post(url, data=data)
        self.request.user = user

    @patch("oidc_provider.lib.endpoints.authorize.create_code")
    @patch("oidc_provider.lib.endpoints.authorize.logger.exception")
    def test_create_response_uri_logs_to_error(self, log_exception, create_code):
        """
        A lot can go wrong when creating a response uri and this is caught
        with a general Exception error. The information contained within this
        error should show up in the error log so production servers have something
        to work with when things don't work as expected.
        """
        exception = Exception("Something went wrong!")
        create_code.side_effect = exception

        authorization_endpoint = AuthorizeEndpoint(self.request)
        authorization_endpoint.validate_params()

        with self.assertRaises(Exception):
            authorization_endpoint.create_response_uri()

        log_exception.assert_called_once_with(
            "[Authorize] Error when trying to create response uri: %s", exception
        )

    @override_settings(OIDC_SESSION_MANAGEMENT_ENABLE=True)
    def test_create_response_uri_generates_session_state_if_session_management_enabled(self):
        # RequestFactory doesn't support sessions, so we mock it
        self.request.session = Mock(session_key=None)

        authorization_endpoint = AuthorizeEndpoint(self.request)
        authorization_endpoint.validate_params()

        uri = authorization_endpoint.create_response_uri()
        self.assertIn("session_state=", uri)


class RedirectUriParamsTestCase(TestCase, AuthorizeEndpointMixin):
    """
    The redirect_uri's own query must be retained when adding params (RFC 6749 3.1.2),
    and custom schemes must come back exactly as registered (#355).
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()

    def _client(self, response_type, redirect_uri):
        client = create_fake_client(response_type=response_type)
        client.redirect_uris = [redirect_uri]
        client.save()
        return client

    def _request(self, client, redirect_uri, **extra):
        data = {
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "response_type": next(client.response_type_values()),
            "scope": "openid email",
            "state": "abc",
            "nonce": "n",
        }
        data.update(extra)
        return self._auth_request("get", data, is_user_authenticated=False)

    def test_error_keeps_redirect_uri_query(self):
        redirect_uri = "https://rp.example.com/index?action=authorize"
        client = self._client("code", redirect_uri)

        location = self._request(client, redirect_uri, prompt="none")["Location"]

        self.assertTrue(location.startswith(redirect_uri + "&error=login_required"))
        self.assertEqual(location.count("?"), 1)
        self.assertEqual(parse_qs(urlsplit(location).query)["action"], ["authorize"])

    def test_error_encodes_state(self):
        redirect_uri = "https://rp.example.com/cb"
        client = self._client("code", redirect_uri)

        location = self._request(client, redirect_uri, prompt="none", state="a&b=c#d")["Location"]

        self.assertEqual(parse_qs(urlsplit(location).query)["state"], ["a&b=c#d"])
        self.assertNotIn("b", parse_qs(urlsplit(location).query))

    def test_hybrid_error_uses_fragment(self):
        redirect_uri = "https://rp.example.com/cb?x=1"
        client = self._client("code id_token", redirect_uri)

        location = self._request(client, redirect_uri, prompt="none")["Location"]

        self.assertEqual(urlsplit(location).query, "x=1")
        self.assertEqual(parse_qs(urlsplit(location).fragment)["error"], ["login_required"])

    def test_code_response_keeps_query_and_custom_scheme(self):
        for redirect_uri in [
            "https://rp.example.com/cb?action=authorize&empty=",
            "myapp:///callback",
            "com.example.app:/oauth",
        ]:
            client = self._client("code", redirect_uri)
            data = {
                "client_id": client.client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": "openid email",
                "state": "abc",
                "allow": "Accept",
            }

            location = self._auth_request("post", data, is_user_authenticated=True)["Location"]

            self.assertTrue(location.startswith(redirect_uri), location)
            params = parse_qs(location[len(redirect_uri) + 1 :])
            self.assertIn("code", params)
            self.assertEqual(params["state"], ["abc"])


class AuthorizationRequestWithPostTestCase(TestCase, AuthorizeEndpointMixin):
    """
    The authorization endpoint must support GET and POST requests (OIDC Core 3.1.2.1).
    A POST without the consent form fields is an authorization request.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client_code = create_fake_client(response_type="code")
        self.client_no_consent = create_fake_client(response_type="code", require_consent=False)
        self.state = uuid.uuid4().hex

    def _data(self, client, **extra):
        return dict(
            {
                "client_id": client.client_id,
                "redirect_uri": client.default_redirect_uri,
                "response_type": "code",
                "scope": "openid email",
                "state": self.state,
            },
            **extra,
        )

    @patch("oidc_provider.views.render")
    def test_post_request_shows_consent_page(self, render_patched):
        data = self._data(self.client_code)

        self._auth_request("post", data, is_user_authenticated=True, consent_form=False)

        context = render_patched.call_args[0][2]
        self.assertEqual(context["client"], self.client_code)
        self.assertIn('name="oidc_consent_form"', context["hidden_inputs"])
        self.assertIn(self.state, context["hidden_inputs"])

    def test_post_request_without_session_redirects_to_login_with_params(self):
        data = self._data(self.client_code)

        response = self._auth_request("post", data, consent_form=False)

        location = response["Location"]
        self.assertIn(settings.get("OIDC_LOGIN_URL"), location)
        next_url = parse_qs(urlsplit(location).query)["next"][0]
        self.assertEqual(urlsplit(next_url).path, reverse("oidc_provider:authorize"))
        self.assertEqual(parse_qs(urlsplit(next_url).query)["state"], [self.state])

    def test_post_request_with_prompt_none(self):
        data = self._data(self.client_code, prompt="none")

        response = self._auth_request("post", data, consent_form=False)

        self.assertIn("error=login_required", response["Location"])
        self.assertTrue(response["Location"].startswith(self.client_code.default_redirect_uri))

    def test_post_request_grants_without_consent(self):
        data = self._data(self.client_no_consent)

        response = self._auth_request("post", data, is_user_authenticated=True, consent_form=False)

        self.assertTrue(
            is_code_valid(response["Location"], user=self.user, client=self.client_no_consent)
        )


@override_settings(
    MIDDLEWARE=[
        "django.middleware.common.CommonMiddleware",
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.middleware.csrf.CsrfViewMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
    ]
)
class AuthorizeCsrfTestCase(TestCase):
    """
    With CsrfViewMiddleware, authorization requests sent with POST from other sites work,
    and consent form submissions still need a valid CSRF token.
    """

    def setUp(self):
        call_command("creatersakey")
        self.user = create_fake_user()
        self.client_code = create_fake_client(response_type="code")
        self.browser = HttpClient(enforce_csrf_checks=True)
        self.browser.force_login(self.user)
        self.url = reverse("oidc_provider:authorize")
        self.data = {
            "client_id": self.client_code.client_id,
            "redirect_uri": self.client_code.default_redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": "abc",
        }

    def _csrf_token(self):
        # Showing the consent page sets the CSRF cookie, like a browser would get it.
        response = self.browser.get(self.url, self.data)
        self.assertEqual(response.status_code, 200)
        return self.browser.cookies["csrftoken"].value

    def test_cross_site_post_request_is_not_rejected(self):
        response = self.browser.post(self.url, self.data)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"oidc_consent_form", response.content)

    def test_consent_without_csrf_token_is_rejected(self):
        self._csrf_token()

        response = self.browser.post(self.url, dict(self.data, allow="Accept"))
        self.assertEqual(response.status_code, 403)

        response = self.browser.post(self.url, dict(self.data, oidc_consent_form="1"))
        self.assertEqual(response.status_code, 403)

    def test_consent_with_csrf_token(self):
        token = self._csrf_token()

        response = self.browser.post(
            self.url, dict(self.data, allow="Accept", csrfmiddlewaretoken=token)
        )
        self.assertTrue(
            is_code_valid(response["Location"], user=self.user, client=self.client_code)
        )

        # Declining sends the token without allow.
        response = self.browser.post(self.url, dict(self.data, csrfmiddlewaretoken=token))
        self.assertIn("error=access_denied", response["Location"])


class AuthorizationRequestParamsTestCase(TestCase, AuthorizeEndpointMixin):
    """
    id_token_hint, request_uri and offline_access (OIDC Core 3.1.2.1, 6.2 and 11).
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.other_user = User.objects.create_user("janedoe", "jane@example.com", "1234")
        self.client_no_consent = create_fake_client(response_type="code", require_consent=False)
        self.client_code = create_fake_client(response_type="code")
        self.client_implicit = create_fake_client(response_type="id_token token")

    def _data(self, client=None, **extra):
        client = client or self.client_no_consent
        return dict(
            {
                "client_id": client.client_id,
                "redirect_uri": client.default_redirect_uri,
                "response_type": next(client.response_type_values()),
                "scope": "openid email",
                "state": "abc",
            },
            **extra,
        )

    def _hint(self, user, client=None, **claims):
        client = client or self.client_no_consent
        payload = create_id_token(token=None, user=user, aud=client.client_id)
        payload.update(claims)
        return encode_id_token(payload, client)

    def test_prompt_none_with_hint_of_another_user(self):
        data = self._data(prompt="none", id_token_hint=self._hint(self.other_user))

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn("error=login_required", response["Location"])

    def test_prompt_none_with_hint_of_logged_in_user(self):
        data = self._data(prompt="none", id_token_hint=self._hint(self.user))

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertTrue(
            is_code_valid(response["Location"], user=self.user, client=self.client_no_consent)
        )

    def test_hints_that_cant_be_verified_are_ignored(self):
        expired = self._hint(self.other_user, exp=int(time.time()) - 3600)
        hs256_client = create_fake_client("code")
        hs256_client.jwt_alg = "HS256"
        hs256_client.save()
        for hint in [
            "not-a-jwt",
            self._hint(self.other_user, iss="https://other-issuer.example.com"),
            # Signed with another client's HS256 secret.
            self._hint(self.other_user, client=hs256_client),
        ]:
            with self.subTest(hint=hint[:20]):
                data = self._data(prompt="none", id_token_hint=hint)
                response = self._auth_request("get", data, is_user_authenticated=True)
                self.assertNotIn("error=", response["Location"])

        # Expired hints are still checked, as the spec says to accept them.
        data = self._data(prompt="none", id_token_hint=expired)
        response = self._auth_request("get", data, is_user_authenticated=True)
        self.assertIn("error=login_required", response["Location"])

    def test_hint_of_another_user_without_prompt_none_is_unchanged(self):
        data = self._data(id_token_hint=self._hint(self.other_user))

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertNotIn("error=", response["Location"])

    def test_request_uri_not_supported(self):
        data = self._data(request_uri="https://rp.example.com/request.jwt")

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertIn("error=request_uri_not_supported", response["Location"])

    def test_offline_access_is_ignored_without_a_code(self):
        data = self._data(
            self.client_implicit, scope="openid email offline_access", nonce="n", allow="Accept"
        )

        response = self._auth_request("post", data, is_user_authenticated=True)

        access_token = parse_qs(urlsplit(response["Location"]).fragment)["access_token"][0]
        self.assertEqual(Token.objects.get(access_token=access_token).scope, ["openid", "email"])

    def test_offline_access_is_kept_with_a_code(self):
        data = self._data(scope="openid email offline_access")

        response = self._auth_request("get", data, is_user_authenticated=True)

        code = parse_qs(urlsplit(response["Location"]).query)["code"][0]
        self.assertIn("offline_access", Code.objects.get(code=code).scope)

    @patch("oidc_provider.views.render")
    def test_offline_access_needs_its_own_consent(self, render_patched):
        # Consent given without offline_access isn't reused when it's requested.
        consent = UserConsent(
            user=self.user,
            client=self.client_code,
            expires_at=timezone.now() + timedelta(days=1),
            date_given=timezone.now(),
        )
        consent.scope = ["openid", "email"]
        consent.save()

        data = self._data(self.client_code, scope="openid email offline_access")
        self._auth_request("get", data, is_user_authenticated=True)

        scopes = [scope["scope"] for scope in render_patched.call_args[0][2]["scopes"]]
        self.assertIn("offline_access", scopes)


class RestrictScopesToClientTestCase(TestCase, AuthorizeEndpointMixin):
    """
    OIDC_RESTRICT_SCOPES_TO_CLIENT drops requested scopes that aren't in Client.scope.
    The server may ignore requested scopes (RFC 6749 section 3.3), and must then return
    the granted scope (RFC 6749 sections 4.2.2 and 5.1). Off by default.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client_no_consent = create_fake_client(
            response_type="code", is_public=True, require_consent=False
        )
        self.client_consent = create_fake_client(response_type="code")
        self.client_implicit = create_fake_client(
            response_type="id_token token", require_consent=False
        )

    def _set_scope(self, client, scope):
        client.scope = scope
        client.save()

    def _data(self, client=None, **extra):
        client = client or self.client_no_consent
        return dict(
            {
                "client_id": client.client_id,
                "redirect_uri": client.default_redirect_uri,
                "response_type": next(client.response_type_values()),
                "scope": "openid profile email phone address",
                "state": "abc",
            },
            **extra,
        )

    def _code(self, **extra):
        response = self._auth_request("get", self._data(**extra), is_user_authenticated=True)
        return Code.objects.get(code=parse_qs(urlsplit(response["Location"]).query)["code"][0])

    def _token_request(self, data):
        request = self.factory.post(reverse("oidc_provider:token"), data=data)
        return json.loads(TokenView.as_view()(request).content.decode("utf-8"))

    def _exchange(self, code):
        return self._token_request(
            {
                "grant_type": "authorization_code",
                "client_id": self.client_no_consent.client_id,
                "redirect_uri": self.client_no_consent.default_redirect_uri,
                "code": code.code,
            }
        )

    def test_disabled_by_default(self):
        self._set_scope(self.client_no_consent, ["openid"])

        code = self._code()

        self.assertEqual(code.scope, ["openid", "profile", "email", "phone", "address"])
        self.assertNotIn("scope", self._exchange(code))

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_drops_scopes_the_client_cant_get(self):
        self._set_scope(self.client_no_consent, ["openid", "profile"])

        self.assertEqual(self._code().scope, ["openid", "profile"])

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_keeps_openid_with_empty_client_scope(self):
        self._set_scope(self.client_no_consent, [])

        self.assertEqual(self._code().scope, ["openid"])

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_oauth2_request_doesnt_get_openid(self):
        self._set_scope(self.client_no_consent, ["read_books"])

        code = self._code(scope="read_books add_books")

        self.assertEqual(code.scope, ["read_books"])
        self.assertFalse(code.is_authentication)

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True, OIDC_IDTOKEN_INCLUDE_CLAIMS=True)
    def test_dropped_scopes_dont_return_claims(self):
        """
        A client allowed only openid gets no email, phone or address, even when it asks.
        """
        self._set_scope(self.client_no_consent, ["openid"])

        response = self._exchange(self._code())

        self.assertEqual(response["scope"], "openid")
        id_token = jwt.decode(response["id_token"], options={"verify_signature": False})
        request = self.factory.get(
            reverse("oidc_provider:userinfo"),
            HTTP_AUTHORIZATION="Bearer " + response["access_token"],
        )
        userinfo_dic = json.loads(userinfo(request).content.decode("utf-8"))
        for claims in (id_token, userinfo_dic):
            for claim in ("email", "phone_number", "address", "given_name"):
                self.assertNotIn(claim, claims)
        self.assertEqual(set(userinfo_dic), {"sub"})

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_refresh_response_includes_scope(self):
        self._set_scope(self.client_no_consent, ["openid", "email"])
        response = self._exchange(self._code())

        refreshed = self._token_request(
            {
                "grant_type": "refresh_token",
                "client_id": self.client_no_consent.client_id,
                "refresh_token": response["refresh_token"],
            }
        )

        self.assertEqual(refreshed["scope"], "openid email")

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    @patch("oidc_provider.views.render")
    def test_consent_page_shows_only_allowed_scopes(self, render_patched):
        self._set_scope(self.client_consent, ["email"])

        self._auth_request("get", self._data(self.client_consent), is_user_authenticated=True)

        context = render_patched.call_args[0][2]
        self.assertEqual([scope["scope"] for scope in context["scopes"]], ["email"])
        self.assertIn('name="scope" type="hidden" value="openid email"', context["hidden_inputs"])

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_consent_submission_is_restricted_too(self):
        """
        Scopes added to the submitted consent form are dropped as well.
        """
        self._set_scope(self.client_consent, ["email"])
        data = self._data(self.client_consent, allow="Accept")

        response = self._auth_request("post", data, is_user_authenticated=True)

        code = parse_qs(urlsplit(response["Location"]).query)["code"][0]
        self.assertEqual(Code.objects.get(code=code).scope, ["openid", "email"])

    @override_settings(OIDC_RESTRICT_SCOPES_TO_CLIENT=True)
    def test_implicit_response_includes_scope(self):
        self._set_scope(self.client_implicit, ["email"])

        response = self._auth_request(
            "get", self._data(self.client_implicit, nonce="n"), is_user_authenticated=True
        )

        fragment = parse_qs(urlsplit(response["Location"]).fragment)
        self.assertEqual(fragment["scope"], ["openid email"])
        token = Token.objects.get(access_token=fragment["access_token"][0])
        self.assertEqual(token.scope, ["openid", "email"])

    def test_implicit_response_has_no_scope_by_default(self):
        response = self._auth_request(
            "get", self._data(self.client_implicit, nonce="n"), is_user_authenticated=True
        )

        self.assertNotIn("scope", parse_qs(urlsplit(response["Location"]).fragment))


FORM_POST_STATE = "some-state"


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.method = None
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.action = attrs.get("action")
            self.method = attrs.get("method")
        elif tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs.get("value", "")


class FormPostResponseModeTestCase(TestCase, AuthorizeEndpointMixin):
    """
    response_mode=form_post: the authorization response (or error) is sent to the
    redirect_uri in an auto-submitted POST form instead of a redirect.
    See https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()

    def _data(self, client, response_type="code", **extra):
        data = {
            "client_id": client.client_id,
            "response_type": response_type,
            "response_mode": "form_post",
            "redirect_uri": client.default_redirect_uri,
            "scope": "openid email",
            "state": FORM_POST_STATE,
            "nonce": "some-nonce",
        }
        data.update(extra)
        return data

    def _form(self, response):
        self.assertEqual(response.status_code, 200)
        for directive in ("no-store", "private"):
            self.assertIn(directive, response["Cache-Control"])
        parser = FormParser()
        parser.feed(response.content.decode("utf-8"))
        self.assertEqual(parser.method, "post")
        return parser.action, parser.fields

    def test_code_flow(self):
        client = create_fake_client(response_type="code", require_consent=False)

        response = self._auth_request("get", self._data(client), is_user_authenticated=True)

        action, fields = self._form(response)
        self.assertEqual(action, client.default_redirect_uri)
        self.assertEqual(fields["state"], FORM_POST_STATE)
        self.assertTrue(Code.objects.filter(code=fields["code"], client=client).exists())
        # The CSRF token of the provider must not be sent to the client.
        self.assertNotIn("csrfmiddlewaretoken", fields)

    def test_implicit_flow(self):
        client = create_fake_client(response_type="id_token token", require_consent=False)

        response = self._auth_request(
            "get", self._data(client, response_type="id_token token"), is_user_authenticated=True
        )

        _, fields = self._form(response)
        self.assertEqual(fields["state"], FORM_POST_STATE)
        self.assertEqual(fields["token_type"], "bearer")
        self.assertIn("access_token", fields)
        self.assertIn("id_token", fields)

    def test_hybrid_flow(self):
        client = create_fake_client(response_type="code id_token", require_consent=False)

        response = self._auth_request(
            "get", self._data(client, response_type="code id_token"), is_user_authenticated=True
        )

        _, fields = self._form(response)
        self.assertIn("code", fields)
        self.assertIn("id_token", fields)

    def test_consent_accepted(self):
        client = create_fake_client(response_type="code")

        response = self._auth_request(
            "post", dict(self._data(client), allow="Accept"), is_user_authenticated=True
        )

        _, fields = self._form(response)
        self.assertIn("code", fields)

    def test_consent_page_keeps_response_mode(self):
        client = create_fake_client(response_type="code")

        response = self._auth_request("get", self._data(client), is_user_authenticated=True)

        self.assertIn(
            '<input name="response_mode" type="hidden" value="form_post" />',
            response.content.decode("utf-8"),
        )

    def test_consent_denied(self):
        client = create_fake_client(response_type="code")

        response = self._auth_request("post", self._data(client), is_user_authenticated=True)

        _, fields = self._form(response)
        self.assertEqual(fields["error"], "access_denied")
        self.assertEqual(fields["state"], FORM_POST_STATE)

    def _request_object(self, **claims):
        """An unsigned (alg none) Request Object."""
        return jwt.encode(claims, None, algorithm="none")

    def test_request_not_supported_uses_request_object_response_mode(self):
        """
        response_mode and state only in the Request Object are used to return the
        request_not_supported error (OIDC Core 6.1, OAuth 2.0 Multiple Response Types).
        """
        client = create_fake_client(response_type="code", require_consent=False)
        data = self._data(client)
        del data["response_mode"]
        del data["state"]
        data["request"] = self._request_object(
            response_mode="form_post",
            state="object-state",
            redirect_uri="https://attacker.example/cb",
        )

        response = self._auth_request("get", data, is_user_authenticated=True)

        action, fields = self._form(response)
        # The redirect_uri is still the validated one.
        self.assertEqual(action, client.default_redirect_uri)
        self.assertEqual(fields["error"], "request_not_supported")
        self.assertEqual(fields["state"], "object-state")

    def test_request_not_supported_request_object_supersedes_query(self):
        client = create_fake_client(response_type="code", require_consent=False)
        data = self._data(client, request=self._request_object(response_mode="query"))

        response = self._auth_request("get", data, is_user_authenticated=True)

        self.assertEqual(response.status_code, 302)
        self.assertIn("error=request_not_supported", response["Location"])
        self.assertIn("state=" + FORM_POST_STATE, response["Location"])

    def test_request_not_supported_with_unreadable_request_object(self):
        client = create_fake_client(response_type="code", require_consent=False)
        for request in ("not-a-jwt", "a.bm90LWpzb24.c", self._request_object(response_mode="x")):
            data = self._data(client, request=request)

            response = self._auth_request("get", data, is_user_authenticated=True)

            _, fields = self._form(response)
            self.assertEqual(fields["error"], "request_not_supported")
            self.assertEqual(fields["state"], FORM_POST_STATE)
        self.assertNotIn("code", fields)

    def test_prompt_none_error(self):
        client = create_fake_client(response_type="code")

        response = self._auth_request("get", self._data(client, prompt="none"))

        _, fields = self._form(response)
        self.assertEqual(fields["error"], "login_required")
        self.assertIn("error_description", fields)

    def test_redirect_uri_query_kept_in_action(self):
        client = create_fake_client(response_type="code", require_consent=False)
        client.redirect_uris = ["https://rp.example.com/cb?tenant=a"]
        client.save()

        response = self._auth_request("get", self._data(client), is_user_authenticated=True)

        action, fields = self._form(response)
        self.assertEqual(action, "https://rp.example.com/cb?tenant=a")
        self.assertNotIn("tenant", fields)
        self.assertEqual(set(fields), {"code", "state"})

    def test_invalid_redirect_uri_shows_error_page(self):
        client = create_fake_client(response_type="code")

        response = self._auth_request(
            "get", self._data(client, redirect_uri="https://evil.example.com/")
        )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("<form", response.content.decode("utf-8"))

    def test_other_response_modes_redirect(self):
        client = create_fake_client(response_type="code", require_consent=False)

        for response_mode in ("", "query", "unknown"):
            with self.subTest(response_mode=response_mode):
                response = self._auth_request(
                    "get",
                    self._data(client, response_mode=response_mode),
                    is_user_authenticated=True,
                )
                self.assertEqual(response.status_code, 302)
                self.assertIn("code=", response["Location"])

    def test_discovery(self):
        request = self.factory.get(reverse("oidc_provider:provider-info"))
        dic = json.loads(ProviderInfoView.as_view()(request).content.decode("utf-8"))

        self.assertEqual(dic["response_modes_supported"], ["query", "fragment", "form_post"])

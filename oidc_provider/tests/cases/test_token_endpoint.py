import base64
import json
import time
import uuid
from base64 import b64encode
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from django.core.management import call_command
from django.db import DatabaseError
from django.db import transaction
from django.http import JsonResponse
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

import oidc_provider.lib.utils
from oidc_provider.lib.endpoints.introspection import INTROSPECTION_SCOPE
from oidc_provider.lib.endpoints.token import TokenEndpoint
from oidc_provider.lib.utils.oauth2 import protected_resource_view
from oidc_provider.lib.utils.token import create_code
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.lib.utils.token import get_client_alg_keys
from oidc_provider.models import RSAKey
from oidc_provider.models import Token
from oidc_provider.signals import token_issued
from oidc_provider.tests.app.utils import FAKE_CODE_CHALLENGE
from oidc_provider.tests.app.utils import FAKE_CODE_VERIFIER
from oidc_provider.tests.app.utils import FAKE_NONCE
from oidc_provider.tests.app.utils import FAKE_RANDOM_STRING
from oidc_provider.tests.app.utils import FAKE_USER_PASSWORD
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import JwksView
from oidc_provider.views import TokenView
from oidc_provider.views import userinfo


class OIDCProviderRouter:
    """Routes oidc_provider models to a dedicated (non-default) database alias."""

    def db_for_write(self, model, **hints):
        if model._meta.app_label == "oidc_provider":
            return "oidc"
        return None


class TokenTestCase(TestCase):
    """
    To obtain an Access Token and an ID Token, the RP Client sends a
    Token Request to the Token Endpoint to obtain a Token Response
    when using the Authorization Code Flow.
    """

    SCOPE = "openid email"
    SCOPE_LIST = SCOPE.split(" ")

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.request_client = self.client
        self.client = create_fake_client(response_type="code")

    def _password_grant_post_data(self, scope=None):
        result = {
            "username": "johndoe",
            "password": FAKE_USER_PASSWORD,
            "grant_type": "password",
            "scope": TokenTestCase.SCOPE,
        }
        if scope is not None:
            result["scope"] = " ".join(scope)
        return result

    def _auth_code_post_data(self, code, scope=None):
        """
        All the data that will be POSTed to the Token Endpoint.
        """
        post_data = {
            "client_id": self.client.client_id,
            "client_secret": self.client.client_secret,
            "redirect_uri": self.client.default_redirect_uri,
            "grant_type": "authorization_code",
            "code": code,
            "state": uuid.uuid4().hex,
        }
        if scope is not None:
            post_data["scope"] = " ".join(scope)

        return post_data

    def _refresh_token_post_data(self, refresh_token, scope=None):
        """
        All the data that will be POSTed to the Token Endpoint.
        """
        post_data = {
            "client_id": self.client.client_id,
            "client_secret": self.client.client_secret,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        if scope is not None:
            post_data["scope"] = " ".join(scope)

        return post_data

    def _client_credentials_post_data(self, scope=None):
        post_data = {
            "client_id": self.client.client_id,
            "client_secret": self.client.client_secret,
            "grant_type": "client_credentials",
        }
        if scope is not None:
            post_data["scope"] = " ".join(scope)
        return post_data

    def _post_request(self, post_data, extras={}):
        """
        Makes a request to the token endpoint by sending the
        `post_data` parameters using the 'application/x-www-form-urlencoded'
        format.
        """
        url = reverse("oidc_provider:token")

        request = self.factory.post(
            url,
            data=urlencode(post_data),
            content_type="application/x-www-form-urlencoded",
            **extras,
        )

        response = TokenView.as_view()(request)

        return response

    def _create_code(self, scope=None, redirect_uri=None):
        """
        Generate a valid grant code.
        """
        code = create_code(
            user=self.user,
            client=self.client,
            scope=(scope if scope else TokenTestCase.SCOPE_LIST),
            nonce=FAKE_NONCE,
            is_authentication=True,
            redirect_uri=(
                self.client.default_redirect_uri if redirect_uri is None else redirect_uri
            ),
        )
        code.save()

        return code

    def _get_keys(self):
        """
        Get RSA keys for JWT operations.
        Returns the actual RSA private key that can be used with PyJWT directly.
        """
        keys = get_client_alg_keys(self.client)
        return keys[0]["key"] if keys else None

    def _get_userinfo(self, access_token):
        url = reverse("oidc_provider:userinfo")
        request = self.factory.get(url)
        request.META["HTTP_AUTHORIZATION"] = "Bearer " + access_token

        return userinfo(request)

    def _password_grant_auth_header(self):
        user_pass = self.client.client_id + ":" + self.client.client_secret
        auth = b"Basic " + b64encode(user_pass.encode("utf-8"))
        auth_header = {"HTTP_AUTHORIZATION": auth.decode("utf-8")}
        return auth_header

    def test_default_setting_does_not_allow_grant_type_password(self):
        post_data = self._password_grant_post_data()

        response = self._post_request(
            post_data=post_data, extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))

        self.assertEqual(400, response.status_code)
        self.assertEqual("unsupported_grant_type", response_dict["error"])

    @override_settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def test_password_grant_get_access_token_without_scope(self):
        post_data = self._password_grant_post_data()
        del post_data["scope"]

        response = self._post_request(
            post_data=post_data, extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", response_dict)

    @override_settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def test_password_grant_get_access_token_with_scope(self):
        response = self._post_request(
            post_data=self._password_grant_post_data(), extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", response_dict)

    @override_settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def test_password_grant_get_access_token_invalid_user_credentials(self):
        invalid_post = self._password_grant_post_data()
        invalid_post["password"] = "wrong!"

        response = self._post_request(
            post_data=invalid_post, extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))

        self.assertEqual(403, response.status_code)
        self.assertEqual("access_denied", response_dict["error"])

    def test_password_grant_get_access_token_invalid_client_credentials(self):
        self.client.client_id = "foo"
        self.client.client_secret = "bar"

        response = self._post_request(
            post_data=self._password_grant_post_data(), extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))

        self.assertEqual(400, response.status_code)
        self.assertEqual("invalid_client", response_dict["error"])

    def test_password_grant_full_response(self):
        self.check_password_grant(scope=["openid", "email"])

    def test_password_grant_scope(self):
        scopes_list = ["openid", "profile"]

        self.client.scope = scopes_list
        self.client.save()
        self.check_password_grant(scope=scopes_list)

    @override_settings(OIDC_TOKEN_EXPIRE=120, OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def check_password_grant(self, scope):
        response = self._post_request(
            post_data=self._password_grant_post_data(scope),
            extras=self._password_grant_auth_header(),
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        id_token = decode_id_token(response_dict["id_token"], self.client)

        token = Token.objects.get(user=self.user)
        self.assertEqual(response_dict["access_token"], token.access_token)
        self.assertEqual(response_dict["refresh_token"], token.refresh_token)
        self.assertEqual(response_dict["expires_in"], 120)
        self.assertEqual(response_dict["token_type"], "bearer")
        self.assertEqual(id_token["sub"], str(self.user.id))
        self.assertEqual(id_token["aud"], self.client.client_id)
        # There is no authorization request in this grant, so there is no nonce.
        self.assertNotIn("nonce", id_token)

        # Check the scope is honored by checking the claims in the userinfo
        userinfo_response = self._get_userinfo(response_dict["access_token"])
        userinfo = json.loads(userinfo_response.content.decode("utf-8"))

        for scope_param, claim in [("email", "email"), ("profile", "name")]:
            if scope_param in scope:
                self.assertIn(claim, userinfo)
            else:
                self.assertNotIn(claim, userinfo)

    @override_settings(
        OIDC_GRANT_TYPE_PASSWORD_ENABLE=True,
        AUTHENTICATION_BACKENDS=("oidc_provider.tests.app.utils.TestAuthBackend",),
    )
    def test_password_grant_passes_request_to_backend(self):
        response = self._post_request(
            post_data=self._password_grant_post_data(), extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", response_dict)

    @override_settings(OIDC_TOKEN_EXPIRE=720)
    def test_authorization_code(self):
        """
        We MUST validate the signature of the ID Token according to JWS
        using the algorithm specified in the alg Header Parameter of
        the JOSE Header.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)
        response_dic = json.loads(response.content.decode("utf-8"))

        id_token = decode_id_token(response_dic["id_token"], self.client)

        token = Token.objects.get(user=self.user)
        self.assertEqual(response_dic["access_token"], token.access_token)
        self.assertEqual(response_dic["refresh_token"], token.refresh_token)
        self.assertEqual(response_dic["token_type"], "bearer")
        self.assertEqual(response_dic["expires_in"], 720)
        self.assertEqual(id_token["sub"], str(self.user.id))
        self.assertEqual(id_token["aud"], self.client.client_id)

    def test_authorization_code_with_hashed_client_secret(self):
        self.client.set_secret("raw-secret")
        self.client.save()
        self.assertTrue(self.client.client_secret.startswith("sha256$"))

        post_data = self._auth_code_post_data(code=self._create_code().code)
        post_data["client_secret"] = "raw-secret"
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("access_token", json.loads(response.content.decode("utf-8")))

    def test_hashed_client_secret_rejects_wrong_secret_and_the_hash_itself(self):
        self.client.set_secret("raw-secret")
        self.client.save()

        for secret in ("wrong-secret", self.client.client_secret, ""):
            post_data = self._auth_code_post_data(code=self._create_code().code)
            post_data["client_secret"] = secret
            response = self._post_request(post_data)
            self.assertEqual(response.status_code, 400, secret)
            self.assertEqual(
                json.loads(response.content.decode("utf-8"))["error"], "invalid_client"
            )

    def test_token_view_transaction_uses_default_database(self):
        code = self._create_code()
        post_data = self._auth_code_post_data(code=code.code)

        with patch("oidc_provider.views.transaction.atomic", wraps=transaction.atomic) as atomic:
            response = self._post_request(post_data)

        self.assertEqual(response.status_code, 200)
        atomic.assert_called_once_with(using="default")

    @patch("oidc_provider.views.TokenEndpoint.create_response_dic", return_value={})
    @patch("oidc_provider.views.TokenEndpoint.validate_params")
    def test_token_view_transaction_respects_database_router(self, *mocks):
        """
        The token endpoint transaction must target the database the router
        selects for oidc_provider models, not always "default".
        See: https://github.com/juanifioren/django-oidc-provider/issues/465
        """
        code = self._create_code()
        post_data = self._auth_code_post_data(code=code.code)

        with self.settings(DATABASE_ROUTERS=[OIDCProviderRouter()]):
            with patch("oidc_provider.views.transaction.atomic") as atomic:
                self._post_request(post_data)

        atomic.assert_called_once_with(using="oidc")

    @override_settings(OIDC_TOKEN_EXPIRE=720)
    def test_authorization_code_cant_be_reused(self):
        """
        Authorization codes MUST be short lived and single-use,
        as described in Section 10.5 of OAuth 2.0 [RFC6749].
        """
        code = self._create_code()
        post_data = self._auth_code_post_data(code=code.code)

        with patch("django.db.models.query.QuerySet.select_for_update") as select_for_update_func:
            select_for_update_func.side_effect = DatabaseError()
            response = self._post_request(post_data)
            select_for_update_func.assert_called_once()

        self.assertEqual(response.status_code, 400)
        response_dic = json.loads(response.content.decode("utf-8"))
        self.assertEqual(response_dic["error"], "invalid_grant")

    def test_reused_code_revokes_its_tokens(self):
        """
        If a code is used more than once, the request is denied and the tokens issued
        from it are revoked, including refreshed ones.
        See https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
        """
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        first = json.loads(response.content.decode("utf-8"))

        response = self._post_request(self._refresh_token_post_data(first["refresh_token"]))
        refreshed = json.loads(response.content.decode("utf-8"))
        self.assertEqual(self._get_userinfo(refreshed["access_token"]).status_code, 200)

        # An unrelated token of the same client and user.
        other = self._post_request(self._auth_code_post_data(code=self._create_code().code))
        other = json.loads(other.content.decode("utf-8"))

        response = self._post_request(self._auth_code_post_data(code=code.code))

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")
        self.assertFalse(Token.objects.filter(refresh_token=refreshed["refresh_token"]).exists())
        self.assertEqual(self._get_userinfo(refreshed["access_token"]).status_code, 401)
        self.assertTrue(Token.objects.filter(access_token=other["access_token"]).exists())

    def test_reused_code_by_another_client_revokes_nothing(self):
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        access_token = json.loads(response.content.decode("utf-8"))["access_token"]

        self.client = create_fake_client(response_type="code")
        response = self._post_request(self._auth_code_post_data(code=code.code))

        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")
        self.assertTrue(Token.objects.filter(access_token=access_token).exists())

    def test_unknown_code_revokes_nothing(self):
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        access_token = json.loads(response.content.decode("utf-8"))["access_token"]

        for unknown in ["", "not-a-code"]:
            response = self._post_request(self._auth_code_post_data(code=unknown))
            self.assertEqual(response.status_code, 400)
        self.assertTrue(Token.objects.filter(access_token=access_token).exists())

    @override_settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def test_tokens_from_other_grants_have_no_code_hash(self):
        response = self._post_request(
            self._password_grant_post_data(), self._password_grant_auth_header()
        )
        access_token = json.loads(response.content.decode("utf-8"))["access_token"]
        self.assertEqual(Token.objects.get(access_token=access_token).code_hash, "")

    @override_settings(OIDC_TOKEN_EXPIRE=720, OIDC_IDTOKEN_INCLUDE_CLAIMS=True)
    def test_scope_is_ignored_for_auth_code(self):
        """
        Scope is ignored for token respones to auth code grant type.
        This comes down to that the scopes requested in authorize are returned.
        """
        for code_scope in [["openid"], ["openid", "email"], ["openid", "profile"]]:
            code = self._create_code(code_scope)

            post_data = self._auth_code_post_data(code=code.code, scope=code_scope)

            response = self._post_request(post_data)
            response_dic = json.loads(response.content.decode("utf-8"))

            self.assertEqual(response.status_code, 200)

            id_token = decode_id_token(response_dic["id_token"], self.client)

            if "email" in code_scope:
                self.assertIn("email", id_token)
                self.assertIn("email_verified", id_token)
            else:
                self.assertNotIn("email", id_token)

            if "profile" in code_scope:
                self.assertIn("given_name", id_token)
            else:
                self.assertNotIn("given_name", id_token)

    def test_refresh_token(self):
        """
        A request to the Token Endpoint can also use a Refresh Token
        by using the grant_type value refresh_token, as described in
        Section 6 of OAuth 2.0 [RFC6749].
        """
        self.do_refresh_token_check()

    def test_refresh_token_invalid_scope(self):
        """
        Extending scope in refresh token is not allowed.

        Try to get a refresh token with "profile" in the scope even
        though the original authorized scope in the authorization code
        request is only ['openid', 'email'].
        """
        self.do_refresh_token_check(scope=["openid", "profile"])

    def test_refresh_token_narrowed_scope(self):
        """
        Narrowing scope in refresh token is allowed.

        Try to get a refresh token with just "openid" in the scope even
        though the original authorized scope in the authorization code
        request is ['openid', 'email'].
        """
        self.do_refresh_token_check(scope=["openid"])

    def test_refresh_token_keeps_original_auth_time(self):
        """
        The refreshed ID Token's auth_time must be the time of the original
        authentication, even if the user logged in again in between.
        See https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse
        """
        original_login = timezone.now() - timedelta(hours=1)
        self.user.last_login = original_login
        self.user.save()

        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        response_dic1 = json.loads(response.content.decode("utf-8"))
        id_token1 = decode_id_token(response_dic1["id_token"], self.client)

        # The user logs in again (e.g. through another client).
        self.user.last_login = timezone.now()
        self.user.save()

        post_data = self._refresh_token_post_data(response_dic1["refresh_token"])
        response = self._post_request(post_data)
        response_dic2 = json.loads(response.content.decode("utf-8"))
        id_token2 = decode_id_token(response_dic2["id_token"], self.client)

        self.assertEqual(id_token1["auth_time"], id_token2["auth_time"])
        self.assertEqual(id_token1["auth_time"], int(original_login.timestamp()))

    def test_refreshed_id_token_keeps_identity_and_drops_nonce(self):
        """
        The refreshed ID Token has the same iss, sub and aud as the original one,
        and no nonce.
        See https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse
        """
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        response_dic1 = json.loads(response.content.decode("utf-8"))
        id_token1 = decode_id_token(response_dic1["id_token"], self.client)
        self.assertEqual(id_token1["nonce"], FAKE_NONCE)

        post_data = self._refresh_token_post_data(response_dic1["refresh_token"])
        response = self._post_request(post_data)
        response_dic2 = json.loads(response.content.decode("utf-8"))
        id_token2 = decode_id_token(response_dic2["id_token"], self.client)

        for claim in ("iss", "sub", "aud"):
            self.assertEqual(id_token1[claim], id_token2[claim])
        self.assertNotIn("nonce", id_token2)

    def _get_refresh_token(self):
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        return json.loads(response.content.decode("utf-8"))["refresh_token"]

    def test_refresh_token_locked_by_another_request_is_rejected(self):
        """
        The refresh token row is locked, so a concurrent request using the same
        refresh token gets invalid_grant instead of a second token.
        """
        refresh_token = self._get_refresh_token()

        with patch("django.db.models.query.QuerySet.select_for_update") as select_for_update:
            select_for_update.side_effect = DatabaseError()
            response = self._post_request(self._refresh_token_post_data(refresh_token))
            select_for_update.assert_called_once_with(nowait=True)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")
        self.assertEqual(Token.objects.count(), 1)

    def test_refresh_token_used_by_concurrent_request_is_rejected(self):
        """
        If another request rotates the refresh token while this one runs (on databases
        without row locks), this one gets invalid_grant and its new token is rolled back.
        """
        refresh_token = self._get_refresh_token()
        create_token = TokenEndpoint.create_token

        def concurrent_rotation(endpoint, *args, **kwargs):
            Token.objects.filter(refresh_token=refresh_token).delete()
            return create_token(endpoint, *args, **kwargs)

        with patch.object(TokenEndpoint, "create_token", concurrent_rotation):
            response = self._post_request(self._refresh_token_post_data(refresh_token))

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")
        # No new token was issued. The simulated concurrent delete ran in this request's
        # transaction, so the rollback restores the original token too.
        self.assertEqual(
            list(Token.objects.values_list("refresh_token", flat=True)), [refresh_token]
        )

    def test_refresh_token_of_another_client_is_rejected(self):
        """
        A refresh token is bound to the client it was issued to.
        See https://datatracker.ietf.org/doc/html/rfc6749#section-6
        """
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        refresh_token = json.loads(response.content.decode("utf-8"))["refresh_token"]

        self.client = create_fake_client(response_type="code")
        response = self._post_request(self._refresh_token_post_data(refresh_token))

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

    def test_expired_code_is_rejected(self):
        """
        See https://openid.net/specs/openid-connect-core-1_0.html#TokenRequestValidation
        """
        code = self._create_code()
        code.expires_at = timezone.now() - timedelta(seconds=1)
        code.save()

        response = self._post_request(self._auth_code_post_data(code=code.code))

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

    def test_code_issued_to_another_client_is_rejected(self):
        """
        The code must have been issued to the authenticated client.
        See https://openid.net/specs/openid-connect-core-1_0.html#TokenRequestValidation
        """
        code = self._create_code()
        self.client = create_fake_client(response_type="code")

        response = self._post_request(self._auth_code_post_data(code=code.code))

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

    def test_token_responses_are_not_cached(self):
        """
        Token responses, successful or not, must not be cached.
        See https://openid.net/specs/openid-connect-core-1_0.html#TokenResponse
        """
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertEqual(response["Pragma"], "no-cache")

        # Reusing the code fails, and the error isn't cached either.
        response = self._post_request(self._auth_code_post_data(code=code.code))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertEqual(response["Pragma"], "no-cache")

    @override_settings(OIDC_REFRESH_TOKEN_EXPIRE=3600)
    def test_refresh_token_expiration(self):
        """
        With OIDC_REFRESH_TOKEN_EXPIRE, refresh tokens expire after a period without
        use, and every refresh issues a token with a new expiration (RFC 9700 4.14.2).
        """
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        refresh_token = json.loads(response.content.decode("utf-8"))["refresh_token"]
        token = Token.objects.get(refresh_token=refresh_token)
        self.assertAlmostEqual(
            token.refresh_expires_at,
            timezone.now() + timedelta(seconds=3600),
            delta=timedelta(seconds=10),
        )

        # Used before it expires: a new token with a new expiration is issued.
        token.refresh_expires_at = timezone.now() + timedelta(seconds=5)
        token.save()
        response = self._post_request(self._refresh_token_post_data(refresh_token))
        self.assertEqual(response.status_code, 200)
        refresh_token = json.loads(response.content.decode("utf-8"))["refresh_token"]
        new_token = Token.objects.get(refresh_token=refresh_token)
        self.assertGreater(new_token.refresh_expires_at, token.refresh_expires_at)

        # Expired: rejected.
        new_token.refresh_expires_at = timezone.now() - timedelta(seconds=1)
        new_token.save()
        response = self._post_request(self._refresh_token_post_data(refresh_token))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

    def test_refresh_token_does_not_expire_by_default(self):
        code = self._create_code()
        response = self._post_request(self._auth_code_post_data(code=code.code))
        refresh_token = json.loads(response.content.decode("utf-8"))["refresh_token"]
        self.assertIsNone(Token.objects.get(refresh_token=refresh_token).refresh_expires_at)

    def test_token_issued_signal(self):
        """
        token_issued is sent for every grant that creates a token.
        See: https://github.com/juanifioren/django-oidc-provider/issues/450
        """
        received = []

        def receiver(sender, **kwargs):
            received.append(kwargs)

        token_issued.connect(receiver)
        self.addCleanup(token_issued.disconnect, receiver)

        code = self._create_code()
        with self.assertLogs("oidc_provider.views", "INFO") as logs:
            response = self._post_request(self._auth_code_post_data(code=code.code))
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["grant_type"], "authorization_code")
        self.assertEqual(received[0]["user"], self.user)
        self.assertEqual(received[0]["client"], self.client)
        self.assertEqual(received[0]["scope"], TokenTestCase.SCOPE_LIST)
        self.assertIn("Token issued", logs.output[0])

        refresh_token = json.loads(response.content.decode("utf-8"))["refresh_token"]
        self._post_request(self._refresh_token_post_data(refresh_token))
        self.assertEqual(len(received), 2)
        self.assertEqual(received[1]["grant_type"], "refresh_token")

        # A failed request doesn't send it.
        self._post_request(self._refresh_token_post_data(refresh_token))
        self.assertEqual(len(received), 2)

        # Client credentials: no user.
        self.client.scope = ["scopeone"]
        self.client.save()
        self._post_request(self._client_credentials_post_data())
        self.assertEqual(len(received), 3)
        self.assertEqual(received[2]["grant_type"], "client_credentials")
        self.assertIsNone(received[2]["user"])

    def test_debug_logs_do_not_leak_secrets(self):
        """Failed token requests must not write secrets, codes or tokens to the logs."""
        with self.assertLogs("oidc_provider", "DEBUG") as logs:
            post_data = self._auth_code_post_data(code="secret-code-value")
            post_data["client_secret"] = "wrong-secret"
            self._post_request(post_data)
            self._post_request(self._auth_code_post_data(code="secret-code-value"))
            self._post_request(self._refresh_token_post_data("secret-refresh-value"))
        output = "\n".join(logs.output)
        for secret in (self.client.client_secret, "secret-code-value", "secret-refresh-value"):
            self.assertNotIn(secret, output)

    def test_no_id_token_without_authentication(self):
        """
        A grant that is not an OpenID Connect authentication (no openid scope)
        must not return an id_token, neither on code exchange nor on refresh.
        """
        code = create_code(
            user=self.user,
            client=self.client,
            scope=["email"],
            nonce=FAKE_NONCE,
            is_authentication=False,
        )
        code.save()

        response = self._post_request(self._auth_code_post_data(code=code.code))
        self.assertEqual(response.status_code, 200)
        response_dic1 = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", response_dic1)
        self.assertNotIn("id_token", response_dic1)

        post_data = self._refresh_token_post_data(response_dic1["refresh_token"])
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 200)
        response_dic2 = json.loads(response.content.decode("utf-8"))
        self.assertIn("access_token", response_dic2)
        self.assertNotIn("id_token", response_dic2)

    @override_settings(OIDC_IDTOKEN_INCLUDE_CLAIMS=True)
    def do_refresh_token_check(self, scope=None):
        # Retrieve refresh token
        code = self._create_code()
        self.assertEqual(code.scope, TokenTestCase.SCOPE_LIST)
        post_data = self._auth_code_post_data(code=code.code)
        start_time = time.time()
        with patch("oidc_provider.lib.utils.token.time.time") as time_func:
            time_func.return_value = start_time
            response = self._post_request(post_data)

        response_dic1 = json.loads(response.content.decode("utf-8"))
        id_token1 = decode_id_token(response_dic1["id_token"], self.client)

        # Use refresh token to obtain new token
        post_data = self._refresh_token_post_data(response_dic1["refresh_token"], scope)
        with patch("oidc_provider.lib.utils.token.time.time") as time_func:
            time_func.return_value = start_time + 600
            response = self._post_request(post_data)

        response_dic2 = json.loads(response.content.decode("utf-8"))

        if scope and set(scope) - set(code.scope):  # too broad scope
            self.assertEqual(response.status_code, 400)  # Bad Request
            self.assertIn("error", response_dic2)
            self.assertEqual(response_dic2["error"], "invalid_scope")
            return  # No more checks

        id_token2 = decode_id_token(response_dic2["id_token"], self.client)

        if scope and "email" not in scope:  # narrowed scope The auth
            # The auth code request had email in scope, so it should be
            # in the first id token
            self.assertIn("email", id_token1)
            # but the refresh request had no email in scope
            self.assertNotIn("email", id_token2, "email was not requested")

        self.assertNotEqual(response_dic1["id_token"], response_dic2["id_token"])
        self.assertNotEqual(response_dic1["access_token"], response_dic2["access_token"])
        self.assertNotEqual(response_dic1["refresh_token"], response_dic2["refresh_token"])

        # http://openid.net/specs/openid-connect-core-1_0.html#rfc.section.12.2
        self.assertEqual(id_token1["iss"], id_token2["iss"])
        self.assertEqual(id_token1["sub"], id_token2["sub"])
        self.assertNotEqual(id_token1["iat"], id_token2["iat"])
        self.assertEqual(id_token1["iat"], int(start_time))
        self.assertEqual(id_token2["iat"], int(start_time + 600))
        self.assertEqual(id_token1["aud"], id_token2["aud"])
        self.assertEqual(id_token1["auth_time"], id_token2["auth_time"])
        self.assertEqual(id_token1.get("azp"), id_token2.get("azp"))

        # Refresh token can't be reused
        post_data = self._refresh_token_post_data(response_dic1["refresh_token"])
        response = self._post_request(post_data)
        self.assertIn("invalid_grant", response.content.decode("utf-8"))

        # Old access token is invalidated
        self.assertEqual(self._get_userinfo(response_dic1["access_token"]).status_code, 401)
        self.assertEqual(self._get_userinfo(response_dic2["access_token"]).status_code, 200)

        # Empty refresh token is invalid
        post_data = self._refresh_token_post_data("")
        response = self._post_request(post_data)
        self.assertIn("invalid_grant", response.content.decode("utf-8"))

        # No refresh token is invalid
        post_data = self._refresh_token_post_data("")
        del post_data["refresh_token"]
        response = self._post_request(post_data)
        self.assertIn("invalid_grant", response.content.decode("utf-8"))

    def test_client_redirect_uri(self):
        """
        Validate that client redirect URIs exactly match registered
        URIs, and that unregistered URIs or URIs with query parameters are rejected.
        See http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest and
        http://openid.net/specs/openid-connect-core-1_0.html#HybridTokenRequest.
        """
        code = self._create_code()
        post_data = self._auth_code_post_data(code=code.code)

        # Unregistered URI
        post_data["redirect_uri"] = "http://invalid.example.org"

        response = self._post_request(post_data)
        self.assertIn("invalid_grant", response.content.decode("utf-8"))

        # Registered URI, but with query string appended
        post_data["redirect_uri"] = self.client.default_redirect_uri + "?foo=bar"

        response = self._post_request(post_data)
        self.assertIn("invalid_grant", response.content.decode("utf-8"))

        # Registered URI
        post_data["redirect_uri"] = self.client.default_redirect_uri

        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 200)

    def test_redirect_uri_must_match_authorization_request(self):
        """
        The redirect_uri must be identical to the one of the authorization request,
        not just any registered one.
        See https://openid.net/specs/openid-connect-core-1_0.html#TokenRequestValidation
        and https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
        """
        self.client.redirect_uris = ["http://example.com/", "http://example.com/other"]
        self.client.save()
        code = self._create_code(redirect_uri="http://example.com/other")
        post_data = self._auth_code_post_data(code=code.code)

        # Registered, but not the one used to get the code.
        post_data["redirect_uri"] = "http://example.com/"
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

        # Missing.
        del post_data["redirect_uri"]
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

        post_data["redirect_uri"] = "http://example.com/other"
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 200)

    def test_code_without_stored_redirect_uri_accepts_registered_uris(self):
        """
        Codes issued before the redirect_uri was stored still work with any
        registered URI until they expire.
        """
        code = self._create_code(redirect_uri="")
        post_data = self._auth_code_post_data(code=code.code)

        post_data["redirect_uri"] = "http://invalid.example.org"
        response = self._post_request(post_data)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

        post_data["redirect_uri"] = self.client.default_redirect_uri
        response = self._post_request(post_data)
        self.assertEqual(response.status_code, 200)

    def test_request_methods(self):
        """
        Client sends an HTTP POST request to the Token Endpoint. Other request
        methods MUST NOT be allowed.
        """
        url = reverse("oidc_provider:token")

        requests = [
            self.factory.get(url),
            self.factory.put(url),
            self.factory.delete(url),
        ]

        for request in requests:
            response = TokenView.as_view()(request)

            self.assertEqual(
                response.status_code,
                405,
                msg=request.method + " request does not return a 405 status.",
            )

        request = self.factory.post(url)

        response = TokenView.as_view()(request)

        self.assertEqual(
            response.status_code, 400, msg=request.method + " request does not return a 400 status."
        )

    def test_client_authentication(self):
        """
        The authorization server support including the
        client credentials in the request-body using the `client_id` and
        `client_secret`parameters.

        See: http://tools.ietf.org/html/rfc6749#section-2.3.1
        """
        code = self._create_code()

        # Test a valid request to the token endpoint.
        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        self.assertNotIn(
            "invalid_client",
            response.content.decode("utf-8"),
            msg="Client authentication fails using request-body credentials.",
        )

        # Now, test with an invalid client_id.
        invalid_data = post_data.copy()
        invalid_data["client_id"] = self.client.client_id * 2  # Fake id.

        # Create another grant code.
        code = self._create_code()
        invalid_data["code"] = code.code

        response = self._post_request(invalid_data)

        self.assertIn(
            "invalid_client",
            response.content.decode("utf-8"),
            msg='Client authentication success with an invalid "client_id".',
        )

        # Now, test using HTTP Basic Authentication method.
        basicauth_data = post_data.copy()

        # Create another grant code.
        code = self._create_code()
        basicauth_data["code"] = code.code

        del basicauth_data["client_id"]
        del basicauth_data["client_secret"]

        response = self._post_request(basicauth_data, self._password_grant_auth_header())
        response.content.decode("utf-8")

        self.assertNotIn(
            "invalid_client",
            response.content.decode("utf-8"),
            msg="Client authentication fails using HTTP Basic Auth.",
        )

    def test_access_token_contains_nonce(self):
        """
        If present in the Authentication Request, Authorization Servers MUST
        include a nonce Claim in the ID Token with the Claim Value being the
        nonce value sent in the Authentication Request.
        If the client does not supply a nonce parameter, it SHOULD not be
        included in the `id_token`.

        See http://openid.net/specs/openid-connect-core-1_0.html#IDToken
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("nonce"), FAKE_NONCE)

        # Client does not supply a nonce parameter.
        code.nonce = ""
        code.save()

        response = self._post_request(post_data)
        response_dic = json.loads(response.content.decode("utf-8"))

        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("nonce"), None)

    def test_id_token_contains_at_hash(self):
        """
        If access_token is included, the id_token SHOULD contain an at_hash.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertTrue(id_token.get("at_hash"))

    def test_idtoken_sign_validation(self):
        """
        We MUST validate the signature of the ID Token according to JWS
        using the algorithm specified in the alg Header Parameter of
        the JOSE Header.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)
        response_dic = json.loads(response.content.decode("utf-8"))

        # This will raise an exception if verification fails
        decode_id_token(response_dic["id_token"], self.client)

    def test_idtoken_sign_validation_fail(self):
        bad_id_token = jwt.encode({"some": "payload"}, "wrong_key", algorithm="HS256")

        with self.assertRaises(expected_exception=jwt.InvalidTokenError):
            decode_id_token(bad_id_token, self.client)

    @override_settings(
        OIDC_IDTOKEN_SUB_GENERATOR="oidc_provider.tests.app.utils.fake_sub_generator"
    )
    def test_custom_sub_generator(self):
        """
        Test custom function for setting OIDC_IDTOKEN_SUB_GENERATOR.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("sub"), self.user.email)

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=("oidc_provider.tests.app.utils.fake_idtoken_processing_hook",)
    )
    def test_additional_idtoken_processing_hook(self):
        """
        Test custom function for setting OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("test_idtoken_processing_hook"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email"), self.user.email)

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=[
            "oidc_provider.tests.app.utils.fake_idtoken_processing_hook",
        ]
    )
    def test_additional_idtoken_processing_hook_one_element_in_list(self):
        """
        Test custom function for setting OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("test_idtoken_processing_hook"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email"), self.user.email)

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=[
            "oidc_provider.tests.app.utils.fake_idtoken_processing_hook",
            "oidc_provider.tests.app.utils.fake_idtoken_processing_hook2",
        ]
    )
    def test_additional_idtoken_processing_hook_two_elements_in_list(self):
        """
        Test custom function for setting OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("test_idtoken_processing_hook"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email"), self.user.email)

        self.assertEqual(id_token.get("test_idtoken_processing_hook2"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email2"), self.user.email)

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=(
            "oidc_provider.tests.app.utils.fake_idtoken_processing_hook",
            "oidc_provider.tests.app.utils.fake_idtoken_processing_hook2",
        )
    )
    def test_additional_idtoken_processing_hook_two_elements_in_tuple(self):
        """
        Test custom function for setting OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        code = self._create_code()

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token.get("test_idtoken_processing_hook"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email"), self.user.email)

        self.assertEqual(id_token.get("test_idtoken_processing_hook2"), FAKE_RANDOM_STRING)
        self.assertEqual(id_token.get("test_idtoken_processing_hook_user_email2"), self.user.email)

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=("oidc_provider.tests.app.utils.fake_idtoken_processing_hook3")
    )
    def test_additional_idtoken_processing_hook_scope_available(self):
        """
        Test scope is available in OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        id_token = self._request_id_token_with_scope(["openid", "email", "profile", "dummy"])
        self.assertEqual(
            id_token.get("scope_of_token_passed_to_processing_hook"),
            ["openid", "email", "profile", "dummy"],
        )

    @override_settings(
        OIDC_IDTOKEN_PROCESSING_HOOK=("oidc_provider.tests.app.utils.fake_idtoken_processing_hook4")
    )
    def test_additional_idtoken_processing_hook_kwargs(self):
        """
        Test correct kwargs are passed to OIDC_IDTOKEN_PROCESSING_HOOK.
        """
        id_token = self._request_id_token_with_scope(["openid", "profile"])
        kwargs_passed = id_token.get("kwargs_passed_to_processing_hook")
        assert kwargs_passed
        self.assertTrue(kwargs_passed.get("token").startswith("<Token: Some Client -"))
        self.assertEqual(kwargs_passed.get("request"), "<WSGIRequest: POST '/openid/token'>")
        self.assertEqual(set(kwargs_passed.keys()), {"token", "request"})

    def _request_id_token_with_scope(self, scope):
        code = self._create_code(scope)

        post_data = self._auth_code_post_data(code=code.code)

        response = self._post_request(post_data)

        response_dic = json.loads(response.content.decode("utf-8"))
        id_token = jwt.decode(response_dic["id_token"], options={"verify_signature": False})
        return id_token

    def test_pkce_parameters(self):
        """
        Test Proof Key for Code Exchange by OAuth Public Clients.
        https://tools.ietf.org/html/rfc7636
        """
        code = create_code(
            user=self.user,
            client=self.client,
            scope=["openid", "email"],
            nonce=FAKE_NONCE,
            is_authentication=True,
            code_challenge=FAKE_CODE_CHALLENGE,
            code_challenge_method="S256",
        )
        code.save()

        post_data = self._auth_code_post_data(code=code.code)

        # Add parameters.
        post_data["code_verifier"] = FAKE_CODE_VERIFIER

        response = self._post_request(post_data)

        self.assertIn("access_token", json.loads(response.content.decode("utf-8")))

    def test_pkce_missing_code_verifier(self):
        """
        Test that a request to the token endpoint without the PKCE parameter
        fails when PKCE was used during the authorization request.
        """

        code = create_code(
            user=self.user,
            client=self.client,
            scope=["openid", "email"],
            nonce=FAKE_NONCE,
            is_authentication=True,
            code_challenge=FAKE_CODE_CHALLENGE,
            code_challenge_method="S256",
        )
        code.save()

        post_data = self._auth_code_post_data(code=code.code)

        assert "code_verifier" not in post_data

        response = self._post_request(post_data)

        assert json.loads(response.content.decode("utf-8")).get("error") == "invalid_grant"

    def _pkce_token_request(self, code_challenge, method, code_verifier):
        code = create_code(
            user=self.user,
            client=self.client,
            scope=["openid", "email"],
            nonce=FAKE_NONCE,
            is_authentication=True,
            code_challenge=code_challenge,
            code_challenge_method=method,
        )
        code.save()
        post_data = self._auth_code_post_data(code=code.code)
        post_data["code_verifier"] = code_verifier
        response = self._post_request(post_data)
        return response.status_code, json.loads(response.content.decode("utf-8"))

    def test_pkce_wrong_code_verifier(self):
        """
        A code_verifier that doesn't match the code_challenge is rejected.
        See https://datatracker.ietf.org/doc/html/rfc7636#section-4.6
        """
        status, body = self._pkce_token_request(FAKE_CODE_CHALLENGE, "S256", "x" * 43)

        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_grant")
        self.assertFalse(Token.objects.exists())

    def test_pkce_plain_method(self):
        """
        With the plain method, the code_verifier must equal the code_challenge.
        See https://datatracker.ietf.org/doc/html/rfc7636#section-4.2
        """
        status, body = self._pkce_token_request(FAKE_CODE_VERIFIER, "plain", FAKE_CODE_VERIFIER)
        self.assertEqual(status, 200)
        self.assertIn("access_token", body)

        status, body = self._pkce_token_request(FAKE_CODE_VERIFIER, "plain", "x" * 43)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_grant")

    def test_pkce_downgrade_rejected(self):
        """
        A code_verifier for a code issued without a code_challenge is rejected.
        See https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1
        """
        status, body = self._pkce_token_request("", "", FAKE_CODE_VERIFIER)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_grant")
        self.assertFalse(Token.objects.exists())

    def test_unsupported_grant_type(self):
        """
        See https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
        """
        post_data = self._client_credentials_post_data()
        post_data["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code"

        response = self._post_request(post_data)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            json.loads(response.content.decode("utf-8"))["error"], "unsupported_grant_type"
        )

    def test_malformed_basic_auth_header(self):
        """
        A Basic header that can't be decoded is treated as no client credentials.
        """
        post_data = {"grant_type": "client_credentials"}
        extras = {"HTTP_AUTHORIZATION": "Basic not-base64!"}

        response = self._post_request(post_data, extras)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_client")

    def test_client_credentials_public_client_rejected(self):
        """
        Only confidential clients can use client_credentials (RFC 6749, 4.4).
        """
        public_client = create_fake_client(response_type="code", is_public=True)
        public_client.scope = ["openid", "email"]
        public_client.save()

        response = self._post_request(
            {"client_id": public_client.client_id, "grant_type": "client_credentials"}
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            json.loads(response.content.decode("utf-8"))["error"], "unauthorized_client"
        )
        self.assertFalse(Token.objects.exists())

    @override_settings(OIDC_INTROSPECTION_VALIDATE_AUDIENCE_SCOPE=False)
    def test_client_credentials_grant_type(self):
        fake_scopes_list = ["scopeone", "scopetwo", INTROSPECTION_SCOPE]

        # Add scope for this client.
        self.client.scope = fake_scopes_list
        self.client.save()

        post_data = self._client_credentials_post_data()
        response = self._post_request(post_data)
        response_dict = json.loads(response.content.decode("utf-8"))

        # Ensure access token exists in the response, also check if scopes are
        # the ones we registered previously.
        self.assertTrue("access_token" in response_dict)
        self.assertEqual(" ".join(fake_scopes_list), response_dict["scope"])

        access_token = response_dict["access_token"]

        # Create a protected resource and test the access_token.

        @require_http_methods(["GET"])
        @protected_resource_view(fake_scopes_list)
        def protected_api(request, *args, **kwargs):
            return JsonResponse({"protected": "information"}, status=200)

        # Deploy view on some url. So, base url could be anything.
        request = self.factory.get(f"/api/protected/?access_token={access_token}")
        response = protected_api(request)
        response_dict = json.loads(response.content.decode("utf-8"))

        self.assertEqual(response.status_code, 200)
        self.assertTrue("protected" in response_dict)

        # Protected resource test ends here.

        # Verify access_token can be validated with token introspection

        response = self.request_client.post(
            reverse("oidc_provider:token-introspection"),
            data={"token": access_token},
            **self._password_grant_auth_header(),
        )
        self.assertEqual(response.status_code, 200)
        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertTrue(response_dict.get("active"))

        # End token introspection test

        # Clean scopes for this client.
        self.client.scope = ""
        self.client.save()

        response = self._post_request(post_data)
        response_dict = json.loads(response.content.decode("utf-8"))

        # It should fail when client does not have any scope added.
        self.assertEqual(400, response.status_code)
        self.assertEqual("invalid_scope", response_dict["error"])

    def test_printing_token_used_by_client_credentials_grant_type(self):
        # Add scope for this client.
        self.client.scope = ["something"]
        self.client.save()

        response = self._post_request(self._client_credentials_post_data())
        response_dict = json.loads(response.content.decode("utf-8"))
        token = Token.objects.get(access_token=response_dict["access_token"])
        self.assertTrue(str(token))

    @override_settings(OIDC_GRANT_TYPE_PASSWORD_ENABLE=True)
    def test_requested_scope(self):
        # GRANT_TYPE=PASSWORD
        response = self._post_request(
            post_data=self._password_grant_post_data(["openid", "invalid_scope"]),
            extras=self._password_grant_auth_header(),
        )

        response_dict = json.loads(response.content.decode("utf-8"))

        # It should fail when client requested an invalid scope.
        self.assertEqual(400, response.status_code)
        self.assertEqual("invalid_scope", response_dict["error"])

        # happy path: no scope
        response = self._post_request(
            post_data=self._password_grant_post_data([]), extras=self._password_grant_auth_header()
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual(TokenTestCase.SCOPE, response_dict["scope"])

        # happy path: single scope
        response = self._post_request(
            post_data=self._password_grant_post_data(["email"]),
            extras=self._password_grant_auth_header(),
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual("email", response_dict["scope"])

        # happy path: multiple scopes
        response = self._post_request(
            post_data=self._password_grant_post_data(["email", "openid"]),
            extras=self._password_grant_auth_header(),
        )

        # GRANT_TYPE=CLIENT_CREDENTIALS
        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual("email openid", response_dict["scope"])

        response = self._post_request(
            post_data=self._client_credentials_post_data(["openid", "invalid_scope"])
        )

        response_dict = json.loads(response.content.decode("utf-8"))

        # It should fail when client requested an invalid scope.
        self.assertEqual(400, response.status_code)
        self.assertEqual("invalid_scope", response_dict["error"])

        # happy path: no scope
        response = self._post_request(post_data=self._client_credentials_post_data())

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual(TokenTestCase.SCOPE, response_dict["scope"])

        # happy path: single scope
        response = self._post_request(post_data=self._client_credentials_post_data(["email"]))

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual("email", response_dict["scope"])

        # happy path: multiple scopes
        response = self._post_request(
            post_data=self._client_credentials_post_data(["email", "openid"])
        )

        response_dict = json.loads(response.content.decode("utf-8"))
        self.assertEqual(200, response.status_code)
        self.assertEqual("email openid", response_dict["scope"])


class JwksTestCase(TestCase):
    """
    Test cases for the JSON Web Key Set (JWKS) endpoint.
    This tests the discovery mechanism and key format validation
    that was previously covered implicitly in token tests.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client = create_fake_client(response_type="code", is_public=True)

    def test_jwks_endpoint_returns_valid_json(self):
        """Test that the JWKS endpoint returns valid JSON."""
        request = self.factory.get(reverse("oidc_provider:jwks"))
        response = JwksView.as_view()(request)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/json")

        # Should be able to parse as JSON
        jwks_data = json.loads(response.content.decode("utf-8"))
        self.assertIsInstance(jwks_data, dict)

    def test_jwks_contains_required_fields(self):
        """Test that JWKS response contains the required JWK fields."""
        request = self.factory.get(reverse("oidc_provider:jwks"))
        response = JwksView.as_view()(request)
        jwks_data = json.loads(response.content.decode("utf-8"))

        # Should have 'keys' array
        self.assertIn("keys", jwks_data)
        self.assertIsInstance(jwks_data["keys"], list)
        self.assertGreater(len(jwks_data["keys"]), 0)

        # Each key should have required JWK fields
        for key in jwks_data["keys"]:
            self.assertIn("kty", key)  # Key type
            self.assertIn("use", key)  # Key use
            self.assertIn("kid", key)  # Key ID
            self.assertIn("n", key)  # RSA modulus
            self.assertIn("e", key)  # RSA exponent
            self.assertIn("alg", key)  # Algorithm

            # Should be RSA key for signing
            self.assertEqual(key["kty"], "RSA")
            self.assertEqual(key["use"], "sig")

    def test_jwks_keys_work_with_pyjwt(self):
        """Test that keys from JWKS endpoint work with PyJWT for verification."""
        # Get JWKS
        request = self.factory.get(reverse("oidc_provider:jwks"))
        response = JwksView.as_view()(request)
        jwks_data = json.loads(response.content.decode("utf-8"))

        # Get the first key
        jwk = jwks_data["keys"][0]

        # Convert JWK to RSA public key
        n = int.from_bytes(base64.urlsafe_b64decode(jwk["n"] + "=="), byteorder="big")
        e = int.from_bytes(base64.urlsafe_b64decode(jwk["e"] + "=="), byteorder="big")

        public_key = RSAPublicNumbers(e, n).public_key()

        # Create a test token using our encode function
        test_payload = {
            "iss": "test",
            "sub": "123",
            "aud": self.client.client_id,
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

        # Encode with our function
        test_token = encode_id_token(test_payload, self.client)

        # Should be able to verify with the public key from JWKS
        decoded = jwt.decode(
            test_token,
            public_key,
            algorithms=["RS256"],
            options={
                "verify_aud": False,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )

        self.assertEqual(decoded["sub"], "123")
        self.assertEqual(decoded["aud"], self.client.client_id)

    def test_jwks_integration_with_token_validation(self):
        """Test that JWKS keys can be used to validate actual ID tokens."""
        # Get keys using both methods
        jwks_request = self.factory.get(reverse("oidc_provider:jwks"))
        jwks_response = JwksView.as_view()(jwks_request)
        jwks_data = json.loads(jwks_response.content.decode("utf-8"))

        client_keys = get_client_alg_keys(self.client)

        # Should have keys from both methods
        self.assertGreater(len(jwks_data["keys"]), 0)
        self.assertGreater(len(client_keys), 0)

        # The kid should match between JWKS and client keys
        jwks_kids = {key["kid"] for key in jwks_data["keys"]}
        client_kids = {key["kid"] for key in client_keys}
        self.assertEqual(jwks_kids, client_kids)


class RSAKeyCachingTestCase(TestCase):
    """
    Test cases for RSA key caching functionality to ensure:
    1. Keys are cached for performance
    2. Cache is cleaned up when keys are removed
    3. No memory leaks occur
    """

    def setUp(self):
        self.token_utils = oidc_provider.lib.utils.token

        call_command("creatersakey")
        call_command("creatersakey")  # Create additional test data

        # Start with clean cache
        self.token_utils._rsa_key_cache.clear()

        # Create test client using the correct pattern
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client = create_fake_client(response_type="code")
        # Ensure it uses RS256 (default, but let's be explicit)
        self.client.jwt_alg = "RS256"
        self.client.save()

    def test_rsa_key_caching_performance(self):
        """Test that RSA key caching provides performance benefits."""
        # Clear cache to start fresh
        self.token_utils._rsa_key_cache.clear()

        # Ensure cache is empty
        self.assertEqual(len(self.token_utils._rsa_key_cache), 0)

        # First call should populate cache (slower)
        start_time = time.time()
        keys1 = self.token_utils.get_client_alg_keys(self.client)
        first_call_time = time.time() - start_time

        # Cache should now have entries
        self.assertGreater(len(self.token_utils._rsa_key_cache), 0)
        self.assertGreater(len(keys1), 0)

        # Second call should use cache (much faster)
        start_time = time.time()
        keys2 = self.token_utils.get_client_alg_keys(self.client)
        second_call_time = time.time() - start_time

        # Results should be identical
        self.assertEqual(len(keys1), len(keys2))
        self.assertEqual(keys1[0]["kid"], keys2[0]["kid"])
        self.assertEqual(keys1[0]["algorithm"], keys2[0]["algorithm"])

        # Second call should be significantly faster (cache hit)
        # Note: This is a rough performance test, actual speedup is ~1000x
        self.assertLess(second_call_time, first_call_time * 0.5)

    def test_rsa_key_cache_cleanup_on_key_deletion(self):
        """Test that cache is cleaned up when RSA keys are deleted from DB."""
        # Load keys into cache
        keys_before = self.token_utils.get_client_alg_keys(self.client)
        initial_cache_size = len(self.token_utils._rsa_key_cache)
        initial_key_count = len(keys_before)

        self.assertGreater(initial_cache_size, 0)
        self.assertGreater(initial_key_count, 0)

        # Manually add a fake cache entry to simulate a deleted key
        fake_cache_key = "rsa_key_fake_deleted_key"
        self.token_utils._rsa_key_cache[fake_cache_key] = {
            "private_key": "fake_private_key",
            "public_key": "fake_public_key",
        }

        # Cache should now have the fake entry
        self.assertEqual(len(self.token_utils._rsa_key_cache), initial_cache_size + 1)
        self.assertIn(fake_cache_key, self.token_utils._rsa_key_cache)

        # Call get_client_alg_keys again - should clean up the fake entry
        keys_after = self.token_utils.get_client_alg_keys(self.client)

        # Cache should be cleaned up
        self.assertEqual(len(self.token_utils._rsa_key_cache), initial_cache_size)
        self.assertNotIn(fake_cache_key, self.token_utils._rsa_key_cache)

        # Key results should be unchanged
        self.assertEqual(len(keys_after), initial_key_count)

    def test_rsa_key_cache_cleanup_on_all_keys_deleted(self):
        """Test that cache is completely cleaned when all RSA keys are deleted."""
        # Load keys into cache
        self.token_utils.get_client_alg_keys(self.client)
        self.assertGreater(len(self.token_utils._rsa_key_cache), 0)

        # Delete all RSA keys from database
        RSAKey.objects.all().delete()

        # Calling get_client_alg_keys should raise exception and clean cache
        with self.assertRaises(Exception) as context:
            self.token_utils.get_client_alg_keys(self.client)

        self.assertIn("You must add at least one RSA Key", str(context.exception))

        # Cache should be completely empty
        self.assertEqual(len(self.token_utils._rsa_key_cache), 0)

    def test_rsa_key_cache_with_multiple_keys(self):
        """Test caching behavior with multiple RSA keys."""
        # Create additional RSA keys
        call_command("creatersakey")
        call_command("creatersakey")

        # Should now have multiple keys
        all_keys = RSAKey.objects.all()
        self.assertGreater(len(all_keys), 1)

        # Load keys into cache
        client_keys = self.token_utils.get_client_alg_keys(self.client)

        # Cache should have entries for all keys
        self.assertEqual(len(self.token_utils._rsa_key_cache), len(all_keys))
        self.assertEqual(len(client_keys), len(all_keys))

        # All keys should be properly structured
        for key_info in client_keys:
            self.assertIn("key", key_info)  # private key
            self.assertIn("public_key", key_info)  # public key
            self.assertIn("kid", key_info)
            self.assertIn("algorithm", key_info)
            self.assertEqual(key_info["algorithm"], "RS256")

    def test_rsa_key_cache_clear_function(self):
        """Test the manual cache clear function."""
        # Load keys into cache
        self.token_utils.get_client_alg_keys(self.client)

        self.assertGreater(len(self.token_utils._rsa_key_cache), 0)

        # Clear cache manually
        self.token_utils._rsa_key_cache.clear()

        # Cache should be empty
        self.assertEqual(len(self.token_utils._rsa_key_cache), 0)

        # Should be able to load keys again
        keys = self.token_utils.get_client_alg_keys(self.client)
        self.assertGreater(len(keys), 0)
        self.assertGreater(len(self.token_utils._rsa_key_cache), 0)

    def test_rsa_key_cache_contains_correct_key_types(self):
        """Test that cached keys contain the correct cryptography key objects."""
        # Load keys into cache
        client_keys = self.token_utils.get_client_alg_keys(self.client)

        # Check that cache contains proper key objects
        for cache_key, key_pair in self.token_utils._rsa_key_cache.items():
            self.assertIn("private_key", key_pair)
            self.assertIn("public_key", key_pair)

            # Should be actual cryptography key objects
            self.assertIsInstance(key_pair["private_key"], RSAPrivateKey)
            self.assertIsInstance(key_pair["public_key"], RSAPublicKey)

        # Check that client keys reference the same objects
        for key_info in client_keys:
            cache_key = f"rsa_key_{key_info['kid']}"
            cached_pair = self.token_utils._rsa_key_cache[cache_key]

            # Should be the exact same objects (not copies)
            self.assertIs(key_info["key"], cached_pair["private_key"])
            self.assertIs(key_info["public_key"], cached_pair["public_key"])

    def test_hs256_no_caching(self):
        """Test that HS256 clients don't use RSA key caching."""
        # Create HS256 client
        hs256_client = create_fake_client(response_type="code")
        hs256_client.jwt_alg = "HS256"
        hs256_client.save()

        # Clear cache
        self.token_utils._rsa_key_cache.clear()

        # Get keys for HS256 client
        hs256_keys = self.token_utils.get_client_alg_keys(hs256_client)

        # Should have keys but no cache entries (HS256 doesn't use caching)
        self.assertEqual(len(hs256_keys), 1)
        self.assertEqual(hs256_keys[0]["algorithm"], "HS256")

        self.assertEqual(len(self.token_utils._rsa_key_cache), 0)  # No RSA caching for HS256

        # Get keys for RS256 client
        rs256_keys = self.token_utils.get_client_alg_keys(self.client)

        # Now should have cache entries for RS256
        self.assertEqual(rs256_keys[0]["algorithm"], "RS256")
        self.assertGreater(len(self.token_utils._rsa_key_cache), 0)

import json
import uuid
from base64 import urlsafe_b64encode
from hashlib import sha256
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.management import call_command
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse

from oidc_provider.lib.utils.token import create_code
from oidc_provider.lib.utils.token import get_rsa_keys
from oidc_provider.models import Token
from oidc_provider.tests.app.utils import FAKE_NONCE
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.tests.app.utils import create_fake_user
from oidc_provider.views import AuthorizeView
from oidc_provider.views import TokenIntrospectionView
from oidc_provider.views import TokenView
from oidc_provider.views import userinfo

ISSUER = "http://localhost:8000/openid"
JWT_ON = {"OIDC_ACCESS_TOKEN_JWT": True}


def at_hash(value):
    digest = sha256(value.encode("ascii")).digest()
    return urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode("ascii")


class JwtAccessTokenTestCase(TestCase):
    """
    JWT access tokens (RFC 9068), enabled with OIDC_ACCESS_TOKEN_JWT.
    """

    def setUp(self):
        call_command("creatersakey")
        self.factory = RequestFactory()
        self.user = create_fake_user()
        self.client = create_fake_client(response_type="code")
        self.client.scope = ["openid", "email", "read_books"]
        self.client.save()

    def _token_request(self, data):
        request = self.factory.post(
            reverse("oidc_provider:token"),
            data=urlencode(data),
            content_type="application/x-www-form-urlencoded",
        )
        return json.loads(TokenView.as_view()(request).content.decode("utf-8"))

    def _code_flow(self):
        code = create_code(
            user=self.user,
            client=self.client,
            scope=["openid", "email"],
            nonce=FAKE_NONCE,
            is_authentication=True,
        )
        code.save()
        return self._token_request(
            {
                "client_id": self.client.client_id,
                "client_secret": self.client.client_secret,
                "redirect_uri": self.client.default_redirect_uri,
                "grant_type": "authorization_code",
                "code": code.code,
            }
        )

    def _decode(self, access_token, audience=None):
        """Verify the token like a resource server would: provider key, typ, aud, iss."""
        header = jwt.get_unverified_header(access_token)
        key = next(k for k in get_rsa_keys() if k["kid"] == header["kid"])
        claims = jwt.decode(
            access_token,
            key["public_key"],
            algorithms=["RS256"],
            audience=audience or self.client.client_id,
            issuer=ISSUER,
        )
        return header, claims

    def _userinfo(self, access_token):
        request = self.factory.get(
            reverse("oidc_provider:userinfo"), HTTP_AUTHORIZATION="Bearer " + access_token
        )
        return userinfo(request)

    def test_disabled_by_default(self):
        response = self._code_flow()

        self.assertEqual(len(response["access_token"]), 32)
        self.assertTrue(Token.objects.filter(access_token=response["access_token"]).exists())

    @override_settings(**JWT_ON)
    def test_code_flow_issues_rfc9068_jwt(self):
        response = self._code_flow()
        header, claims = self._decode(response["access_token"])
        token = Token.objects.get()

        self.assertEqual(header["typ"], "at+jwt")
        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(claims["iss"], ISSUER)
        self.assertEqual(claims["aud"], self.client.client_id)
        self.assertEqual(claims["sub"], str(self.user.id))
        self.assertEqual(claims["client_id"], self.client.client_id)
        self.assertEqual(claims["scope"], "openid email")
        self.assertEqual(claims["jti"], token.access_token)
        self.assertEqual(claims["exp"], int(token.expires_at.timestamp()))
        self.assertIn("iat", claims)

    @override_settings(**JWT_ON)
    def test_id_token_at_hash_matches_jwt(self):
        response = self._code_flow()
        id_token = jwt.decode(response["id_token"], options={"verify_signature": False})

        self.assertEqual(id_token["at_hash"], at_hash(response["access_token"]))

    @override_settings(**JWT_ON)
    def test_refresh_returns_new_jwt(self):
        first = self._code_flow()
        response = self._token_request(
            {
                "client_id": self.client.client_id,
                "client_secret": self.client.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": first["refresh_token"],
            }
        )
        _, claims = self._decode(response["access_token"])
        id_token = jwt.decode(response["id_token"], options={"verify_signature": False})

        self.assertNotEqual(response["access_token"], first["access_token"])
        self.assertEqual(claims["jti"], Token.objects.get().access_token)
        self.assertEqual(id_token["at_hash"], at_hash(response["access_token"]))

    @override_settings(**JWT_ON)
    def test_client_credentials_sub_is_client_id(self):
        response = self._token_request(
            {
                "client_id": self.client.client_id,
                "client_secret": self.client.client_secret,
                "grant_type": "client_credentials",
                "scope": "read_books",
            }
        )
        _, claims = self._decode(response["access_token"])

        self.assertEqual(claims["sub"], self.client.client_id)
        self.assertEqual(claims["scope"], "read_books")

    @override_settings(OIDC_ACCESS_TOKEN_JWT=True, OIDC_ACCESS_TOKEN_JWT_AUDIENCE="https://api")
    def test_audience_setting(self):
        response = self._code_flow()
        _, claims = self._decode(response["access_token"], audience="https://api")

        self.assertEqual(claims["aud"], "https://api")

    @override_settings(
        OIDC_ACCESS_TOKEN_JWT=True,
        OIDC_ACCESS_TOKEN_JWT_PROCESSING_HOOK=(
            "oidc_provider.tests.app.utils.fake_access_token_jwt_processing_hook"
        ),
    )
    def test_processing_hook_adds_claims(self):
        response = self._code_flow()
        _, claims = self._decode(response["access_token"])

        self.assertEqual(claims["roles"], ["editors"])

    @override_settings(**JWT_ON)
    def test_hs256_client_gets_rs256_access_token(self):
        self.client.jwt_alg = "HS256"
        self.client.save()
        response = self._code_flow()
        header, _ = self._decode(response["access_token"])

        self.assertEqual(header["alg"], "RS256")

    @override_settings(**JWT_ON)
    def test_userinfo_accepts_jwt(self):
        response = self._userinfo(self._code_flow()["access_token"])

        self.assertEqual(response.status_code, 200)

    @override_settings(**JWT_ON)
    def test_userinfo_rejects_jwt_signed_with_other_key(self):
        _, claims = self._decode(self._code_flow()["access_token"])
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        forged = jwt.encode(claims, other_key, algorithm="RS256", headers={"typ": "at+jwt"})

        self.assertEqual(self._userinfo(forged).status_code, 401)

    @override_settings(**JWT_ON)
    def test_id_token_is_not_an_access_token(self):
        response = self._userinfo(self._code_flow()["id_token"])

        self.assertEqual(response.status_code, 401)

    @override_settings(**JWT_ON)
    def test_revoked_jwt_is_rejected(self):
        access_token = self._code_flow()["access_token"]
        Token.objects.all().delete()

        self.assertEqual(self._userinfo(access_token).status_code, 401)

    def test_jwt_still_works_after_turning_setting_off(self):
        with self.settings(**JWT_ON):
            access_token = self._code_flow()["access_token"]

        self.assertEqual(self._userinfo(access_token).status_code, 200)

    @override_settings(**JWT_ON)
    def test_opaque_tokens_still_work_after_turning_setting_on(self):
        with self.settings(OIDC_ACCESS_TOKEN_JWT=False):
            access_token = self._code_flow()["access_token"]

        self.assertEqual(self._userinfo(access_token).status_code, 200)

    @override_settings(**JWT_ON)
    def test_introspection_accepts_jwt(self):
        access_token = self._code_flow()["access_token"]
        self.client.scope = ["token_introspection", self.client.client_id]
        self.client.save()

        request = self.factory.post(
            reverse("oidc_provider:token-introspection"),
            data={
                "client_id": self.client.client_id,
                "client_secret": self.client.client_secret,
                "token": access_token,
            },
        )
        response = json.loads(TokenIntrospectionView.as_view()(request).content.decode("utf-8"))

        self.assertTrue(response["active"])
        self.assertEqual(response["sub"], str(self.user.id))

    @override_settings(**JWT_ON)
    def test_implicit_flow_returns_jwt_with_matching_at_hash(self):
        client = create_fake_client(response_type="id_token token")
        request = self.factory.post(
            reverse("oidc_provider:authorize"),
            data={
                "client_id": client.client_id,
                "redirect_uri": client.default_redirect_uri,
                "response_type": "id_token token",
                "scope": "openid email",
                "state": uuid.uuid4().hex,
                "nonce": uuid.uuid4().hex,
                "allow": "Accept",
            },
        )
        request.user = self.user
        response = AuthorizeView.as_view()(request)
        fragment = parse_qs(urlsplit(response["Location"]).fragment)
        access_token = fragment["access_token"][0]
        id_token = jwt.decode(fragment["id_token"][0], options={"verify_signature": False})

        self.assertEqual(jwt.get_unverified_header(access_token)["typ"], "at+jwt")
        self.assertEqual(id_token["at_hash"], at_hash(access_token))

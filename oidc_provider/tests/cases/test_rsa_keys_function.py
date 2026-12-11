import json

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.management import call_command
from django.test import RequestFactory
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse

from oidc_provider.lib.utils import token as token_utils
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.models import RSAKey
from oidc_provider.tests.app import utils as test_utils
from oidc_provider.tests.app.utils import create_fake_client
from oidc_provider.views import JwksView


def _new_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("utf-8")


class RSAKeysFunctionTestCase(TestCase):
    """
    OIDC_RSA_KEYS_FUNCTION loads the signing keys from somewhere other than the RSAKey
    table. Signing and the JWKS endpoint use the same keys.
    """

    def setUp(self):
        token_utils._rsa_key_cache.clear()
        self.client = create_fake_client(response_type="code")
        self.client.jwt_alg = "RS256"
        self.factory = RequestFactory()

    def tearDown(self):
        test_utils.FAKE_RSA_KEYS.clear()
        token_utils._rsa_key_cache.clear()

    def _jwks(self):
        response = JwksView.as_view()(self.factory.get(reverse("oidc_provider:jwks")))
        return json.loads(response.content.decode("utf-8"))["keys"]

    def test_default_uses_rsakey_table(self):
        call_command("creatersakey")
        kid = RSAKey.objects.get().kid

        token = encode_id_token({"sub": "1"}, self.client)

        self.assertEqual(jwt.get_unverified_header(token)["kid"], kid)
        self.assertEqual([key["kid"] for key in self._jwks()], [kid])

    @override_settings(OIDC_RSA_KEYS_FUNCTION="oidc_provider.tests.app.utils.fake_rsa_keys")
    def test_custom_keys_sign_and_are_published(self):
        call_command("creatersakey")  # ignored with a custom function
        test_utils.FAKE_RSA_KEYS.extend(
            [{"kid": "vault-1", "key": _new_pem()}, {"kid": "vault-2", "key": _new_pem()}]
        )

        token = encode_id_token({"sub": "1"}, self.client)

        self.assertEqual(jwt.get_unverified_header(token)["kid"], "vault-1")
        self.assertEqual(decode_id_token(token, self.client)["sub"], "1")
        jwks = self._jwks()
        self.assertEqual([key["kid"] for key in jwks], ["vault-1", "vault-2"])
        # The published key verifies the token.
        public_key = jwt.PyJWK(jwks[0]).key
        self.assertEqual(jwt.decode(token, public_key, algorithms=["RS256"])["sub"], "1")

    @override_settings(OIDC_RSA_KEYS_FUNCTION="oidc_provider.tests.app.utils.fake_rsa_keys")
    def test_pem_bytes_accepted(self):
        test_utils.FAKE_RSA_KEYS.append({"kid": "bytes", "key": _new_pem().encode("utf-8")})

        token = encode_id_token({"sub": "1"}, self.client)

        self.assertEqual(decode_id_token(token, self.client)["sub"], "1")

    @override_settings(OIDC_RSA_KEYS_FUNCTION="oidc_provider.tests.app.utils.fake_rsa_keys")
    def test_key_replaced_under_same_kid(self):
        test_utils.FAKE_RSA_KEYS.append({"kid": "rotating", "key": _new_pem()})
        old_n = self._jwks()[0]["n"]

        test_utils.FAKE_RSA_KEYS[0] = {"kid": "rotating", "key": _new_pem()}

        self.assertNotEqual(self._jwks()[0]["n"], old_n)

    @override_settings(OIDC_RSA_KEYS_FUNCTION="oidc_provider.tests.app.utils.fake_rsa_keys")
    def test_no_keys(self):
        self.assertEqual(self._jwks(), [])
        with self.assertRaisesMessage(Exception, "You must add at least one RSA Key."):
            encode_id_token({"sub": "1"}, self.client)

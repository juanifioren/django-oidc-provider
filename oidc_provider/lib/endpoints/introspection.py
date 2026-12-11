import logging

from django.http import JsonResponse

from oidc_provider import settings
from oidc_provider.lib.errors import TokenIntrospectionError
from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.common import run_processing_hook
from oidc_provider.lib.utils.oauth2 import extract_client_auth
from oidc_provider.lib.utils.sanitization import sanitize_client_id
from oidc_provider.lib.utils.token import access_token_lookup_value
from oidc_provider.models import Client
from oidc_provider.models import Token

logger = logging.getLogger(__name__)

INTROSPECTION_SCOPE = "token_introspection"


class TokenIntrospectionEndpoint(object):
    def __init__(self, request):
        self.request = request
        self.params = {}
        self.token = None
        self.id_token = None
        self.client = None
        self._extract_params()

    def _extract_params(self):
        # Introspection only supports POST requests
        self.params["token"] = self.request.POST.get("token")
        client_id, client_secret = extract_client_auth(self.request)
        self.params["client_id"] = sanitize_client_id(client_id)
        self.params["client_secret"] = client_secret

    def validate_params(self):
        if not (self.params["client_id"] and self.params["client_secret"]):
            logger.debug("[Introspection] No client credentials provided")
            raise TokenIntrospectionError()
        if not self.params["token"]:
            logger.debug("[Introspection] No token provided")
            raise TokenIntrospectionError()
        lookup_value = access_token_lookup_value(self.params["token"])
        try:
            if not lookup_value:
                raise Token.DoesNotExist()
            self.token = Token.objects.get(access_token=lookup_value)
        except Token.DoesNotExist:
            logger.debug("[Introspection] Token does not exist")
            raise TokenIntrospectionError()
        if self.token.has_expired():
            logger.debug("[Introspection] Token has expired")
            raise TokenIntrospectionError()

        try:
            self.client = Client.objects.get(client_id=self.params["client_id"])
        except Client.DoesNotExist:
            logger.debug("[Introspection] No valid client for id: %s", self.params["client_id"])
            raise TokenIntrospectionError()
        if not self.client.check_secret(self.params["client_secret"]):
            logger.debug(
                "[Introspection] Invalid client secret for client %s", self.client.client_id
            )
            raise TokenIntrospectionError()
        if INTROSPECTION_SCOPE not in self.client.scope:
            logger.debug(
                "[Introspection] Client %s does not have introspection scope",
                self.params["client_id"],
            )
            raise TokenIntrospectionError()

        self.id_token = self.token.id_token

        if settings.get("OIDC_INTROSPECTION_VALIDATE_AUDIENCE_SCOPE"):
            audience = self.audience
            if audience not in self.client.scope:
                logger.debug(
                    "[Introspection] Client %s does not audience scope %s",
                    self.params["client_id"],
                    audience,
                )
                raise TokenIntrospectionError()

    @property
    def audience(self):
        # The ID Token's aud when there is one, otherwise the client the token was issued to.
        return (self.id_token or {}).get("aud") or self.token.client.client_id

    def create_response_dic(self):
        """
        Describe the access token itself (RFC 7662 2.2), so tokens without an ID Token
        (OAuth2 requests, client_credentials) get the same metadata.
        """
        id_token = self.id_token or {}
        response_dic = {
            "active": True,
            "client_id": self.token.client.client_id,
            "token_type": "bearer",
            "exp": int(self.token.expires_at.timestamp()),
            "iss": id_token.get("iss") or get_issuer(request=self.request),
            "aud": self.audience,
        }
        # Tokens from client_credentials have no user, so no sub.
        if id_token.get("sub"):
            response_dic["sub"] = id_token["sub"]
        elif self.token.user is not None:
            response_dic["sub"] = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(
                user=self.token.user
            )
        # The token model doesn't store when it was issued; the ID Token does.
        if id_token.get("iat"):
            response_dic["iat"] = id_token["iat"]
        if settings.get("OIDC_INTROSPECTION_RESPONSE_SCOPE_ENABLE"):
            response_dic["scope"] = " ".join(self.token.scope)
        response_dic = run_processing_hook(
            response_dic,
            "OIDC_INTROSPECTION_PROCESSING_HOOK",
            client=self.client,
            id_token=self.id_token,
        )

        return response_dic

    @classmethod
    def response(cls, dic, status=200):
        """
        Create and return a response object.
        """
        response = JsonResponse(dic, status=status)
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"

        return response

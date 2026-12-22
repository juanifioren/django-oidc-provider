import hashlib
import logging
from base64 import urlsafe_b64encode

from django.contrib.auth import authenticate
from django.db import DatabaseError
from django.http import JsonResponse

from oidc_provider import settings
from oidc_provider.lib.errors import TokenError
from oidc_provider.lib.errors import UserAuthError
from oidc_provider.lib.utils.oauth2 import extract_client_auth
from oidc_provider.lib.utils.sanitization import sanitize_client_id
from oidc_provider.lib.utils.token import create_id_token
from oidc_provider.lib.utils.token import create_token
from oidc_provider.lib.utils.token import encode_access_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.models import Client
from oidc_provider.models import Code
from oidc_provider.models import Token
from oidc_provider.models import hash_code

logger = logging.getLogger(__name__)


class TokenEndpoint:
    def __init__(self, request):
        self.request = request
        self.params = {}
        self.user = None
        # Set when the code doesn't exist, maybe because it was already used.
        self.unknown_code = None
        self._extract_params()

    def _extract_params(self):
        client_id, client_secret = extract_client_auth(self.request)

        self.params["client_id"] = sanitize_client_id(client_id)
        self.params["client_secret"] = client_secret
        self.params["redirect_uri"] = self.request.POST.get("redirect_uri", "")
        self.params["grant_type"] = self.request.POST.get("grant_type", "")
        self.params["code"] = self.request.POST.get("code", "")
        self.params["state"] = self.request.POST.get("state", "")
        self.params["scope"] = self.request.POST.get("scope", "")
        self.params["refresh_token"] = self.request.POST.get("refresh_token", "")
        # PKCE parameter.
        self.params["code_verifier"] = self.request.POST.get("code_verifier")

        self.params["username"] = self.request.POST.get("username", "")
        self.params["password"] = self.request.POST.get("password", "")

    def validate_params(self):
        try:
            self.client = Client.objects.get(client_id=self.params["client_id"])
        except Client.DoesNotExist:
            logger.debug("[Token] Client does not exist: %s", self.params["client_id"])
            raise TokenError("invalid_client")

        if self.client.client_type == "confidential":
            if not self.client.check_secret(self.params["client_secret"]):
                logger.debug("[Token] Invalid client secret for client %s", self.client.client_id)
                raise TokenError("invalid_client")

        if self.params["grant_type"] == "authorization_code":
            try:
                self.code = Code.objects.select_for_update(nowait=True).get(
                    code=self.params["code"]
                )
            except DatabaseError:
                logger.debug("[Token] Code cannot be reused")
                raise TokenError("invalid_grant")
            except Code.DoesNotExist:
                logger.debug("[Token] Code does not exist")
                self.unknown_code = self.params["code"]
                raise TokenError("invalid_grant")

            if not (self.code.client == self.client) or self.code.has_expired():
                logger.debug("[Token] Invalid code: invalid client or code has expired")
                raise TokenError("invalid_grant")

            # The redirect_uri must be identical to the one of the authorization request
            # (RFC 6749 section 4.1.3, OIDC Core 3.1.3.2).
            if self.code.redirect_uri:
                redirect_uri_ok = self.params["redirect_uri"] == self.code.redirect_uri
            else:
                # Codes issued before the redirect_uri was stored.
                redirect_uri_ok = self.params["redirect_uri"] in self.client.redirect_uris
            if not redirect_uri_ok:
                logger.debug("[Token] Invalid redirect uri: %s", self.params["redirect_uri"])
                raise TokenError("invalid_grant")

            # Validate PKCE parameters.
            if self.code.code_challenge:
                if self.params["code_verifier"] is None:
                    raise TokenError("invalid_grant")

                if self.code.code_challenge_method == "S256":
                    new_code_challenge = (
                        urlsafe_b64encode(
                            hashlib.sha256(self.params["code_verifier"].encode("ascii")).digest()
                        )
                        .decode("utf-8")
                        .replace("=", "")
                    )
                else:
                    new_code_challenge = self.params["code_verifier"]

                # TODO: We should explain the error.
                if not (new_code_challenge == self.code.code_challenge):
                    raise TokenError("invalid_grant")
            elif self.params["code_verifier"] is not None:
                # PKCE downgrade: a verifier without a challenge (RFC 9700 2.1.1).
                logger.debug("[Token] code_verifier sent but the code has no code_challenge.")
                raise TokenError("invalid_grant")

        elif self.params["grant_type"] == "password":
            if not settings.get("OIDC_GRANT_TYPE_PASSWORD_ENABLE"):
                raise TokenError("unsupported_grant_type")

            user = authenticate(
                self.request, username=self.params["username"], password=self.params["password"]
            )

            if not user:
                raise UserAuthError()

            self.user = user

        elif self.params["grant_type"] == "refresh_token":
            if not self.params["refresh_token"]:
                logger.debug("[Token] Missing refresh token")
                raise TokenError("invalid_grant")

            # Lock the row, so two concurrent requests can't both rotate the same
            # refresh token (the second one gets invalid_grant).
            try:
                self.token = Token.objects.select_for_update(nowait=True).get(
                    refresh_token=self.params["refresh_token"], client=self.client
                )
            except DatabaseError:
                logger.debug("[Token] Refresh token is being used by another request")
                raise TokenError("invalid_grant")
            except Token.DoesNotExist:
                logger.debug("[Token] Refresh token does not exist")
                raise TokenError("invalid_grant")

            if self.token.has_refresh_expired():
                logger.debug("[Token] Refresh token has expired")
                raise TokenError("invalid_grant")
        elif self.params["grant_type"] == "client_credentials":
            # Only confidential clients can use it (RFC 6749, 4.4).
            if self.client.client_type != "confidential":
                logger.debug("[Token] Public client using client credentials")
                raise TokenError("unauthorized_client")
            if not self.client._scope:
                logger.debug("[Token] Client using client credentials with empty scope")
                raise TokenError("invalid_scope")
        else:
            logger.debug("[Token] Invalid grant type: %s", self.params["grant_type"])
            raise TokenError("unsupported_grant_type")

    def validate_requested_scopes(self):
        """
        Handling validation of requested scope for grant_type=[password|client_credentials]
        """
        token_scopes = []
        if self.params["scope"]:
            # See https://tools.ietf.org/html/rfc6749#section-3.3
            # The value of the scope parameter is expressed
            # as a list of space-delimited, case-sensitive strings
            for scope_requested in self.params["scope"].split(" "):
                if scope_requested in self.client.scope:
                    token_scopes.append(scope_requested)
                else:
                    logger.debug(
                        "[Token] The request scope %s is not supported by client %s",
                        scope_requested,
                        self.client.client_id,
                    )
                    raise TokenError("invalid_scope")
        # if no scopes requested assign client's scopes
        else:
            token_scopes.extend(self.client.scope)
        return token_scopes

    def revoke_unknown_code_tokens(self):
        """
        An authorization code used more than once must be denied, and the tokens issued
        from it should be revoked (RFC 6749 section 4.1.2, OIDC Core 3.1.3.2).
        Used codes are deleted, so their tokens are found by the code's hash.
        """
        if not self.unknown_code:
            return 0
        revoked, _ = Token.objects.filter(
            code_hash=hash_code(self.unknown_code), client=self.client
        ).delete()
        if revoked:
            logger.warning(
                "[Token] Authorization code reused: revoked %s token(s) of client %s",
                revoked,
                self.client.client_id,
            )
        return revoked

    def create_response_dic(self):
        if self.params["grant_type"] == "authorization_code":
            return self.create_code_response_dic()
        elif self.params["grant_type"] == "refresh_token":
            return self.create_refresh_response_dic()
        elif self.params["grant_type"] == "password":
            return self.create_access_token_response_dic()
        elif self.params["grant_type"] == "client_credentials":
            return self.create_client_credentials_response_dic()

    def create_token(self, user, client, scope):
        token = create_token(
            user=user,
            client=client,
            scope=scope,
        )
        self.issued_token = token

        return token

    def create_code_response_dic(self):
        # See https://tools.ietf.org/html/rfc6749#section-4.1

        token = self.create_token(
            user=self.code.user,
            client=self.code.client,
            scope=self.code.scope,
        )
        token.code_hash = hash_code(self.code.code)
        access_token = encode_access_token(token, self.request)

        if self.code.is_authentication:
            id_token_dic = create_id_token(
                user=self.code.user,
                aud=self.client.client_id,
                token=token,
                nonce=self.code.nonce,
                at_hash=token.at_hash,
                request=self.request,
                scope=token.scope,
                sid=self.code.sid,
            )
        else:
            id_token_dic = {}
        token.id_token = id_token_dic

        # Store the token.
        token.save()

        # We don't need to store the code anymore.
        self.code.delete()

        dic = {
            "access_token": access_token,
            "refresh_token": token.refresh_token,
            "token_type": "bearer",
            "expires_in": settings.get("OIDC_TOKEN_EXPIRE"),
        }
        if id_token_dic:
            dic["id_token"] = encode_id_token(id_token_dic, token.client)

        # The granted scope may differ from the requested one (RFC 6749 section 5.1).
        if settings.get("OIDC_RESTRICT_SCOPES_TO_CLIENT"):
            dic["scope"] = " ".join(token.scope)

        return dic

    def create_refresh_response_dic(self):
        # See https://tools.ietf.org/html/rfc6749#section-6

        scope_param = self.params["scope"]
        scope = scope_param.split(" ") if scope_param else self.token.scope
        unauthorized_scopes = set(scope) - set(self.token.scope)
        if unauthorized_scopes:
            raise TokenError("invalid_scope")

        token = self.create_token(
            user=self.token.user,
            client=self.token.client,
            scope=scope,
        )
        # Keep the link to the code, so reusing it also revokes refreshed tokens.
        token.code_hash = self.token.code_hash
        access_token = encode_access_token(token, self.request)

        # If the Token has an id_token it's an Authentication request.
        if self.token.id_token:
            id_token_dic = create_id_token(
                user=self.token.user,
                aud=self.client.client_id,
                token=token,
                nonce=None,
                at_hash=token.at_hash,
                request=self.request,
                scope=token.scope,
                # auth_time must be the time of the original authentication
                # (OIDC Core 12.2), not the user's latest login.
                auth_time=self.token.id_token.get("auth_time"),
                # Same OP session, so the same sid.
                sid=self.token.id_token.get("sid", ""),
            )
        else:
            id_token_dic = {}
        token.id_token = id_token_dic

        # Store the token.
        token.save()

        # Forget the old token. If another request already deleted it (databases
        # without row locks), reject this one, so only one new token survives.
        deleted, _ = Token.objects.filter(pk=self.token.pk).delete()
        if not deleted:
            logger.debug("[Token] Refresh token was already used")
            raise TokenError("invalid_grant")

        dic = {
            "access_token": access_token,
            "refresh_token": token.refresh_token,
            "token_type": "bearer",
            "expires_in": settings.get("OIDC_TOKEN_EXPIRE"),
        }
        if id_token_dic:
            dic["id_token"] = encode_id_token(id_token_dic, self.token.client)

        # The granted scope may differ from the requested one (RFC 6749 section 5.1).
        if settings.get("OIDC_RESTRICT_SCOPES_TO_CLIENT"):
            dic["scope"] = " ".join(token.scope)

        return dic

    def create_access_token_response_dic(self):
        # See https://tools.ietf.org/html/rfc6749#section-4.3
        token_scopes = self.validate_requested_scopes()
        token = self.create_token(
            self.user,
            self.client,
            token_scopes,
        )
        access_token = encode_access_token(token, self.request)

        id_token_dic = create_id_token(
            token=token,
            user=self.user,
            aud=self.client.client_id,
            nonce=None,
            at_hash=token.at_hash,
            request=self.request,
            scope=token.scope,
        )

        token.id_token = id_token_dic
        token.save()

        return {
            "access_token": access_token,
            "refresh_token": token.refresh_token,
            "expires_in": settings.get("OIDC_TOKEN_EXPIRE"),
            "token_type": "bearer",
            "id_token": encode_id_token(id_token_dic, token.client),
            "scope": " ".join(token.scope),
        }

    def create_client_credentials_response_dic(self):
        # See https://tools.ietf.org/html/rfc6749#section-4.4.3
        token_scopes = self.validate_requested_scopes()

        token = self.create_token(
            user=None,
            client=self.client,
            scope=token_scopes,
        )
        access_token = encode_access_token(token, self.request)
        token.save()

        return {
            "access_token": access_token,
            "expires_in": settings.get("OIDC_TOKEN_EXPIRE"),
            "token_type": "bearer",
            "scope": " ".join(token.scope),
        }

    @classmethod
    def response(cls, dic, status=200):
        """
        Create and return a response object.
        """
        response = JsonResponse(dic, status=status)
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"

        return response

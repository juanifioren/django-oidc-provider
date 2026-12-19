import base64
import json
import logging
from datetime import datetime
from datetime import timedelta
from hashlib import md5
from hashlib import sha256
from urllib.parse import urlsplit
from uuid import uuid4

from django.utils import dateformat
from django.utils import timezone

from oidc_provider import settings
from oidc_provider.compat import get_attr_or_callable
from oidc_provider.lib.claims import StandardScopeClaims
from oidc_provider.lib.errors import AuthorizeError
from oidc_provider.lib.errors import ClientIdError
from oidc_provider.lib.errors import RedirectUriError
from oidc_provider.lib.utils.common import add_params_to_uri
from oidc_provider.lib.utils.common import get_browser_state_or_default
from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.logout import remember_logout_client
from oidc_provider.lib.utils.sanitization import sanitize_client_id
from oidc_provider.lib.utils.token import create_code
from oidc_provider.lib.utils.token import create_id_token
from oidc_provider.lib.utils.token import create_token
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.lib.utils.token import encode_access_token
from oidc_provider.lib.utils.token import encode_id_token
from oidc_provider.models import Client
from oidc_provider.models import UserConsent

logger = logging.getLogger(__name__)


class AuthorizeEndpoint:
    _allowed_prompt_params = {"none", "login", "consent", "select_account"}
    client_class = Client

    def __init__(self, request):
        self.request = request
        self.params = {}

        self._extract_params()

        # Determine which flow to use.
        if self.params["response_type"] in ["code"]:
            self.grant_type = "authorization_code"
        elif self.params["response_type"] in ["id_token", "id_token token", "token"]:
            self.grant_type = "implicit"
        elif self.params["response_type"] in ["code token", "code id_token", "code id_token token"]:
            self.grant_type = "hybrid"
        else:
            self.grant_type = None

        # Determine if it's an OpenID Authentication request (or OAuth2).
        self.is_authentication = "openid" in self.params["scope"]

        # offline_access only makes sense with a code, which gets the refresh token.
        # Otherwise it must be ignored (OIDC Core 11).
        if self.grant_type == "implicit" and "offline_access" in self.params["scope"]:
            self.params["scope"].remove("offline_access")

    def _extract_params(self):
        """
        Get all the params used by the Authorization Code Flow
        (and also for the Implicit and Hybrid).

        See: http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
        """
        # Because in this endpoint we handle both GET
        # and POST request.
        query_dict = self.request.POST if self.request.method == "POST" else self.request.GET

        self.params["client_id"] = sanitize_client_id(query_dict.get("client_id", ""))
        self.params["redirect_uri"] = query_dict.get("redirect_uri", "")
        self.params["response_type"] = query_dict.get("response_type", "")
        self.params["scope"] = query_dict.get("scope", "").split()
        self.params["state"] = query_dict.get("state", "")
        self.params["nonce"] = query_dict.get("nonce", "")
        # https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html
        self.params["response_mode"] = query_dict.get("response_mode", "")
        # https://openid.net/specs/openid-connect-core-1_0.html#RequestObject
        self.params["request"] = query_dict.get("request", "")
        self.params["request_uri"] = query_dict.get("request_uri", "")
        self.params["id_token_hint"] = query_dict.get("id_token_hint", "")
        self.params["prompt"] = self._allowed_prompt_params.intersection(
            set(query_dict.get("prompt", "").split())
        )
        self.params["max_age"] = query_dict.get("max_age", "")
        self.params["code_challenge"] = query_dict.get("code_challenge", "")
        self.params["code_challenge_method"] = query_dict.get("code_challenge_method", "")

    def _use_request_object_response_params(self):
        """
        Take response_mode and state from an unverified Request Object, only to return the
        request_not_supported error. Its values supersede the query ones (OIDC Core 6.1),
        and errors use the supplied Response Mode and echo the state (OAuth 2.0 Multiple
        Response Type Encoding Practices). The redirect_uri is still the validated one.
        """
        try:
            payload = self.params["request"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except Exception:
            return
        if not isinstance(claims, dict):
            return

        if claims.get("response_mode") in ("query", "fragment", "form_post"):
            self.params["response_mode"] = claims["response_mode"]
        if isinstance(claims.get("state"), str):
            self.params["state"] = claims["state"]

    def validate_params(self):
        # Client validation.
        try:
            self.client = self.client_class.objects.get(client_id=self.params["client_id"])
        except Client.DoesNotExist:
            logger.debug("[Authorize] Invalid client identifier: %s", self.params["client_id"])
            raise ClientIdError()

        if settings.get("OIDC_RESTRICT_SCOPES_TO_CLIENT"):
            self.restrict_scopes_to_client()

        # Redirect URI validation.
        if self.is_authentication and not self.params["redirect_uri"]:
            logger.debug("[Authorize] Missing redirect uri.")
            raise RedirectUriError()
        if self.params["redirect_uri"] not in self.client.redirect_uris:
            logger.debug("[Authorize] Invalid redirect uri: %s", self.params["redirect_uri"])
            raise RedirectUriError()

        # Grant type validation.
        if not self.grant_type:
            logger.debug("[Authorize] Invalid response type: %s", self.params["response_type"])
            raise AuthorizeError(
                self.params["redirect_uri"], "unsupported_response_type", self.grant_type
            )

        # Passing Request Parameters as JWT not supported.
        if self.params["request"]:
            self._use_request_object_response_params()
            raise AuthorizeError(
                self.params["redirect_uri"], "request_not_supported", self.grant_type
            )
        if self.params["request_uri"]:
            raise AuthorizeError(
                self.params["redirect_uri"], "request_uri_not_supported", self.grant_type
            )

        if not self.is_authentication and (
            self.grant_type == "hybrid"
            or self.params["response_type"] in ["id_token", "id_token token"]
        ):
            logger.debug("[Authorize] Missing openid scope.")
            raise AuthorizeError(self.params["redirect_uri"], "invalid_scope", self.grant_type)

        # Nonce parameter validation. Required for the implicit flow and for hybrid
        # responses that include an ID Token (OIDC Core 3.2.2.1 and 3.3.2.1).
        nonce_required = self.grant_type == "implicit" or self.params["response_type"] in [
            "code id_token",
            "code id_token token",
        ]
        if self.is_authentication and nonce_required and not self.params["nonce"]:
            logger.debug("[Authorize] Missing nonce for %s.", self.params["response_type"])
            raise AuthorizeError(
                self.params["redirect_uri"],
                "invalid_request",
                self.grant_type,
                description="nonce is required for response_type {}".format(
                    self.params["response_type"]
                ),
            )

        # Response type parameter validation. Applies to OAuth2 requests too, so a
        # client only gets the flows it is configured for.
        if self.params["response_type"] not in self.client.response_type_values():
            logger.debug(
                "[Authorize] Response type %s not allowed for client %s",
                self.params["response_type"],
                self.client.client_id,
            )
            raise AuthorizeError(
                self.params["redirect_uri"],
                "unauthorized_client",
                self.grant_type,
                description="response_type '{}' is not allowed for this client".format(
                    self.params["response_type"]
                ),
            )

        # PKCE validation of the transformation method.
        if self.params["code_challenge"]:
            # Defaults to plain when omitted (RFC 7636 4.3).
            if not self.params["code_challenge_method"]:
                self.params["code_challenge_method"] = "plain"
            if settings.get("OIDC_PKCE_PLAIN_ENABLE"):
                allowed_methods = ["plain", "S256"]
            else:
                allowed_methods = ["S256"]
            if self.params["code_challenge_method"] not in allowed_methods:
                logger.debug("[Authorize] Invalid code_challenge_method.")
                raise AuthorizeError(
                    self.params["redirect_uri"],
                    "invalid_request",
                    self.grant_type,
                    description="code_challenge_method must be {}".format(
                        " or ".join(allowed_methods)
                    ),
                )
        elif self.grant_type != "implicit" and settings.get("OIDC_PKCE_REQUIRED"):
            logger.debug("[Authorize] Missing code_challenge.")
            raise AuthorizeError(
                self.params["redirect_uri"],
                "invalid_request",
                self.grant_type,
                description="code_challenge required",
            )

    def create_code(self):
        code = create_code(
            user=self.request.user,
            client=self.client,
            scope=self.params["scope"],
            nonce=self.params["nonce"],
            is_authentication=self.is_authentication,
            code_challenge=self.params["code_challenge"],
            code_challenge_method=self.params["code_challenge_method"],
            redirect_uri=self.params["redirect_uri"],
            sid=getattr(self, "sid", ""),
        )

        return code

    def create_token(self):
        token = create_token(
            user=self.request.user,
            client=self.client,
            scope=self.params["scope"],
        )

        return token

    def create_response_uri(self):
        query_params = {}
        query_fragment = {}
        # Clients with a logout URI get a sid, and are remembered for the logout.
        self.sid = (
            remember_logout_client(self.request, self.client) if self.is_authentication else ""
        )

        try:
            if self.grant_type in ["authorization_code", "hybrid"]:
                code = self.create_code()
                code.save()
            if self.grant_type == "authorization_code":
                query_params["code"] = code.code
                query_params["state"] = self.params["state"] if self.params["state"] else ""
            elif self.grant_type in ["implicit", "hybrid"]:
                token = self.create_token()

                # Check if response_type must include access_token in the response.
                if self.params["response_type"] in [
                    "id_token token",
                    "token",
                    "code token",
                    "code id_token token",
                ]:
                    query_fragment["access_token"] = encode_access_token(token, self.request)

                # We don't need id_token if it's an OAuth2 request.
                if self.is_authentication:
                    kwargs = {
                        "token": token,
                        "user": self.request.user,
                        "aud": self.client.client_id,
                        "nonce": self.params["nonce"],
                        "request": self.request,
                        "scope": self.params["scope"],
                        "sid": self.sid,
                    }
                    # Include at_hash when access_token is being returned.
                    if "access_token" in query_fragment:
                        kwargs["at_hash"] = token.at_hash
                    # Include c_hash when the code is returned with the ID Token
                    # (OIDC Core 3.3.2.11).
                    if self.grant_type == "hybrid":
                        kwargs["c_hash"] = code.c_hash
                    # No Access Token is issued, so the scope claims go in the ID Token
                    # (OIDC Core 5.4).
                    if self.params["response_type"] == "id_token":
                        kwargs["include_claims"] = True
                    id_token_dic = create_id_token(**kwargs)

                    # Check if response_type must include id_token in the response.
                    if self.params["response_type"] in [
                        "id_token",
                        "id_token token",
                        "code id_token",
                        "code id_token token",
                    ]:
                        query_fragment["id_token"] = encode_id_token(id_token_dic, self.client)
                else:
                    id_token_dic = {}

                # Store the token.
                token.id_token = id_token_dic
                token.save()

                # Code parameter must be present if it's Hybrid Flow.
                if self.grant_type == "hybrid":
                    query_fragment["code"] = code.code

                # token_type and expires_in describe the access token, so they are only
                # returned with one (OIDC Core 3.2.2.5 and 3.3.2.5).
                if "access_token" in query_fragment:
                    query_fragment["token_type"] = "bearer"
                    query_fragment["expires_in"] = settings.get("OIDC_TOKEN_EXPIRE")

                # The granted scope may differ from the requested one (RFC 6749 section 4.2.2).
                if settings.get("OIDC_RESTRICT_SCOPES_TO_CLIENT"):
                    query_fragment["scope"] = " ".join(token.scope)

                query_fragment["state"] = self.params["state"] if self.params["state"] else ""

            if settings.get("OIDC_SESSION_MANAGEMENT_ENABLE"):
                # Generate client origin URI from the redirect_uri param.
                redirect_uri_parsed = urlsplit(self.params["redirect_uri"])
                client_origin = f"{redirect_uri_parsed.scheme}://{redirect_uri_parsed.netloc}"

                # Create random salt.
                salt = md5(uuid4().hex.encode()).hexdigest()

                # The generation of suitable Session State values is based
                # on a salted cryptographic hash of Client ID, origin URL,
                # and OP browser state.
                browser_state = get_browser_state_or_default(self.request)
                session_state = f"{self.client.client_id} {client_origin} {browser_state} {salt}"
                session_state = sha256(session_state.encode("utf-8")).hexdigest()
                session_state += "." + salt
                if self.grant_type == "authorization_code":
                    query_params["session_state"] = session_state
                elif self.grant_type in ["implicit", "hybrid"]:
                    query_fragment["session_state"] = session_state

        except Exception as error:
            logger.exception("[Authorize] Error when trying to create response uri: %s", error)
            raise AuthorizeError(self.params["redirect_uri"], "server_error", self.grant_type)

        uri = add_params_to_uri(self.params["redirect_uri"], query_params)
        return add_params_to_uri(uri, query_fragment, fragment=True)

    def set_client_user_consent(self):
        """
        Save the user consent given to a specific client.

        Return None.
        """
        date_given = timezone.now()
        expires_at = date_given + timedelta(days=settings.get("OIDC_SKIP_CONSENT_EXPIRE"))

        uc, created = UserConsent.objects.get_or_create(
            user=self.request.user,
            client=self.client,
            defaults={
                "expires_at": expires_at,
                "date_given": date_given,
            },
        )
        uc.scope = self.params["scope"]

        # Rewrite expires_at and date_given if object already exists.
        if not created:
            uc.expires_at = expires_at
            uc.date_given = date_given

        uc.save()

    def client_has_user_consent(self):
        """
        Check if already exists user consent for some client.

        Return bool.
        """
        value = False
        try:
            uc = UserConsent.objects.get(user=self.request.user, client=self.client)
            if (set(self.params["scope"]).issubset(uc.scope)) and not (uc.has_expired()):
                value = True
        except UserConsent.DoesNotExist:
            pass

        return value

    def restrict_scopes_to_client(self):
        """
        Drop the requested scopes the client isn't allowed to get. The server may ignore
        requested scopes (RFC 6749 section 3.3). openid is always kept, since it only marks
        the request as an OpenID Connect one.
        """
        allowed = set(self.client.scope) | {"openid"}
        dropped = [scope for scope in self.params["scope"] if scope not in allowed]
        if dropped:
            logger.debug(
                "[Authorize] Scopes not allowed for client %s dropped: %s",
                self.client.client_id,
                " ".join(dropped),
            )
            self.params["scope"] = [scope for scope in self.params["scope"] if scope in allowed]

    def is_client_allowed_to_skip_consent(self):
        implicit_flow_resp_types = {"id_token", "id_token token"}
        return (
            self.client.client_type != "public"
            or self.params["response_type"] in implicit_flow_resp_types
        )

    def is_authentication_age_is_greater_than_max_age(self):
        """
        If the End-User authentication age is greater than the max_age value present in the
        Authorization request, the OP MUST attempt to actively re-authenticate the End-User.
        """
        if not get_attr_or_callable(self.request.user, "is_authenticated"):
            return False
        try:
            max_age = int(self.params["max_age"])
        except ValueError:
            return False

        auth_time = int(
            dateformat.format(self.request.user.last_login or self.request.user.date_joined, "U")
        )
        max_allowed_time = int(dateformat.format(datetime.now(), "U")) - max_age

        return auth_time < max_allowed_time

    def id_token_hint_is_for_another_user(self):
        """
        True when id_token_hint is an ID Token this OP issued for a user other than the
        logged-in one (OIDC Core 3.1.2.1). Hints that can't be verified (e.g. signed
        with a key that was rotated out) are ignored.
        """
        if not self.params["id_token_hint"]:
            return False
        try:
            payload = decode_id_token(self.params["id_token_hint"], self.client)
        except Exception:
            logger.debug("[Authorize] Ignoring an id_token_hint that can't be verified")
            return False
        if payload.get("iss") != get_issuer(request=self.request):
            logger.debug("[Authorize] Ignoring an id_token_hint from another issuer")
            return False
        sub = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(user=self.request.user)
        return payload.get("sub") != sub

    def get_scopes_information(self):
        """
        Return a list with the description of all the scopes requested.
        """
        scopes = StandardScopeClaims.get_scopes_info(self.params["scope"])
        if settings.get("OIDC_EXTRA_SCOPE_CLAIMS"):
            scopes_extra = settings.get("OIDC_EXTRA_SCOPE_CLAIMS", import_str=True).get_scopes_info(
                self.params["scope"]
            )
            for index_extra, scope_extra in enumerate(scopes_extra):
                for index, scope in enumerate(scopes[:]):
                    if scope_extra["scope"] == scope["scope"]:
                        del scopes[index]
        else:
            scopes_extra = []

        return scopes + scopes_extra

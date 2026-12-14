import hashlib
import logging
from urllib.parse import parse_qsl
from urllib.parse import urlencode
from urllib.parse import urlsplit

import jwt.utils
from django.conf import settings as django_settings
from django.contrib.auth import logout as django_user_logout
from django.contrib.auth.views import redirect_to_login
from django.core.cache import cache
from django.db import router
from django.db import transaction
from django.http import HttpResponse
from django.http import JsonResponse
from django.middleware.csrf import CsrfViewMiddleware
from django.shortcuts import render
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.cache import add_never_cache_headers
from django.utils.cache import patch_vary_headers
from django.utils.decorators import method_decorator
from django.utils.module_loading import import_string
from django.views.decorators.clickjacking import xframe_options_exempt
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.views.generic import TemplateView
from django.views.generic import View

from oidc_provider import settings
from oidc_provider import signals
from oidc_provider.compat import get_attr_or_callable
from oidc_provider.lib.claims import StandardScopeClaims
from oidc_provider.lib.claims import get_claims_supported
from oidc_provider.lib.claims import get_scopes_supported
from oidc_provider.lib.endpoints.authorize import AuthorizeEndpoint
from oidc_provider.lib.endpoints.introspection import TokenIntrospectionEndpoint
from oidc_provider.lib.endpoints.registration import RegistrationEndpoint
from oidc_provider.lib.endpoints.token import TokenEndpoint
from oidc_provider.lib.errors import AuthorizeError
from oidc_provider.lib.errors import ClientIdError
from oidc_provider.lib.errors import ClientRegistrationError
from oidc_provider.lib.errors import RedirectUriError
from oidc_provider.lib.errors import TokenError
from oidc_provider.lib.errors import TokenIntrospectionError
from oidc_provider.lib.errors import UserAuthError
from oidc_provider.lib.utils.authorize import strip_prompt_login
from oidc_provider.lib.utils.common import add_params_to_uri
from oidc_provider.lib.utils.common import cors_allow_all_origins
from oidc_provider.lib.utils.common import cors_allow_any
from oidc_provider.lib.utils.common import get_issuer
from oidc_provider.lib.utils.common import get_site_url
from oidc_provider.lib.utils.common import redirect
from oidc_provider.lib.utils.logout import frontchannel_logout_uris
from oidc_provider.lib.utils.logout import get_logout_clients
from oidc_provider.lib.utils.logout import send_backchannel_logout
from oidc_provider.lib.utils.oauth2 import protected_resource_view
from oidc_provider.lib.utils.token import client_id_from_id_token
from oidc_provider.lib.utils.token import decode_id_token
from oidc_provider.lib.utils.token import load_rsa_keys
from oidc_provider.models import Client
from oidc_provider.models import ResponseType
from oidc_provider.models import Token

logger = logging.getLogger(__name__)

OIDC_TEMPLATES = settings.get("OIDC_TEMPLATES")
after_end_session_hook = settings.get("OIDC_AFTER_END_SESSION_HOOK", import_str=True)


# Field the consent form (hidden_inputs.html) adds, to tell its submissions apart
# from authorization requests sent with POST.
CONSENT_FORM_FIELD = "oidc_consent_form"
CONSENT_FORM_FIELDS = ("csrfmiddlewaretoken", "allow", CONSENT_FORM_FIELD)


def csrf_failure_response(request):
    """
    Check the CSRF token like CsrfViewMiddleware would, if the project uses it.
    Return a response if the check fails, else None.
    """
    for path in django_settings.MIDDLEWARE or []:
        try:
            middleware_class = import_string(path)
        except ImportError:
            continue
        if isinstance(middleware_class, type) and issubclass(middleware_class, CsrfViewMiddleware):
            return middleware_class(lambda r: None).process_view(request, None, (), {})
    return None


# Authorization requests can come from other sites with POST (OIDC Core 3.1.2.1), so
# CSRF is checked only for consent form submissions, in post().
@method_decorator(csrf_exempt, name="dispatch")
class AuthorizeView(View):
    authorize_endpoint_class = AuthorizeEndpoint

    def get(self, request, *args, **kwargs):
        return self.authorization_request(request, request.get_full_path())

    @staticmethod
    def is_consent_submission(request):
        return any(field in request.POST for field in CONSENT_FORM_FIELDS)

    @staticmethod
    def post_params_as_path(request):
        """The path of a POST request, with its parameters as a query string."""
        params = {
            key: value for key, value in request.POST.items() if key not in CONSENT_FORM_FIELDS
        }
        return f"{request.path}?{urlencode(params)}"

    def authorization_request(self, request, full_path):
        authorize = self.authorize_endpoint_class(request)

        try:
            authorize.validate_params()

            if get_attr_or_callable(request.user, "is_authenticated"):
                # Check if there's a hook setted.
                hook_resp = settings.get("OIDC_AFTER_USERLOGIN_HOOK", import_str=True)(
                    request=request, user=request.user, client=authorize.client
                )
                if hook_resp:
                    return hook_resp

                if "login" in authorize.params["prompt"]:
                    if "none" in authorize.params["prompt"]:
                        raise AuthorizeError(
                            authorize.params["redirect_uri"], "login_required", authorize.grant_type
                        )
                    else:
                        django_user_logout(request)
                        next_page = strip_prompt_login(full_path)
                        return redirect_to_login(next_page, settings.get("OIDC_LOGIN_URL"))

                if "select_account" in authorize.params["prompt"]:
                    # TODO: see how we can support multiple accounts for the end-user.
                    if "none" in authorize.params["prompt"]:
                        raise AuthorizeError(
                            authorize.params["redirect_uri"],
                            "account_selection_required",
                            authorize.grant_type,
                        )
                    else:
                        django_user_logout(request)
                        next_page = strip_prompt_login(full_path)
                        return redirect_to_login(next_page, settings.get("OIDC_LOGIN_URL"))

                # With prompt=none the client expects the user of its id_token_hint;
                # another user is logged in (OIDC Core 3.1.2.1).
                if (
                    "none" in authorize.params["prompt"]
                    and authorize.id_token_hint_is_for_another_user()
                ):
                    raise AuthorizeError(
                        authorize.params["redirect_uri"], "login_required", authorize.grant_type
                    )

                if {"none", "consent"}.issubset(authorize.params["prompt"]):
                    raise AuthorizeError(
                        authorize.params["redirect_uri"], "consent_required", authorize.grant_type
                    )

                if authorize.is_authentication_age_is_greater_than_max_age():
                    # prompt=none must not show a login page or end the session
                    # (OIDC Core 3.1.2.1).
                    if "none" in authorize.params["prompt"]:
                        raise AuthorizeError(
                            authorize.params["redirect_uri"], "login_required", authorize.grant_type
                        )
                    django_user_logout(request)
                    return redirect_to_login(full_path, settings.get("OIDC_LOGIN_URL"))

                # Disabling require_consent is an explicit administrative consent decision
                # (OIDC Core 3.1.2.4), so it applies to public clients too.
                if (
                    not authorize.client.require_consent
                    and "consent" not in authorize.params["prompt"]
                ):
                    return self.grant(request, authorize)

                if authorize.client.reuse_consent:
                    # Check if user previously give consent. Public clients can't prove their
                    # identity, so their consent is not reused for code-based flows
                    # (RFC 8252 section 8.6).
                    if authorize.client_has_user_consent() and (
                        authorize.is_client_allowed_to_skip_consent()
                        and "consent" not in authorize.params["prompt"]
                    ):
                        return self.grant(request, authorize)

                if "none" in authorize.params["prompt"]:
                    raise AuthorizeError(
                        authorize.params["redirect_uri"], "consent_required", authorize.grant_type
                    )

                # Generate hidden inputs for the form.
                context = {
                    "params": authorize.params,
                }
                hidden_inputs = render_to_string("oidc_provider/hidden_inputs.html", context)

                # Remove `openid` from scope list
                # since we don't need to print it.
                if "openid" in authorize.params["scope"]:
                    authorize.params["scope"].remove("openid")

                context = {
                    "client": authorize.client,
                    "hidden_inputs": hidden_inputs,
                    "params": authorize.params,
                    "scopes": authorize.get_scopes_information(),
                }

                return render(request, OIDC_TEMPLATES["authorize"], context)
            else:
                if "none" in authorize.params["prompt"]:
                    raise AuthorizeError(
                        authorize.params["redirect_uri"], "login_required", authorize.grant_type
                    )
                if {"login", "select_account"} & authorize.params["prompt"]:
                    next_page = strip_prompt_login(full_path)
                    return redirect_to_login(next_page, settings.get("OIDC_LOGIN_URL"))

                return redirect_to_login(full_path, settings.get("OIDC_LOGIN_URL"))

        except (ClientIdError, RedirectUriError) as error:
            context = {
                "error": error.error,
                "description": error.description,
            }

            return render(request, OIDC_TEMPLATES["error"], context)

        except AuthorizeError as error:
            uri = error.create_uri(authorize.params["redirect_uri"], authorize.params["state"])

            return self.respond_to_client(request, authorize, uri)

    def post(self, request, *args, **kwargs):
        if not self.is_consent_submission(request):
            # An authorization request sent with POST (OIDC Core 3.1.2.1).
            return self.authorization_request(request, self.post_params_as_path(request))

        csrf_failure = csrf_failure_response(request)
        if csrf_failure is not None:
            return csrf_failure

        authorize = self.authorize_endpoint_class(request)

        try:
            authorize.validate_params()

            if not get_attr_or_callable(request.user, "is_authenticated"):
                # The session ended on the consent page: log in again, then show it again.
                next_page = self.post_params_as_path(request)
                return redirect_to_login(next_page, settings.get("OIDC_LOGIN_URL"))

            if not request.POST.get("allow"):
                signals.user_decline_consent.send(
                    self.__class__,
                    user=request.user,
                    client=authorize.client,
                    scope=authorize.params["scope"],
                )

                raise AuthorizeError(
                    authorize.params["redirect_uri"], "access_denied", authorize.grant_type
                )

            signals.user_accept_consent.send(
                self.__class__,
                user=request.user,
                client=authorize.client,
                scope=authorize.params["scope"],
            )

            # Save the user consent given to the client.
            authorize.set_client_user_consent()

            return self.grant(request, authorize)

        except (ClientIdError, RedirectUriError) as error:
            context = {
                "error": error.error,
                "description": error.description,
            }

            return render(request, OIDC_TEMPLATES["error"], context)

        except AuthorizeError as error:
            uri = error.create_uri(authorize.params["redirect_uri"], authorize.params["state"])

            return self.respond_to_client(request, authorize, uri)

    def grant(self, request, authorize):
        """Redirect back to the client with the authorization response."""
        uri = authorize.create_response_uri()
        logger.info(
            "[Authorize] Authorization granted: user=%s client=%s response_type=%s scope=%s",
            request.user.pk,
            authorize.client.client_id,
            authorize.params["response_type"],
            " ".join(authorize.params["scope"]),
        )
        signals.authorization_granted.send(
            self.__class__,
            request=request,
            user=request.user,
            client=authorize.client,
            scope=authorize.params["scope"],
            response_type=authorize.params["response_type"],
        )
        return self.respond_to_client(request, authorize, uri)

    def respond_to_client(self, request, authorize, uri):
        """
        Send the authorization response (or error) to the client: a redirect to uri, or
        with response_mode=form_post, a page that POSTs its parameters to the redirect_uri.
        See https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html
        """
        if authorize.params["response_mode"] != "form_post":
            return redirect(uri)

        redirect_uri = authorize.params["redirect_uri"]
        base, _, fragment = uri.partition("#")
        # The response parameters are added after the redirect_uri's own query.
        own_query = parse_qsl(urlsplit(redirect_uri).query, keep_blank_values=True)
        query = parse_qsl(urlsplit(base).query, keep_blank_values=True)[len(own_query) :]
        context = {
            "redirect_uri": redirect_uri,
            "params": query + parse_qsl(fragment, keep_blank_values=True),
        }
        response = render(request, OIDC_TEMPLATES["form_post"], context)
        # It carries codes and tokens. "private" also keeps Django < 5.0's cache
        # middleware from storing it.
        add_never_cache_headers(response)
        response["Pragma"] = "no-cache"
        return response


class TokenView(View):
    token_endpoint_class = TokenEndpoint

    def dispatch(self, request, *args, **kwargs):
        # Browser apps call the token endpoint from their own origin, and it uses no cookies,
        # so any origin is allowed, without credentials.
        # See https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps#section-6.3.3.4
        response = super().dispatch(request, *args, **kwargs)
        return cors_allow_all_origins(response, request, methods="POST, OPTIONS")

    def post(self, request, *args, **kwargs):
        token = self.token_endpoint_class(request)

        try:
            # Use the database the router selects for writing tokens, so projects that route
            # oidc_provider models to a non-default database keep working.
            with transaction.atomic(using=router.db_for_write(Token)):
                token.validate_params()
                dic = token.create_response_dic()

            # Custom endpoint classes may not create tokens through create_token().
            issued = getattr(token, "issued_token", None)
            if issued is not None:
                self.token_issued(request, token, issued)
            return self.token_endpoint_class.response(dic)

        except TokenError as error:
            # Outside the transaction above, which the error rolled back.
            if getattr(token, "unknown_code", None):
                with transaction.atomic(using=router.db_for_write(Token)):
                    token.revoke_unknown_code_tokens()
            return self.token_endpoint_class.response(error.create_dict(), status=400)
        except UserAuthError as error:
            return self.token_endpoint_class.response(error.create_dict(), status=403)

    def token_issued(self, request, endpoint, token):
        logger.info(
            "[Token] Token issued: grant_type=%s user=%s client=%s scope=%s",
            endpoint.params["grant_type"],
            token.user.pk if token.user else None,
            token.client.client_id,
            " ".join(token.scope),
        )
        signals.token_issued.send(
            self.__class__,
            request=request,
            user=token.user,
            client=token.client,
            scope=token.scope,
            grant_type=endpoint.params["grant_type"],
        )


@require_http_methods(["GET", "POST", "OPTIONS"])
@protected_resource_view(["openid"], unprotected_methods=["OPTIONS"])
def userinfo(request, *args, **kwargs):
    """
    Create a dictionary with all the requested claims about the End-User.
    See: http://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse

    Return a dictionary.
    """

    def set_headers(response):
        # The response depends on the access token, so caches must not share it. Django's
        # cache middleware before 5.0 ignores "no-store", but skips "private" responses.
        add_never_cache_headers(response)
        response["Pragma"] = "no-cache"
        patch_vary_headers(response, ["Authorization"])
        cors_allow_any(request, response)
        return response

    if request.method == "OPTIONS":
        return set_headers(HttpResponse())

    token = kwargs["token"]

    dic = {
        "sub": token.id_token.get("sub"),
    }

    standard_claims = StandardScopeClaims(token)
    dic.update(standard_claims.create_response_dic())

    if settings.get("OIDC_EXTRA_SCOPE_CLAIMS"):
        extra_claims = settings.get("OIDC_EXTRA_SCOPE_CLAIMS", import_str=True)(token)
        dic.update(extra_claims.create_response_dic())

    success_response = JsonResponse(dic, status=200)
    set_headers(success_response)

    return success_response


class ProviderInfoView(View):
    _types_supported = None

    @property
    def types_supported(self):
        if self._types_supported is None:
            self._types_supported = [
                response_type.value for response_type in ResponseType.objects.all()
            ]
        return self._types_supported

    def _build_response_dict(self, request):
        dic = dict()

        site_url = get_site_url(request=request)
        dic["issuer"] = get_issuer(site_url=site_url, request=request)

        dic["authorization_endpoint"] = site_url + reverse("oidc_provider:authorize")
        dic["token_endpoint"] = site_url + reverse("oidc_provider:token")
        dic["userinfo_endpoint"] = site_url + reverse("oidc_provider:userinfo")
        dic["end_session_endpoint"] = site_url + reverse("oidc_provider:end-session")
        dic["introspection_endpoint"] = site_url + reverse("oidc_provider:token-introspection")

        dic["scopes_supported"] = get_scopes_supported()
        dic["response_types_supported"] = self.types_supported
        dic["response_modes_supported"] = ["query", "fragment", "form_post"]

        # Without it, clients assume only authorization_code and implicit (OIDC Discovery 3).
        grant_types = ["authorization_code", "implicit", "refresh_token", "client_credentials"]
        if settings.get("OIDC_GRANT_TYPE_PASSWORD_ENABLE"):
            grant_types.append("password")
        dic["grant_types_supported"] = grant_types

        # PKCE (RFC 7636). Clients like MCP clients refuse to continue without it.
        pkce_methods = ["S256"]
        if settings.get("OIDC_PKCE_PLAIN_ENABLE"):
            pkce_methods.append("plain")
        dic["code_challenge_methods_supported"] = pkce_methods

        dic["jwks_uri"] = site_url + reverse("oidc_provider:jwks")

        dic["id_token_signing_alg_values_supported"] = ["HS256", "RS256"]

        # See: http://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes
        dic["subject_types_supported"] = ["public"]

        dic["token_endpoint_auth_methods_supported"] = ["client_secret_post", "client_secret_basic"]

        dic["claims_supported"] = get_claims_supported()

        dic["request_parameter_supported"] = False
        dic["request_uri_parameter_supported"] = False

        # Front-Channel Logout 1.0 and Back-Channel Logout 1.0.
        dic["frontchannel_logout_supported"] = True
        dic["frontchannel_logout_session_supported"] = True
        dic["backchannel_logout_supported"] = True
        dic["backchannel_logout_session_supported"] = True

        if settings.get("OIDC_SESSION_MANAGEMENT_ENABLE"):
            dic["check_session_iframe"] = site_url + reverse("oidc_provider:check-session-iframe")

        if settings.get("OIDC_REGISTRATION_ENABLE"):
            dic["registration_endpoint"] = site_url + reverse("oidc_provider:register")

        return dic

    def _build_cache_key(self, request):
        """
        Cache key will be a combination of site URL and types supported by the provider.
        """
        key_data = get_site_url(request=request) + "".join(self.types_supported)
        key_hash = hashlib.md5(key_data.encode("utf-8")).hexdigest()
        return f"oidc_discovery_{key_hash}"

    def get(self, request):
        if settings.get("OIDC_DISCOVERY_CACHE_ENABLE"):
            cache_key = self._build_cache_key(request)
            cached_dict = cache.get(cache_key)
            if cached_dict:
                response_dict = cached_dict
            else:
                response_dict = self._build_response_dict(request)
                cache.set(cache_key, response_dict, settings.get("OIDC_DISCOVERY_CACHE_EXPIRE"))
        else:
            response_dict = self._build_response_dict(request)

        response = JsonResponse(response_dict)
        cors_allow_all_origins(response)

        return response


class JwksView(View):
    def get(self, request, *args, **kwargs):
        dic = dict(keys=[])

        for rsakey in load_rsa_keys():
            public_numbers = rsakey["public_key"].public_numbers()

            dic["keys"].append(
                {
                    "kty": "RSA",
                    "alg": "RS256",
                    "use": "sig",
                    "kid": rsakey["kid"],
                    "n": jwt.utils.to_base64url_uint(public_numbers.n).decode("ascii"),
                    "e": jwt.utils.to_base64url_uint(public_numbers.e).decode("ascii"),
                }
            )

        response = JsonResponse(dic)
        cors_allow_all_origins(response)

        return response


class EndSessionView(View):
    http_method_names = ["get", "post"]

    @classmethod
    def logout_user(
        cls,
        request,
        id_token_hint=None,
        post_logout_redirect_uri=None,
        state=None,
        client=None,
        next_page=None,
    ):
        """
        Log the user out. Clients with a Back-Channel Logout URI get a Logout Token, and the
        Front-Channel Logout URIs to load are returned (an empty list if there are none).
        """
        after_end_session_hook(
            request=request,
            id_token=id_token_hint,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
            client=client,
            next_page=next_page,
        )
        # Read them before django_user_logout() flushes the session.
        user = request.user
        sid, logout_clients = get_logout_clients(request)
        logout_uris = frontchannel_logout_uris(request, logout_clients, sid)

        django_user_logout(request)

        send_backchannel_logout(request, user, logout_clients, sid)
        return logout_uris

    @staticmethod
    def frontchannel_logout_response(request, logout_uris, next_page=None, client=None):
        """
        Load each Front-Channel Logout URI in a hidden iframe, then go to next_page
        (Front-Channel Logout 1.0, section 4).
        """
        response = render(
            request,
            "oidc_provider/end_session_frontchannel.html",
            {"logout_uris": logout_uris, "next_page": next_page, "client": client},
        )
        add_never_cache_headers(response)
        return response

    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        self.id_token_hint = request.POST.get("id_token_hint") or request.GET.get("id_token_hint")
        self.post_logout_redirect_uri = request.POST.get(
            "post_logout_redirect_uri"
        ) or request.GET.get("post_logout_redirect_uri")
        self.state = request.POST.get("state") or request.GET.get("state")
        self.client = None

        if self.id_token_hint:
            self.client = self.client_from_id_token_hint(request, self.id_token_hint)

        if self.client:
            client_id = self.client.client_id
            if self.post_logout_redirect_uri:
                if self.post_logout_redirect_uri not in self.client.post_logout_redirect_uris:
                    return redirect(
                        reverse("oidc_provider:end-session-prompt")
                        + "?"
                        + urlencode(
                            {
                                "client_id": client_id,
                            }
                        )
                    )
            elif self.client.post_logout_redirect_uris:
                self.post_logout_redirect_uri = self.client.post_logout_redirect_uris[0]
            else:
                logout_uris = self.logout_user(
                    request,
                    self.id_token_hint,
                    self.post_logout_redirect_uri,
                    self.state,
                    self.client,
                )
                if logout_uris:
                    return self.frontchannel_logout_response(
                        request, logout_uris, client=self.client
                    )
                return render(
                    request, "oidc_provider/end_session_completed.html", {"client": self.client}
                )

            if self.state:
                next_page = add_params_to_uri(self.post_logout_redirect_uri, {"state": self.state})
            else:
                next_page = self.post_logout_redirect_uri

            logout_uris = self.logout_user(
                request,
                self.id_token_hint,
                self.post_logout_redirect_uri,
                self.state,
                self.client,
                next_page,
            )
            if logout_uris:
                return self.frontchannel_logout_response(
                    request, logout_uris, next_page, self.client
                )
            return redirect(next_page)

        return redirect(reverse("oidc_provider:end-session-prompt"))

    @staticmethod
    def client_from_id_token_hint(request, id_token_hint):
        """
        Return the client of a valid id_token_hint, or None so the user is asked to
        confirm the logout. The OP must check it issued the ID Token, and must ask
        when it doesn't belong to the logged-in user (RP-Initiated Logout 1.0, 2).
        Expired ID Tokens are accepted.
        """
        try:
            client = Client.objects.get(client_id=client_id_from_id_token(id_token_hint))
            payload = decode_id_token(id_token_hint, client)
        except Exception:
            logger.debug("[EndSession] Invalid id_token_hint")
            return None

        if payload.get("iss") != get_issuer(request=request):
            logger.debug("[EndSession] id_token_hint was not issued by this OP")
            return None

        if get_attr_or_callable(request.user, "is_authenticated"):
            sub = settings.get("OIDC_IDTOKEN_SUB_GENERATOR", import_str=True)(user=request.user)
            if payload.get("sub") != sub:
                logger.debug("[EndSession] id_token_hint belongs to another user")
                return None

        return client


class EndSessionPromptView(TemplateView):
    http_method_names = ["get", "post"]
    template_name = "oidc_provider/end_session_prompt.html"

    def dispatch(self, request, *args, **kwargs):
        self.client_id = request.GET.get("client_id")
        self.client = Client.objects.filter(client_id=self.client_id).first()
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        # If user is not authenticated, we should redirect to client post logout uri if exists,
        # otherwhise, just raise a not found error.
        if not get_attr_or_callable(request.user, "is_authenticated"):
            if self.client and self.client.post_logout_redirect_uris:
                return redirect(self.client.post_logout_redirect_uris[0])
            else:
                return render(
                    request, "oidc_provider/end_session_completed.html", {"client": self.client}
                )

        return super().get(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["client"] = self.client

        end_session_prompt_url = reverse("oidc_provider:end-session-prompt")
        if self.client_id:
            end_session_prompt_url += "?" + urlencode(
                {
                    "client_id": self.client_id,
                }
            )
        context["end_session_prompt_url"] = end_session_prompt_url

        return context

    def post(self, request, *args, **kwargs):
        allowed = request.POST.get("allow")
        next_page = (
            self.client.post_logout_redirect_uris[0]
            if self.client and self.client.post_logout_redirect_uris
            else None
        )

        # Only logout users if they allow it.
        if allowed:
            logout_uris = EndSessionView.logout_user(
                request, client=self.client, next_page=next_page
            )
            if logout_uris:
                return EndSessionView.frontchannel_logout_response(
                    request, logout_uris, next_page, self.client
                )

        # Redirect to post logout uri if client is present.
        if next_page:
            return redirect(next_page)
        elif allowed:
            return render(
                request, "oidc_provider/end_session_completed.html", {"client": self.client}
            )
        else:
            return render(request, "oidc_provider/end_session_failed.html", {"client": self.client})


class CheckSessionIframeView(View):
    @method_decorator(xframe_options_exempt)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        return render(request, "oidc_provider/check_session_iframe.html", kwargs)


class TokenIntrospectionView(View):
    token_instrospection_endpoint_class = TokenIntrospectionEndpoint

    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        introspection = self.token_instrospection_endpoint_class(request)

        try:
            introspection.validate_params()
            dic = introspection.create_response_dic()
            return self.token_instrospection_endpoint_class.response(dic)
        except TokenIntrospectionError:
            return self.token_instrospection_endpoint_class.response({"active": False})


class RegistrationView(View):
    registration_endpoint_class = RegistrationEndpoint

    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        registration = self.registration_endpoint_class(request)

        try:
            registration.validate_params()
            dic = registration.create_response_dic()
            return self.registration_endpoint_class.response(dic)
        except ClientRegistrationError as error:
            return self.registration_endpoint_class.response(
                error.create_dict(), status=error.status
            )

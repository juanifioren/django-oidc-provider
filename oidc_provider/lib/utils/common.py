from hashlib import sha224
from urllib.parse import quote_plus
from urllib.parse import urlencode

import django
from django.http import HttpResponse
from django.utils.cache import patch_vary_headers

from oidc_provider import settings

if django.VERSION >= (1, 11):
    from django.urls import reverse
else:
    from django.core.urlresolvers import reverse


def redirect(uri):
    """
    Custom Response object for redirecting to a Non-HTTP url scheme.
    """
    response = HttpResponse("", status=302)
    response["Location"] = uri
    return response


def add_params_to_uri(uri, params, fragment=False, quote_via=quote_plus):
    """
    Add URL-encoded params to the query (or the fragment) of uri, keeping the rest of
    it exactly as the client registered it: its own query is retained (RFC 6749
    section 3.1.2), and custom schemes like myapp:///callback are not rewritten.
    """
    if not params:
        return uri
    encoded = urlencode(params, doseq=True, quote_via=quote_via)
    base, hash_sign, existing_fragment = uri.partition("#")

    if fragment:
        separator = "&" if existing_fragment else ""
        return base + "#" + existing_fragment + separator + encoded

    if "?" not in base:
        separator = "?"
    elif base.endswith(("?", "&")):
        separator = ""
    else:
        separator = "&"
    return base + separator + encoded + hash_sign + existing_fragment


def get_site_url(site_url=None, request=None):
    """
    Construct the site url.

    Orders to decide site url:
        1. valid `site_url` parameter
        2. valid `SITE_URL` in settings
        3. construct from `request` object
    """
    site_url = site_url or settings.get("SITE_URL")
    if site_url:
        return site_url
    elif request:
        return f"{request.scheme}://{request.get_host()}"
    else:
        raise Exception(
            "Either pass `site_url`, or set `SITE_URL` in settings, or pass `request` object."
        )


def get_issuer(site_url=None, request=None):
    """
    Construct the issuer full url. Basically is the site url with some path
    appended.
    """
    site_url = get_site_url(site_url=site_url, request=request)
    path = reverse("oidc_provider:provider-info").split("/.well-known/openid-configuration")[0]
    issuer = site_url + path

    return str(issuer)


def default_userinfo(claims, user):
    """
    Default function for setting OIDC_USERINFO.
    `claims` is a dict that contains all the OIDC standard claims.
    """
    return claims


def default_sub_generator(user):
    """
    Default function for setting OIDC_IDTOKEN_SUB_GENERATOR.
    """
    return str(user.id)


def default_get_login_url(client, next_page, request, prompt):
    """
    Default function for setting OIDC_GET_LOGIN_URL.
    """
    return settings.get("OIDC_LOGIN_URL")


def default_after_userlogin_hook(request, user, client):
    """
    Default function for setting OIDC_AFTER_USERLOGIN_HOOK.
    """
    return None


def default_after_end_session_hook(
    request, id_token=None, post_logout_redirect_uri=None, state=None, client=None, next_page=None
):
    """
    Default function for setting OIDC_AFTER_END_SESSION_HOOK.

    :param request: Django request object
    :type request: django.http.HttpRequest

    :param id_token: token passed by `id_token_hint` url query param.
                     Do NOT trust this param or validate token
    :type id_token: str

    :param post_logout_redirect_uri: redirect url from url query param.
                                     Do NOT trust this param
    :type post_logout_redirect_uri: str

    :param state: state param from url query params
    :type state: str

    :param client: If id_token has `aud` param and associated Client exists,
        this is an instance of it - do NOT trust this param
    :type client: oidc_provider.models.Client

    :param next_page: calculated next_page redirection target
    :type next_page: str
    :return:
    """
    return None


def default_idtoken_processing_hook(id_token, user, token, request, **kwargs):
    """
    Hook to perform some additional actions to `id_token` dictionary just before serialization.

    :param id_token: dictionary contains values that going to be serialized into `id_token`
    :type id_token: dict

    :param user: user for whom id_token is generated
    :type user: User

    :param token: the Token object created for the authentication request
    :type token: oidc_provider.models.Token

    :param request: the request initiating this ID token processing
    :type request: django.http.HttpRequest

    :return: custom modified dictionary of values for `id_token`
    :rtype: dict
    """
    return id_token


def default_access_token_jwt_processing_hook(claims, token, request, **kwargs):
    """
    Hook to add or change the claims of a JWT access token just before it is signed.

    :param claims: dictionary of claims that will be signed into the access token
    :param token: the Token the access token belongs to (token.user is None for
        client_credentials)
    :param request: the current request
    :return: the claims dictionary
    """
    return claims


def default_introspection_processing_hook(introspection_response, client, id_token):
    """
    Hook to customise the returned data from the token introspection endpoint
    :param introspection_response:
    :param client:
    :param id_token:
    :return:
    """
    return introspection_response


def default_registration_processing_hook(client, metadata, request, **kwargs):
    """
    Hook to change a dynamically registered client before it is saved, or to reject the
    registration by raising ClientRegistrationError.
    :param client: the unsaved Client
    :param metadata: the client metadata sent in the request
    :param request: the registration request
    """
    return client


def get_browser_state_or_default(request):
    """
    Determine value to use as session state.
    """
    key = request.session.session_key or settings.get("OIDC_UNAUTHENTICATED_SESSION_MANAGEMENT_KEY")
    return sha224(key.encode("utf-8")).hexdigest()


def run_processing_hook(subject, hook_settings_name, **kwargs):
    processing_hooks = settings.get(hook_settings_name)
    if not isinstance(processing_hooks, (list, tuple)):
        processing_hooks = [processing_hooks]

    for hook_string in processing_hooks:
        hook = settings.import_from_str(hook_string)
        subject = hook(subject, **kwargs)

    return subject


def cors_allow_all_origins(response, request=None, methods=None):
    """
    Add headers to permit CORS requests without credentials from any origin. Pass the
    request and the allowed methods to answer preflight (OPTIONS) requests too.
    Does nothing when OIDC_CORS_ENABLE is disabled.
    """
    if not settings.get("OIDC_CORS_ENABLE"):
        return response

    response["Access-Control-Allow-Origin"] = "*"

    if request is not None and request.method == "OPTIONS" and methods:
        response["Access-Control-Allow-Methods"] = methods
        if "HTTP_ACCESS_CONTROL_REQUEST_HEADERS" in request.META:
            response["Access-Control-Allow-Headers"] = request.META[
                "HTTP_ACCESS_CONTROL_REQUEST_HEADERS"
            ]

    return response


def cors_allow_any(request, response):
    """
    Add headers to permit CORS requests from any origin, with or without credentials,
    with any headers. Does nothing when OIDC_CORS_ENABLE is disabled.
    """
    origin = request.META.get("HTTP_ORIGIN")
    if not origin or not settings.get("OIDC_CORS_ENABLE"):
        return response

    # From the CORS spec: The string "*" cannot be used for a resource that supports credentials.
    response["Access-Control-Allow-Origin"] = origin
    patch_vary_headers(response, ["Origin"])
    response["Access-Control-Allow-Credentials"] = "true"

    if request.method == "OPTIONS":
        if "HTTP_ACCESS_CONTROL_REQUEST_HEADERS" in request.META:
            response["Access-Control-Allow-Headers"] = request.META[
                "HTTP_ACCESS_CONTROL_REQUEST_HEADERS"
            ]
        response["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"

    return response

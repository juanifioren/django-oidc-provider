import logging
import re
from base64 import b64decode

from django.http import HttpResponse

from oidc_provider.lib.errors import BearerTokenError
from oidc_provider.lib.utils.token import access_token_lookup_value
from oidc_provider.models import Token

logger = logging.getLogger(__name__)


def extract_access_token(request):
    """
    Get the access token from the Authorization header, a form-encoded body,
    or the query string, in that order.
    See: https://tools.ietf.org/html/rfc6750#section-2

    Return a string.
    """
    auth_header = request.META.get("HTTP_AUTHORIZATION", "")

    if re.compile(r"^[Bb]earer\s{1}.+$").match(auth_header):
        return auth_header.split()[1]

    # Form-encoded body: not with GET, and only single-part bodies (RFC 6750, section 2.2).
    if request.method != "GET" and request.content_type == "application/x-www-form-urlencoded":
        access_token = request.POST.get("access_token", "")
        if access_token:
            return access_token

    return request.GET.get("access_token", "")


def extract_client_auth(request):
    """
    Get client credentials using HTTP Basic Authentication method.
    Or try getting parameters via POST.
    See: http://tools.ietf.org/html/rfc6750#section-2.1

    Return a tuple `(client_id, client_secret)`.
    """
    auth_header = request.META.get("HTTP_AUTHORIZATION", "")

    if re.compile(r"^Basic\s{1}.+$").match(auth_header):
        b64_user_pass = auth_header.split()[1]
        try:
            user_pass = b64decode(b64_user_pass).decode("utf-8").split(":")
            client_id, client_secret = tuple(user_pass)
        except Exception:
            client_id = client_secret = ""
    else:
        client_id = request.POST.get("client_id", "")
        client_secret = request.POST.get("client_secret", "")

    return (client_id, client_secret)


def protected_resource_view(scopes=None, unprotected_methods=None):
    """
    View decorator. The client accesses protected resources by presenting the
    access token to the resource server.
    See: https://tools.ietf.org/html/rfc6749#section-7

    Skips all checks if the request-method is in unprotected_methods. This can
    be useful to authorize unauthenticated OPTIONS requests.
    """
    if scopes is None:
        scopes = []

    if unprotected_methods is None:
        unprotected_methods = []

    def wrapper(view):
        def view_wrapper(request, *args, **kwargs):
            if request.method in unprotected_methods:  # skip checking token
                return view(request, *args, **kwargs)

            access_token = extract_access_token(request)

            try:
                try:
                    lookup_value = access_token_lookup_value(access_token)
                    if not lookup_value:
                        raise Token.DoesNotExist()
                    kwargs["token"] = Token.objects.get(access_token=lookup_value)
                except Token.DoesNotExist:
                    logger.debug("[UserInfo] Token does not exist")
                    raise BearerTokenError("invalid_token")

                if kwargs["token"].has_expired():
                    logger.debug("[UserInfo] Token has expired")
                    raise BearerTokenError("invalid_token")

                if not set(scopes).issubset(set(kwargs["token"].scope)):
                    logger.debug("[UserInfo] Missing openid scope.")
                    raise BearerTokenError("insufficient_scope")
            except BearerTokenError as error:
                response = HttpResponse(status=error.status)
                response["WWW-Authenticate"] = 'Bearer error="{0}", error_description="{1}"'.format(
                    error.code, error.description
                )
                return response

            return view(request, *args, **kwargs)

        return view_wrapper

    return wrapper

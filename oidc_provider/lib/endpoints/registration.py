import json
import logging
import secrets
import time
from urllib.parse import urlsplit

from django.db import transaction
from django.http import JsonResponse

from oidc_provider import settings
from oidc_provider.lib.errors import ClientRegistrationError
from oidc_provider.lib.utils.logout import validate_logout_uri
from oidc_provider.models import RESPONSE_TYPE_CHOICES
from oidc_provider.models import Client
from oidc_provider.models import ResponseType

logger = logging.getLogger(__name__)

APPLICATION_TYPES = ("web", "native")
AUTH_METHODS = {
    "client_secret_basic": "confidential",
    "client_secret_post": "confidential",
    "none": "public",
}
ID_TOKEN_ALGS = ("RS256", "HS256")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
RESPONSE_TYPE_ORDER = ("code", "id_token", "token")
RESPONSE_TYPE_VALUES = [value for value, _ in RESPONSE_TYPE_CHOICES]

# Metadata this provider can't honor. Accepting it silently would leave the client
# expecting behavior (encryption, its own keys, pairwise subjects...) it won't get.
UNSUPPORTED_METADATA = (
    "jwks",
    "jwks_uri",
    "sector_identifier_uri",
    "request_uris",
    "id_token_encrypted_response_alg",
    "id_token_encrypted_response_enc",
    "userinfo_signed_response_alg",
    "userinfo_encrypted_response_alg",
    "userinfo_encrypted_response_enc",
    "request_object_signing_alg",
    "request_object_encryption_alg",
    "request_object_encryption_enc",
    "token_endpoint_auth_signing_alg",
)


class RegistrationEndpoint:
    """
    Dynamic client registration.
    See https://openid.net/specs/openid-connect-registration-1_0.html
    and https://datatracker.ietf.org/doc/html/rfc7591
    """

    def __init__(self, request):
        self.request = request
        self.metadata = {}

    def validate_params(self):
        content_type = self.request.content_type or ""
        if content_type.lower() != "application/json":
            raise ClientRegistrationError(
                "invalid_client_metadata", "The request body must be application/json."
            )
        try:
            metadata = json.loads(self.request.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ClientRegistrationError(
                "invalid_client_metadata", "The request body is not valid JSON."
            )
        if not isinstance(metadata, dict):
            raise ClientRegistrationError(
                "invalid_client_metadata", "The request body must be a JSON object."
            )
        self.metadata = metadata

        self.application_type = self._get_choice("application_type", APPLICATION_TYPES, "web")
        self.auth_method = self._get_choice(
            "token_endpoint_auth_method", AUTH_METHODS, "client_secret_basic"
        )
        self.client_type = AUTH_METHODS[self.auth_method]
        self.jwt_alg = self._get_choice("id_token_signed_response_alg", ID_TOKEN_ALGS, "RS256")
        if self.jwt_alg == "HS256" and self.client_type == "public":
            raise ClientRegistrationError(
                "invalid_client_metadata",
                "HS256 needs a client secret, it can't be used with "
                "token_endpoint_auth_method none.",
            )

        for name in UNSUPPORTED_METADATA:
            if metadata.get(name):
                raise ClientRegistrationError(
                    "invalid_client_metadata", f"{name} is not supported."
                )
        if metadata.get("subject_type", "public") != "public":
            raise ClientRegistrationError(
                "invalid_client_metadata", "Only the public subject_type is supported."
            )

        self.response_types = self._get_response_types()
        implicit = any(value != "code" for value in self.response_types)

        self.redirect_uris = self._get_uri_list("redirect_uris", required=True)
        for uri in self.redirect_uris:
            self._validate_redirect_uri(uri, implicit)
        self.post_logout_redirect_uris = self._get_uri_list("post_logout_redirect_uris")
        self._get_logout_metadata()

        self.client_name = self._get_string("client_name", max_length=100)
        self.client_uri = self._get_string("client_uri", max_length=255)
        self.tos_uri = self._get_string("tos_uri", max_length=255)
        contacts = metadata.get("contacts") or []
        if not isinstance(contacts, list) or not all(isinstance(c, str) for c in contacts):
            raise ClientRegistrationError(
                "invalid_client_metadata", "contacts must be a list of strings."
            )
        self.contacts = contacts
        if contacts and len(contacts[0]) > 255:
            raise ClientRegistrationError("invalid_client_metadata", "contacts is too long.")

    def create_response_dic(self):
        client = Client(
            name=self.client_name,
            client_type=self.client_type,
            jwt_alg=self.jwt_alg,
            website_url=self.client_uri,
            terms_url=self.tos_uri,
            contact_email=self.contacts[0] if self.contacts else "",
            # Nobody has vetted this client, so users must always approve it.
            require_consent=True,
        )
        client.client_id = self._generate_client_id()
        client.redirect_uris = self.redirect_uris
        client.post_logout_redirect_uris = self.post_logout_redirect_uris
        for name, value in self.logout_metadata.items():
            setattr(client, name, value)
        # The scope field gives access to client_credentials and introspection, so it is
        # never taken from the request. Use the processing hook to set it if needed.

        client_secret = ""
        if client.client_type == "confidential":
            client_secret = secrets.token_urlsafe(32)
            client.set_secret(client_secret)

        hook = settings.get("OIDC_REGISTRATION_PROCESSING_HOOK", import_str=True)
        with transaction.atomic():
            hook(client=client, metadata=self.metadata, request=self.request)
            client.save()
            client.response_types.set(ResponseType.objects.filter(value__in=self.response_types))

        logger.info("Registered client %s (%s)", client.client_id, client.name)

        dic = {
            "client_id": client.client_id,
            "client_id_issued_at": int(time.time()),
            "client_name": client.name,
            "redirect_uris": client.redirect_uris,
            "response_types": self.response_types,
            "grant_types": self._grant_types(),
            "application_type": self.application_type,
            "token_endpoint_auth_method": self.auth_method,
            "id_token_signed_response_alg": client.jwt_alg,
        }
        if client_secret:
            dic["client_secret"] = client_secret
            dic["client_secret_expires_at"] = 0
        if client.post_logout_redirect_uris:
            dic["post_logout_redirect_uris"] = client.post_logout_redirect_uris
        for name in self.logout_metadata:
            if getattr(client, name):
                dic[name] = getattr(client, name)
        if client.website_url:
            dic["client_uri"] = client.website_url
        if client.terms_url:
            dic["tos_uri"] = client.terms_url
        if self.contacts:
            dic["contacts"] = self.contacts

        return dic

    @classmethod
    def response(cls, dic, status=201):
        response = JsonResponse(dic, status=status)
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"
        return response

    def _get_choice(self, name, choices, default):
        value = self.metadata.get(name, default)
        if value not in choices:
            raise ClientRegistrationError(
                "invalid_client_metadata",
                "{} must be one of: {}.".format(name, ", ".join(choices)),
            )
        return value

    def _get_string(self, name, max_length):
        value = self.metadata.get(name) or ""
        if not isinstance(value, str) or len(value) > max_length:
            raise ClientRegistrationError(
                "invalid_client_metadata",
                f"{name} must be a string of at most {max_length} characters.",
            )
        return value

    def _get_logout_metadata(self):
        """
        Front-Channel Logout 1.0 (section 2) and Back-Channel Logout 1.0 (section 2.2) metadata.
        """
        self.logout_metadata = {}
        for name, redirect_uris in (
            ("frontchannel_logout_uri", self.redirect_uris),
            ("backchannel_logout_uri", None),
        ):
            uri = self._get_string(name, max_length=255)
            if uri:
                error = validate_logout_uri(uri, name, self.client_type, redirect_uris)
                if error:
                    raise ClientRegistrationError("invalid_client_metadata", error)
            self.logout_metadata[name] = uri

            name = name.replace("_uri", "_session_required")
            value = self.metadata.get(name, False)
            if not isinstance(value, bool):
                raise ClientRegistrationError(
                    "invalid_client_metadata", f"{name} must be a boolean."
                )
            self.logout_metadata[name] = value

    def _get_response_types(self):
        values = self.metadata.get("response_types", ["code"])
        if not isinstance(values, list) or not values:
            raise ClientRegistrationError(
                "invalid_client_metadata", "response_types must be a non-empty list."
            )
        normalized = []
        for value in values:
            parts = value.split() if isinstance(value, str) else []
            parts = sorted(
                parts, key=lambda p: RESPONSE_TYPE_ORDER.index(p) if p in RESPONSE_TYPE_ORDER else 9
            )
            value = " ".join(parts)
            if value not in RESPONSE_TYPE_VALUES:
                raise ClientRegistrationError(
                    "invalid_client_metadata", f"Unsupported response_type: {value}."
                )
            if value not in normalized:
                normalized.append(value)
        return normalized

    def _get_uri_list(self, name, required=False):
        uris = self.metadata.get(name, [])
        error = "invalid_redirect_uri" if name == "redirect_uris" else "invalid_client_metadata"
        if not isinstance(uris, list) or (required and not uris):
            raise ClientRegistrationError(error, f"{name} must be a non-empty list.")
        for uri in uris:
            # URIs are stored one per line, so whitespace inside one is never valid.
            if not isinstance(uri, str) or not uri or any(c.isspace() for c in uri):
                raise ClientRegistrationError(error, f"Invalid URI in {name}.")
            parts = urlsplit(uri)
            if not parts.scheme or parts.fragment or "#" in uri:
                raise ClientRegistrationError(
                    error, f"{name} must be absolute URIs without a fragment."
                )
        return uris

    def _validate_redirect_uri(self, uri, implicit):
        """
        See https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
        (application_type).
        """
        parts = urlsplit(uri)
        scheme = parts.scheme.lower()
        loopback = (parts.hostname or "") in LOOPBACK_HOSTS

        if self.application_type == "web":
            if scheme not in ("http", "https") or not parts.hostname:
                raise ClientRegistrationError(
                    "invalid_redirect_uri", "Web clients must use http(s) redirect URIs."
                )
            if implicit and (scheme != "https" or loopback):
                raise ClientRegistrationError(
                    "invalid_redirect_uri",
                    "Web clients using implicit or hybrid flows must use https redirect "
                    "URIs that are not localhost.",
                )
        else:
            if scheme == "http" and not loopback:
                raise ClientRegistrationError(
                    "invalid_redirect_uri",
                    "Native clients can only use http with localhost.",
                )

    def _grant_types(self):
        grant_types = []
        if any("code" in value.split() for value in self.response_types):
            grant_types += ["authorization_code", "refresh_token"]
        if any(value != "code" for value in self.response_types):
            grant_types.append("implicit")
        return grant_types

    @staticmethod
    def _generate_client_id():
        while True:
            client_id = str(secrets.randbelow(1000000)).zfill(6)
            if not Client.objects.filter(client_id=client_id).exists():
                return client_id

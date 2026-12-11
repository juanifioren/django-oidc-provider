import base64
import hmac
import json
from hashlib import md5
from hashlib import sha256

from django.conf import settings
from django.core.serializers.json import DjangoJSONEncoder
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

CLIENT_TYPE_CHOICES = [
    ("confidential", "Confidential"),
    ("public", "Public"),
]

RESPONSE_TYPE_CHOICES = [
    ("code", "code (Authorization Code Flow)"),
    ("id_token", "id_token (Implicit Flow)"),
    ("id_token token", "id_token token (Implicit Flow)"),
    ("code token", "code token (Hybrid Flow)"),
    ("code id_token", "code id_token (Hybrid Flow)"),
    ("code id_token token", "code id_token token (Hybrid Flow)"),
    ("token", "token (OAuth2 Implicit Flow)"),
]

JWT_ALGS = [
    ("HS256", "HS256"),
    ("RS256", "RS256"),
]

CLIENT_SECRET_HASH_PREFIX = "sha256$"


def hash_code(code):
    """SHA-256 of an authorization code, stored on the tokens issued from it."""
    return sha256(code.encode("utf-8")).hexdigest()


def left_half_hash(value):
    """
    The at_hash / c_hash value: base64url of the left half of the SHA-256 hash of the value.
    SHA-256 matches both supported ID Token algorithms (HS256 and RS256).
    See https://openid.net/specs/openid-connect-core-1_0.html#HybridIDToken
    """
    digest = sha256(value.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode("ascii")


def hash_client_secret(raw):
    """
    Hash a client secret for storage.

    Secrets are long random strings, so a fast hash is enough: a slow password hasher
    only helps with guessable values and would add its cost to every token request.
    """
    return CLIENT_SECRET_HASH_PREFIX + sha256(raw.encode("utf-8")).hexdigest()


class ResponseTypeManager(models.Manager):
    def get_by_natural_key(self, value):
        return self.get(value=value)


class ResponseType(models.Model):
    objects = ResponseTypeManager()

    value = models.CharField(
        max_length=30,
        choices=RESPONSE_TYPE_CHOICES,
        unique=True,
        verbose_name=_("Response Type Value"),
    )
    description = models.CharField(
        max_length=50,
    )

    def natural_key(self):
        return (self.value,)  # natural_key must return tuple

    def __str__(self):
        return f"{self.description}"


class Client(models.Model):
    name = models.CharField(max_length=100, default="", verbose_name=_("Name"))
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        verbose_name=_("Owner"),
        blank=True,
        null=True,
        default=None,
        on_delete=models.SET_NULL,
        related_name="oidc_clients_set",
    )
    client_type = models.CharField(
        max_length=30,
        choices=CLIENT_TYPE_CHOICES,
        default="confidential",
        verbose_name=_("Client Type"),
        help_text=_(
            "<b>Confidential</b> clients are capable of maintaining the confidentiality"
            " of their credentials. <b>Public</b> clients are incapable."
        ),
    )
    client_id = models.CharField(max_length=255, unique=True, verbose_name=_("Client ID"))
    client_secret = models.CharField(max_length=255, blank=True, verbose_name=_("Client SECRET"))
    response_types = models.ManyToManyField(ResponseType)
    jwt_alg = models.CharField(
        max_length=10,
        choices=JWT_ALGS,
        default="RS256",
        verbose_name=_("JWT Algorithm"),
        help_text=_("Algorithm used to encode ID Tokens."),
    )
    date_created = models.DateField(auto_now_add=True, verbose_name=_("Date Created"))
    website_url = models.CharField(
        max_length=255, blank=True, default="", verbose_name=_("Website URL")
    )
    terms_url = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name=_("Terms URL"),
        help_text=_("External reference to the privacy policy of the client."),
    )
    contact_email = models.CharField(
        max_length=255, blank=True, default="", verbose_name=_("Contact Email")
    )
    logo = models.FileField(
        blank=True, default="", upload_to="oidc_provider/clients", verbose_name=_("Logo Image")
    )
    reuse_consent = models.BooleanField(
        default=True,
        verbose_name=_("Reuse Consent?"),
        help_text=_(
            "If enabled, server will save the user consent given to a specific client, "
            "so that user won't be prompted for the same authorization multiple times."
        ),
    )
    require_consent = models.BooleanField(
        default=True,
        verbose_name=_("Require Consent?"),
        help_text=_("If disabled, the Server will NEVER ask the user for consent."),
    )
    _redirect_uris = models.TextField(
        default="", verbose_name=_("Redirect URIs"), help_text=_("Enter each URI on a new line.")
    )
    _post_logout_redirect_uris = models.TextField(
        blank=True,
        default="",
        verbose_name=_("Post Logout Redirect URIs"),
        help_text=_("Enter each URI on a new line."),
    )
    _scope = models.TextField(
        blank=True,
        default="",
        verbose_name=_("Scopes"),
        help_text=_(
            "Scopes for the client_credentials and password grants, and token introspection "
            "permissions. Login flows only check it when OIDC_RESTRICT_SCOPES_TO_CLIENT is "
            "enabled."
        ),
    )
    frontchannel_logout_uri = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name=_("Front-Channel Logout URI"),
        help_text=_(
            "Client URL loaded in an iframe when the user logs out, so it can end its session."
            " Same scheme, host and port as one of the redirect URIs."
        ),
    )
    frontchannel_logout_session_required = models.BooleanField(
        default=False,
        verbose_name=_("Front-Channel Logout Session Required?"),
        help_text=_("If enabled, iss and sid are added to the Front-Channel Logout URI."),
    )
    backchannel_logout_uri = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name=_("Back-Channel Logout URI"),
        help_text=_("Client URL that receives a Logout Token by POST when the user logs out."),
    )
    backchannel_logout_session_required = models.BooleanField(
        default=False,
        verbose_name=_("Back-Channel Logout Session Required?"),
        help_text=_("If enabled, the Logout Token always includes sid."),
    )

    class Meta:
        verbose_name = _("Client")
        verbose_name_plural = _("Clients")

    def __str__(self):
        return f"{self.name}"

    @property
    def has_hashed_secret(self):
        return self.client_secret.startswith(CLIENT_SECRET_HASH_PREFIX)

    def set_secret(self, raw):
        """
        Store a client secret. It is hashed, except for HS256 clients, which need the
        plain secret to sign ID Tokens.
        """
        if self.jwt_alg == "HS256":
            self.client_secret = raw
        else:
            self.client_secret = hash_client_secret(raw)

    def check_secret(self, raw):
        """
        Check a client secret in constant time. Works for hashed secrets and for plain
        ones (HS256 clients and secrets stored before hashing was added).
        """
        if not (self.client_secret and raw):
            return False
        expected = hash_client_secret(raw) if self.has_hashed_secret else raw
        return hmac.compare_digest(self.client_secret.encode("utf-8"), expected.encode("utf-8"))

    def response_type_values(self):
        return (response_type.value for response_type in self.response_types.all())

    def response_type_descriptions(self):
        # return as a list, rather than a generator, so descriptions display correctly in admin
        return [response_type.description for response_type in self.response_types.all()]

    @property
    def redirect_uris(self):
        return self._redirect_uris.splitlines()

    @redirect_uris.setter
    def redirect_uris(self, value):
        self._redirect_uris = "\n".join(value)

    @property
    def post_logout_redirect_uris(self):
        return self._post_logout_redirect_uris.splitlines()

    @post_logout_redirect_uris.setter
    def post_logout_redirect_uris(self, value):
        self._post_logout_redirect_uris = "\n".join(value)

    @property
    def scope(self):
        return self._scope.split()

    @scope.setter
    def scope(self, value):
        self._scope = " ".join(value)

    @property
    def default_redirect_uri(self):
        return self.redirect_uris[0] if self.redirect_uris else ""

    @property
    def has_logout_uri(self):
        """Whether the client gets Front-Channel or Back-Channel logout notifications."""
        return bool(self.frontchannel_logout_uri or self.backchannel_logout_uri)


class BaseCodeTokenModel(models.Model):
    client = models.ForeignKey(Client, verbose_name=_("Client"), on_delete=models.CASCADE)
    expires_at = models.DateTimeField(verbose_name=_("Expiration Date"))
    _scope = models.TextField(default="", verbose_name=_("Scopes"))

    class Meta:
        abstract = True

    @property
    def scope(self):
        return self._scope.split()

    @scope.setter
    def scope(self, value):
        self._scope = " ".join(value)

    def has_expired(self):
        return timezone.now() >= self.expires_at


class Code(BaseCodeTokenModel):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, verbose_name=_("User"), on_delete=models.CASCADE
    )
    code = models.CharField(max_length=255, unique=True, verbose_name=_("Code"))
    nonce = models.CharField(max_length=255, blank=True, default="", verbose_name=_("Nonce"))
    is_authentication = models.BooleanField(default=False, verbose_name=_("Is Authentication?"))
    redirect_uri = models.TextField(
        blank=True,
        default="",
        verbose_name=_("Redirect URI"),
        help_text=_("The redirect_uri of the authorization request."),
    )
    code_challenge = models.CharField(max_length=255, null=True, verbose_name=_("Code Challenge"))
    code_challenge_method = models.CharField(
        max_length=255, null=True, verbose_name=_("Code Challenge Method")
    )
    sid = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name=_("Session ID"),
        help_text=_("The sid for the ID Token, for clients with a logout URI."),
    )

    class Meta:
        verbose_name = _("Authorization Code")
        verbose_name_plural = _("Authorization Codes")
        indexes = [models.Index(fields=["expires_at"], name="oidc_code_expires_idx")]

    def __str__(self):
        return f"{self.client} - {self.code}"

    @property
    def c_hash(self):
        return left_half_hash(self.code)


class Token(BaseCodeTokenModel):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, verbose_name=_("User"), on_delete=models.CASCADE
    )
    access_token = models.CharField(max_length=255, unique=True, verbose_name=_("Access Token"))
    refresh_token = models.CharField(max_length=255, unique=True, verbose_name=_("Refresh Token"))
    refresh_expires_at = models.DateTimeField(
        null=True, blank=True, verbose_name=_("Refresh Token Expiration Date")
    )
    _id_token = models.TextField(verbose_name=_("ID Token"))
    code_hash = models.CharField(
        max_length=64,
        blank=True,
        default="",
        verbose_name=_("Code Hash"),
        help_text=_(
            "SHA-256 of the authorization code the token comes from, to revoke it if the "
            "code is used again."
        ),
    )

    class Meta:
        verbose_name = _("Token")
        verbose_name_plural = _("Tokens")
        indexes = [
            models.Index(fields=["expires_at"], name="oidc_token_expires_idx"),
            models.Index(fields=["user", "expires_at"], name="oidc_token_user_expires_idx"),
            models.Index(fields=["code_hash"], name="oidc_token_code_hash_idx"),
        ]

    @property
    def id_token(self):
        return json.loads(self._id_token) if self._id_token else None

    @id_token.setter
    def id_token(self, value):
        self._id_token = json.dumps(value, cls=DjangoJSONEncoder, skipkeys=True, default=str)

    def __str__(self):
        return f"{self.client} - {self.access_token}"

    def has_refresh_expired(self):
        return self.refresh_expires_at is not None and timezone.now() >= self.refresh_expires_at

    @property
    def at_hash(self):
        # Hash what the client receives: the JWT access token when one was issued.
        access_token = getattr(self, "access_token_jwt", None) or self.access_token
        return left_half_hash(access_token)


class UserConsent(BaseCodeTokenModel):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, verbose_name=_("User"), on_delete=models.CASCADE
    )
    date_given = models.DateTimeField(verbose_name=_("Date Given"))

    class Meta:
        unique_together = ("user", "client")


class RSAKey(models.Model):
    key = models.TextField(verbose_name=_("Key"), help_text=_("Paste your private RSA Key here."))

    class Meta:
        ordering = ["id"]
        verbose_name = _("RSA Key")
        verbose_name_plural = _("RSA Keys")

    def __str__(self):
        return f"{self.kid}"

    @property
    def kid(self):
        return md5(self.key.encode("utf-8")).hexdigest() if self.key else ""

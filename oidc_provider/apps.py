from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class OIDCProviderConfig(AppConfig):
    name = "oidc_provider"
    verbose_name = _("OpenID Connect Provider")
    # Fixed here so the primary key type (and the migrations) don't depend on the
    # project's DEFAULT_AUTO_FIELD.
    default_auto_field = "django.db.models.BigAutoField"

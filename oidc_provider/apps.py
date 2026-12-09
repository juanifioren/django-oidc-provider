from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class OIDCProviderConfig(AppConfig):
    name = "oidc_provider"
    verbose_name = _("OpenID Connect Provider")
    # Keep the primary key type used by the existing migrations, regardless of the
    # project's DEFAULT_AUTO_FIELD (BigAutoField by default since Django 6.0).
    default_auto_field = "django.db.models.AutoField"

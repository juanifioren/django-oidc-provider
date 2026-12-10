from django.db import migrations
from django.db import models


def add_token_response_type(apps, schema_editor):
    ResponseType = apps.get_model("oidc_provider", "ResponseType")
    ResponseType.objects.using(schema_editor.connection.alias).get_or_create(
        value="token", defaults={"description": "token (OAuth2 Implicit Flow)"}
    )


def remove_token_response_type(apps, schema_editor):
    ResponseType = apps.get_model("oidc_provider", "ResponseType")
    ResponseType.objects.using(schema_editor.connection.alias).filter(value="token").delete()


class Migration(migrations.Migration):
    dependencies = [
        ("oidc_provider", "0029_token_refresh_expires_at_indexes"),
    ]

    operations = [
        migrations.AlterField(
            model_name="responsetype",
            name="value",
            field=models.CharField(
                choices=[
                    ("code", "code (Authorization Code Flow)"),
                    ("id_token", "id_token (Implicit Flow)"),
                    ("id_token token", "id_token token (Implicit Flow)"),
                    ("code token", "code token (Hybrid Flow)"),
                    ("code id_token", "code id_token (Hybrid Flow)"),
                    ("code id_token token", "code id_token token (Hybrid Flow)"),
                    ("token", "token (OAuth2 Implicit Flow)"),
                ],
                max_length=30,
                unique=True,
                verbose_name="Response Type Value",
            ),
        ),
        migrations.RunPython(add_token_response_type, remove_token_response_type),
    ]

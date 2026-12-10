from django.core.management.base import BaseCommand

from oidc_provider.models import CLIENT_SECRET_HASH_PREFIX
from oidc_provider.models import Client


class Command(BaseCommand):
    help = (
        "Hash the plain client secrets stored before hashing was added. One-way: the plain"
        " secrets can't be read afterwards. HS256 clients are skipped."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Only report how many secrets would be hashed.",
        )

    def handle(self, *args, **options):
        clients = Client.objects.exclude(client_secret="").exclude(
            client_secret__startswith=CLIENT_SECRET_HASH_PREFIX
        )
        skipped = clients.filter(jwt_alg="HS256").count()
        to_hash = clients.exclude(jwt_alg="HS256")

        if options["dry_run"]:
            self.stdout.write(f"Would hash {to_hash.count()} client secrets.")
        else:
            hashed = 0
            for client in to_hash.iterator():
                client.set_secret(client.client_secret)
                client.save(update_fields=["client_secret"])
                hashed += 1
            self.stdout.write(f"Hashed {hashed} client secrets.")

        if skipped:
            self.stdout.write(
                f"Skipped {skipped} HS256 clients: HS256 needs the plain secret to sign ID Tokens."
            )

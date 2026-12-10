from django.core.management.base import BaseCommand
from django.utils import timezone

from oidc_provider.models import Code
from oidc_provider.models import Token


class Command(BaseCommand):
    help = "Delete expired authorization codes and tokens whose refresh token has also expired"

    def add_arguments(self, parser):
        parser.add_argument(
            "--batch-size",
            type=int,
            default=1000,
            help="Rows deleted per query, to avoid long locks (default: 1000).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Only report how many rows would be deleted.",
        )

    def handle(self, *args, **options):
        now = timezone.now()
        codes = Code.objects.filter(expires_at__lt=now)
        # Tokens without a refresh expiration keep a usable refresh token, so they are kept.
        tokens = Token.objects.filter(expires_at__lt=now, refresh_expires_at__lt=now)

        for name, queryset in (("codes", codes), ("tokens", tokens)):
            if options["dry_run"]:
                count = queryset.count()
                self.stdout.write("Would delete {0} expired {1}.".format(count, name))
            else:
                count = self._delete(queryset, options["batch_size"])
                self.stdout.write("Deleted {0} expired {1}.".format(count, name))

    def _delete(self, queryset, batch_size):
        total = 0
        while True:
            pks = list(queryset.values_list("pk", flat=True)[:batch_size])
            if not pks:
                return total
            queryset.model.objects.filter(pk__in=pks).delete()
            total += len(pks)

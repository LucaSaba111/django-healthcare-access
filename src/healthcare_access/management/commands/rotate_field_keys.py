"""Re-encrypt every EncryptedTextField value that is not under the primary key."""

from django.core.management.base import BaseCommand, CommandError

from healthcare_access.encryption import encrypted_fields, rotate_field


class Command(BaseCommand):
    help = "Re-encrypt encrypted fields with the first key of FIELD_ENCRYPTION_KEYS."

    def add_arguments(self, parser):
        parser.add_argument("fields", nargs="*", help="app_label.Model.field (default: all encrypted fields)")
        parser.add_argument("--dry-run", action="store_true", help="only count the rows that need rotation")
        parser.add_argument("--batch-size", type=int, default=500)

    def handle(self, *args, fields, dry_run, batch_size, **options):
        targets = list(encrypted_fields())
        if fields:
            wanted = {f.lower() for f in fields}
            targets = [(m, f) for m, f in targets if f"{m._meta.label_lower}.{f.name}" in wanted]
            if len(targets) != len(wanted):
                raise CommandError("unknown field; expected app_label.Model.field of an EncryptedTextField")
        total = 0
        for model, field in targets:
            count = rotate_field(model, field.name, batch_size=batch_size, dry_run=dry_run)
            total += count
            verb = "to rotate" if dry_run else "rotated"
            self.stdout.write(f"{model._meta.label_lower}.{field.name}: {count} {verb}")
        self.stdout.write(f"total: {total}")

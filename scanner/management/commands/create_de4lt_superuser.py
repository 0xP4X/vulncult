from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model

User = get_user_model()


class Command(BaseCommand):
    help = "Create the default de4lt superuser if it doesn't exist"

    def add_arguments(self, parser):
        parser.add_argument(
            "--username", type=str, default="de4lt", help="Username for the superuser"
        )
        parser.add_argument(
            "--email", type=str, default="admin@vulncult.com", help="Email for the superuser"
        )
        parser.add_argument(
            "--password", type=str, default="de4ltpass123", help="Password for the superuser"
        )
        parser.add_argument(
            "--force", action="store_true", help="Force creation even if user exists"
        )

    def handle(self, *args, **options):
        username = options["username"]
        email = options["email"]
        password = options["password"]
        force = options["force"]

        user, created = User.objects.get_or_create(
            username=username,
            defaults={"email": email, "is_staff": True, "is_superuser": True, "is_active": True},
        )

        if created:
            self.stdout.write(self.style.SUCCESS(f"Created superuser '{username}'"))
            user.set_password(password)
            user.save()
        elif force:
            user.set_password(password)
            user.save()
            self.stdout.write(self.style.SUCCESS(f"Reset password for '{username}'"))
        else:
            self.stdout.write(self.style.NOTICE(f"Superuser '{username}' already exists"))

        self.stdout.write(
            self.style.SUCCESS(f"User '{username}' is_staff={user.is_staff}, is_superuser={user.is_superuser}")
        )
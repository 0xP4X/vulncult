import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "server.settings")
os.environ["PYTEST_CURRENT_TEST"] = "1"

import django
django.setup()

import pytest
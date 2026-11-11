import os
os.environ["DJANGO_SETTINGS_MODULE"] = "server.settings"
import django
django.setup()

from django.contrib.auth.views import LoginView
from django.contrib.admin.forms import AdminAuthenticationForm
from django.test import RequestFactory
from django.contrib.auth import authenticate

# Test authentication directly
user = authenticate(username="de4lt", password="testpass123")
print("Direct authenticate:", user)

# Test the form
factory = RequestFactory()
request = factory.post("/admin/login/", {"username": "de4lt", "password": "testpass123", "next": "/admin/"})
request.session = {}
request._messages = []

form = AdminAuthenticationForm(request, data=request.POST)
print("Form is valid:", form.is_valid())
print("Form errors:", form.errors)
print("Form user:", form.get_user())
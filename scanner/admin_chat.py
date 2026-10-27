from __future__ import annotations

import json

from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .admin_site import admin_site
from .models import AdminChatMessage

MAX_MESSAGE_LENGTH = 4000


def _author_name(user) -> str:
    if not user or not user.is_authenticated:
        return "operator"
    return user.get_full_name().strip() or user.get_username()


def _serialize(message: AdminChatMessage) -> dict:
    return {
        "id": message.id,
        "author": message.author_name or _author_name(message.author),
        "body": message.body,
        "created_at": message.created_at.isoformat(),
        "display_time": timezone.localtime(message.created_at).strftime("%d %b %Y, %H:%M"),
    }


def _create_message(user, body: str) -> AdminChatMessage:
    return AdminChatMessage.objects.create(
        author=user,
        author_name=_author_name(user),
        body=body,
    )


@require_http_methods(["GET", "POST"])
def ops_chat(request):
    error = ""
    if request.method == "POST":
        body = (request.POST.get("body") or "").strip()
        if not body:
            error = "Write a message before sending."
        elif len(body) > MAX_MESSAGE_LENGTH:
            error = f"Messages are limited to {MAX_MESSAGE_LENGTH} characters."
        else:
            _create_message(request.user, body)
            return redirect("admin-ops-chat")

    chat_messages = list(
        AdminChatMessage.objects.select_related("author").order_by("-created_at")[:100]
    )[::-1]
    context = {
        **admin_site.each_context(request),
        "title": "Operator chat",
        "chat_messages": chat_messages,
        "error": error,
        "max_length": MAX_MESSAGE_LENGTH,
    }
    return render(request, "admin/ops_chat.html", context)


@require_http_methods(["GET", "POST"])
def ops_chat_messages(request):
    if request.method == "POST":
        try:
            payload = json.loads(request.body or b"{}")
        except (TypeError, ValueError, UnicodeDecodeError):
            return JsonResponse({"error": "invalid JSON body"}, status=400)
        if not isinstance(payload, dict):
            return JsonResponse({"error": "JSON body must be an object"}, status=400)
        body = str(payload.get("body") or "").strip()
        if not body:
            return JsonResponse({"error": "message cannot be empty"}, status=400)
        if len(body) > MAX_MESSAGE_LENGTH:
            return JsonResponse(
                {"error": f"messages are limited to {MAX_MESSAGE_LENGTH} characters"},
                status=400,
            )
        message = _create_message(request.user, body)
        return JsonResponse({"message": _serialize(message)}, status=201)

    chat_messages = list(
        AdminChatMessage.objects.select_related("author").order_by("-created_at")[:100]
    )[::-1]
    return JsonResponse({"messages": [_serialize(message) for message in chat_messages]})

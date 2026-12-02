"""Short forms for common Control tasks."""
from __future__ import annotations

from datetime import timedelta

from django import forms
from django.contrib.admin.widgets import AutocompleteSelect
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html

from .models import Organization, Subscription

PERIODS = (
    ("1", "1 month"),
    ("3", "3 months"),
    ("6", "6 months"),
    ("12", "12 months"),
    ("custom", "Choose an end date"),
)
OPEN_STATUSES = (Subscription.Status.ACTIVE, Subscription.Status.TRIALING, Subscription.Status.PAST_DUE)


class SubscriptionAddForm(forms.ModelForm):
    """Add a subscription by picking who and which plan; the rest is derived.

    * Organization: the one chosen, else the customer's own organization
      (created for them if they have none).
    * Price and currency: from the plan, unless a different monthly price is typed.
    * Period end: start date plus the chosen number of months.
    * Contact: the customer's name and email (or the organization owner's).
    """

    customer = forms.ModelChoiceField(
        queryset=get_user_model().objects.order_by("email"),
        required=False,
        label="Customer account",
        help_text="Who gets the plan. Their own organization is used, or created for them.",
    )
    billing_period = forms.ChoiceField(choices=PERIODS, initial="1", label="Length")
    custom_end = forms.DateField(
        required=False,
        label="Ends on",
        widget=forms.DateInput(attrs={"type": "date"}),
        help_text="Only used with “Choose an end date”.",
    )
    price_override = forms.DecimalField(
        required=False,
        min_value=0,
        max_digits=10,
        decimal_places=2,
        label="Monthly price",
        help_text="Leave empty to use the plan’s price. Enter 0 for a complimentary plan.",
    )

    class Meta:
        model = Subscription
        fields = ("organization", "plan", "status", "started_on", "notes")
        labels = {"organization": "Or an existing organization", "started_on": "Starts on"}
        help_texts = {
            "organization": "Use this for a team that already exists. Leave empty when you picked a customer.",
            "notes": "Why this was added, e.g. “Annual invoice INV-104 paid by bank transfer”.",
        }

    def __init__(self, *args, admin_site=None, **kwargs):
        super().__init__(*args, **kwargs)
        if admin_site is not None:
            field = self.fields["customer"]
            field.widget = AutocompleteSelect(Organization._meta.get_field("owner"), admin_site)
            field.widget.choices = field.choices
        self.fields["status"].choices = [
            (Subscription.Status.ACTIVE, "Active"),
            (Subscription.Status.TRIALING, "Trialing"),
        ]
        self.fields["organization"].required = False
        for name in ("organization", "plan"):
            widget = self.fields[name].widget
            for flag in ("can_add_related", "can_change_related", "can_delete_related", "can_view_related"):
                if hasattr(widget, flag):
                    setattr(widget, flag, False)
        self.fields["started_on"].initial = timezone.localdate()
        self.fields["notes"].widget = forms.Textarea(attrs={"rows": 2})

    def clean(self):
        data = super().clean()
        customer = data.get("customer")
        organization = data.get("organization")
        if not customer and not organization:
            raise forms.ValidationError("Choose a customer account or an existing organization.")
        if customer and organization and organization.owner_id != customer.pk and not organization.memberships.filter(
            user=customer
        ).exists():
            self.add_error("organization", "This customer isn't part of that organization. Pick one or the other.")

        start = data.get("started_on") or timezone.localdate()
        period = data.get("billing_period")
        if period == "custom":
            end = data.get("custom_end")
            if not end:
                self.add_error("custom_end", "Choose the date the plan ends.")
            elif end <= start:
                self.add_error("custom_end", "The end date must be after the start date.")
            data["period_end"] = end
        elif period:
            data["period_end"] = _add_months(start, int(period))

        org = organization
        if org is None and customer is not None:
            from .organizations import owned_organization

            org = owned_organization(customer)
        if org is not None:
            existing = Subscription.objects.filter(organization=org, status__in=OPEN_STATUSES).first()
            if existing is not None:
                url = reverse("admin:scanner_subscription_change", args=[existing.pk])
                raise forms.ValidationError(
                    format_html(
                        '{} already has a {} subscription ({}). <a href="{}">Open it</a> to extend or change the plan instead.',
                        org.name,
                        existing.plan.name,
                        existing.get_status_display().lower(),
                        url,
                    )
                )
        return data


def _add_months(day, months: int):
    month = day.month - 1 + months
    year = day.year + month // 12
    month = month % 12 + 1
    # Clamp to the last day of the target month (e.g. 31 Jan + 1 month = 28/29 Feb).
    for candidate in (day.day, 30, 29, 28):
        try:
            return day.replace(year=year, month=month, day=min(day.day, candidate))
        except ValueError:
            continue
    return day + timedelta(days=30 * months)

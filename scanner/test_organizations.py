"""How organizations behave for customers: create, invite, join, roles, leave,
transfer, delete, shared plan and shared reports."""
from __future__ import annotations

import json

from django.contrib.auth import get_user_model
from django.core import mail
from django.test import TestCase
from django.utils import timezone

from scanner.models import (
    CustomerProfile,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    Run,
    Subscription,
)
from scanner.organizations import ensure_owned_organization, unique_org_slug
from scanner.tests import subscribe

User = get_user_model()
Role = OrganizationMembership.Role


def make_user(email: str, *, verified: bool = True):
    user = User.objects.create_user(email, email, "pw-" + "x" * 14)
    profile, _ = CustomerProfile.objects.get_or_create(user=user)
    if verified:
        profile.email_verified_at = timezone.now()
        profile.save()
    return user


class OrgClient:
    def __init__(self, test: TestCase, user):
        self.test = test
        self.client = test.client_class()
        self.client.force_login(user)

    def call(self, method: str, path: str, body=None):
        kwargs = {"content_type": "application/json"}
        if body is not None:
            kwargs["data"] = json.dumps(body)
        return getattr(self.client, method)(f"/api/{path}", **kwargs)

    def account(self):
        return self.client.get("/api/account").json()


class OrganizationTests(TestCase):
    def setUp(self):
        self.owner = make_user("owner@acme.test")
        self.o = OrgClient(self, self.owner)
        r = self.o.call("post", "organizations", {"name": "Acme Security"})
        self.assertEqual(r.status_code, 201, r.content)
        self.org = Organization.objects.get(owner=self.owner)

    def invite_and_join(self, email: str, role: str = "member", inviter=None):
        inviter = inviter or self.o
        r = inviter.call("post", f"organizations/{self.org.id}/members", {"email": email, "role": role})
        self.assertIn(r.status_code, (200, 201), r.content)
        user = User.objects.filter(email=email).first() or make_user(email)
        c = OrgClient(self, user)
        inv = c.account()["invitations"][0]
        r = c.call("post", f"invitations/{inv['id']}/accept")
        self.assertEqual(r.status_code, 200, r.content)
        return user, c, OrganizationMembership.objects.get(organization=self.org, user=user)

    # Creating --------------------------------------------------------
    def test_create_generates_slug_and_hides_provider_ids(self):
        self.assertEqual(self.org.slug, "acme-security")
        self.assertEqual(self.org.billing_email, "owner@acme.test")
        payload = self.o.account()
        self.assertEqual(payload["organization"]["name"], "Acme Security")
        self.assertEqual(payload["membershipRole"], "owner")
        self.assertNotIn("paystackCustomerId", payload["organization"])
        self.assertFalse(payload["canCreateOrganization"])

    def test_one_owned_organization_per_user(self):
        r = self.o.call("post", "organizations", {"name": "Second"})
        self.assertEqual(r.status_code, 409)

    def test_slugs_stay_unique(self):
        self.assertEqual(unique_org_slug("Acme Security"), "acme-security-2")
        a = ensure_owned_organization(make_user("a@x.test"))
        b = ensure_owned_organization(make_user("b@y.test"))
        self.assertNotEqual(a.slug, b.slug)

    # Inviting and joining --------------------------------------------
    def test_invite_someone_without_an_account(self):
        r = self.o.call("post", f"organizations/{self.org.id}/members", {"email": "New@Person.test", "role": "member"})
        self.assertEqual(r.status_code, 201, r.content)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Acme Security", mail.outbox[0].subject)
        self.assertEqual(mail.outbox[0].to, ["new@person.test"])
        # Shown to the owner as pending, not as a member.
        payload = self.o.account()
        self.assertEqual([i["email"] for i in payload["pendingInvitations"]], ["new@person.test"])
        self.assertEqual(len(payload["memberships"]), 1)

        newcomer = make_user("new@person.test")
        c = OrgClient(self, newcomer)
        invites = c.account()["invitations"]
        self.assertEqual(invites[0]["organization"]["name"], "Acme Security")
        r = c.call("post", f"invitations/{invites[0]['id']}/accept")
        self.assertEqual(r.status_code, 200, r.content)
        after = c.account()
        self.assertEqual(after["organization"]["name"], "Acme Security")
        self.assertEqual(after["membershipRole"], "member")
        self.assertEqual(after["invitations"], [])

    def test_existing_user_is_not_added_without_accepting(self):
        make_user("bob@acme.test")
        self.o.call("post", f"organizations/{self.org.id}/members", {"email": "bob@acme.test"})
        self.assertFalse(OrganizationMembership.objects.filter(organization=self.org, user__email="bob@acme.test").exists())

    def test_decline_invitation(self):
        bob = make_user("bob@acme.test")
        self.o.call("post", f"organizations/{self.org.id}/members", {"email": "bob@acme.test"})
        c = OrgClient(self, bob)
        inv = c.account()["invitations"][0]
        self.assertEqual(c.call("post", f"invitations/{inv['id']}/decline").status_code, 200)
        self.assertEqual(c.account()["invitations"], [])
        self.assertFalse(OrganizationMembership.objects.filter(user=bob).exists())

    def test_unverified_email_cannot_join(self):
        eve = make_user("eve@acme.test", verified=False)
        self.o.call("post", f"organizations/{self.org.id}/members", {"email": "eve@acme.test"})
        c = OrgClient(self, eve)
        inv = c.account()["invitations"][0]
        r = c.call("post", f"invitations/{inv['id']}/accept")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["code"], "email_unverified")

    def test_someone_else_cannot_accept_an_invitation(self):
        self.o.call("post", f"organizations/{self.org.id}/members", {"email": "bob@acme.test"})
        inv = OrganizationInvitation.objects.get(email="bob@acme.test")
        mallory = OrgClient(self, make_user("mallory@evil.test"))
        self.assertEqual(mallory.call("post", f"invitations/{inv.id}/accept").status_code, 404)

    def test_reinvite_resends_and_revoke_cancels(self):
        url = f"organizations/{self.org.id}/members"
        self.assertEqual(self.o.call("post", url, {"email": "bob@acme.test"}).status_code, 201)
        r = self.o.call("post", url, {"email": "bob@acme.test", "role": "viewer"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["resent"])
        self.assertEqual(OrganizationInvitation.objects.count(), 1)
        inv = OrganizationInvitation.objects.get()
        self.assertEqual(inv.role, "viewer")
        self.assertEqual(self.o.call("delete", f"organizations/{self.org.id}/invitations/{inv.id}").status_code, 200)
        bob = OrgClient(self, make_user("bob@acme.test"))
        self.assertEqual(bob.account()["invitations"], [])

    def test_cannot_invite_existing_member_or_as_owner(self):
        url = f"organizations/{self.org.id}/members"
        self.assertEqual(self.o.call("post", url, {"email": "owner@acme.test"}).status_code, 409)
        self.assertEqual(self.o.call("post", url, {"email": "x@acme.test", "role": "owner"}).status_code, 400)

    # Roles -----------------------------------------------------------
    def test_admin_limits(self):
        admin, a, _ = self.invite_and_join("admin@acme.test", "admin")
        url = f"organizations/{self.org.id}/members"
        self.assertEqual(a.call("post", url, {"email": "a2@acme.test", "role": "admin"}).status_code, 403)
        self.assertEqual(a.call("post", url, {"email": "m@acme.test", "role": "member"}).status_code, 201)
        owner_m = OrganizationMembership.objects.get(organization=self.org, user=self.owner)
        self.assertEqual(a.call("delete", f"{url}/{owner_m.id}").status_code, 403)
        self.assertEqual(a.call("patch", f"{url}/{owner_m.id}", {"role": "viewer"}).status_code, 403)

        _, _, other_admin = self.invite_and_join("admin2@acme.test", "admin")
        self.assertEqual(a.call("delete", f"{url}/{other_admin.id}").status_code, 403)

    def test_owner_changes_roles_and_removes(self):
        _, _, m = self.invite_and_join("m@acme.test")
        url = f"organizations/{self.org.id}/members/{m.id}"
        self.assertEqual(self.o.call("patch", url, {"role": "owner"}).status_code, 400)
        r = self.o.call("patch", url, {"role": "admin"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["membership"]["role"], "admin")
        self.assertEqual(self.o.call("delete", url).status_code, 200)
        self.assertFalse(OrganizationMembership.objects.filter(pk=m.pk).exists())

    def test_member_cannot_manage(self):
        _, c, _ = self.invite_and_join("m@acme.test")
        self.assertEqual(c.call("post", f"organizations/{self.org.id}/members", {"email": "z@acme.test"}).status_code, 403)
        self.assertEqual(c.call("patch", f"organizations/{self.org.id}", {"name": "Hacked"}).status_code, 403)
        self.assertEqual(c.account()["organization"]["billingEmail"], "")

    # Editing, leaving, transfer, delete ------------------------------
    def test_rename_and_billing_email(self):
        r = self.o.call("patch", f"organizations/{self.org.id}", {"name": "Acme Ltd", "billingEmail": "pay@acme.test"})
        self.assertEqual(r.status_code, 200, r.content)
        self.org.refresh_from_db()
        self.assertEqual((self.org.name, self.org.billing_email), ("Acme Ltd", "pay@acme.test"))
        self.assertEqual(self.o.call("patch", f"organizations/{self.org.id}", {"billingEmail": "nope"}).status_code, 400)

    def test_leave(self):
        _, c, m = self.invite_and_join("m@acme.test")
        self.assertEqual(c.call("post", f"organizations/{self.org.id}/leave").status_code, 200)
        self.assertFalse(OrganizationMembership.objects.filter(pk=m.pk).exists())
        self.assertEqual(self.o.call("post", f"organizations/{self.org.id}/leave").status_code, 400)

    def test_transfer_ownership(self):
        new_owner, c, m = self.invite_and_join("m@acme.test")
        r = self.o.call("post", f"organizations/{self.org.id}/transfer", {"memberId": str(m.id)})
        self.assertEqual(r.status_code, 200, r.content)
        self.org.refresh_from_db()
        self.assertEqual(self.org.owner, new_owner)
        self.assertEqual(OrganizationMembership.objects.get(organization=self.org, user=self.owner).role, "admin")
        self.assertEqual(c.account()["membershipRole"], "owner")

    def test_delete_blocked_while_subscribed(self):
        Subscription.objects.create(
            organization=self.org, plan_id=subscribe(make_user("tmp@x.test")).plan_id, status=Subscription.Status.ACTIVE
        )
        self.assertEqual(self.o.call("delete", f"organizations/{self.org.id}").status_code, 409)

    def test_delete_without_billing(self):
        self.assertEqual(self.o.call("delete", f"organizations/{self.org.id}").status_code, 200)
        self.assertFalse(Organization.objects.filter(pk=self.org.pk).exists())
        self.assertTrue(self.o.account()["canCreateOrganization"])

    # Shared plan and reports -----------------------------------------
    def test_members_share_plan_and_reports(self):
        sub = subscribe(make_user("billing@x.test"))
        sub.organization = self.org
        sub.save()
        member, c, _ = self.invite_and_join("m@acme.test")
        self.assertTrue(c.account()["entitlements"]["full_report"])

        run = Run.objects.create(
            id="team-run-1", owner=self.owner, target="https://acme.test",
            created_at=timezone.now(), report={"id": "team-run-1", "checks": []},
        )
        self.assertEqual(c.client.get(f"/api/runs/{run.id}").status_code, 200)
        team = c.account()["teamReports"]
        self.assertEqual([r["id"] for r in team], [str(run.id)])
        outsider = OrgClient(self, make_user("out@x.test"))
        self.assertEqual(outsider.client.get(f"/api/runs/{run.id}").status_code, 404)

    def test_account_deletion_needs_transfer_when_team_exists(self):
        self.invite_and_join("m@acme.test")
        r = self.o.client.post(
            "/api/account/delete",
            data=json.dumps({"password": "pw-" + "x" * 14, "confirm": "owner@acme.test"}),
            content_type="application/json",
        )
        self.assertEqual(r.status_code, 409, r.content)
        self.assertEqual(r.json()["code"], "owns_team")

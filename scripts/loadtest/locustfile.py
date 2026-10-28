"""Load test for VulnCult — simulates 1000+ concurrent users across app aspects."""

from __future__ import annotations

import random
import secrets

from locust import HttpUser, between, task

LAB_TARGET = "http://127.0.0.1:18080"

BROWSE_ENDPOINTS = [
    "/api/modules",
    "/api/plans",
    "/api/legal",
    "/api/legal/privacy",
    "/api/advisories",
    "/api/advisories?severity=critical",
    "/api/docs",
    "/api/search?q=php",
    "/health",
]

ACCOUNT_ENDPOINTS = [
    "/api/account",
    "/api/account/analytics",
    "/api/account/assessments",
    "/api/account/profile",
    "/api/account/keys",
    "/api/account/webhooks",
]


def _scan_payload() -> dict:
    return {
        "target": LAB_TARGET,
        "path": random.choice(["/", "/headers", "/cors", "/cookies"]),
        "authorized": True,
        "authorization_reference": "loadtest-authorization",
        "profile": random.choice(["quick", "full"]),
    }


class VulnCultUser(HttpUser):
    wait_time = between(1, 10)

    def on_start(self) -> None:
        self._registered = False
        self._authenticated = False
        self._email = ""
        self._password = "LoadTestPass123!"
        self.client.cookies.set("vv_consent", "analytics", path="/")
        self.client.cookies.set("vv_vid", secrets.token_urlsafe(24), path="/")
        self.client.headers["User-Agent"] = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        )
        self._email = f"loadtest-{random.randint(0, 10_000_000)}@example.invalid"
        self._ensure_csrf()
        self._register()
        self._login()

    def _ensure_csrf(self) -> None:
        self.client.get("/api/auth/session", name="GET /api/auth/session (warm)")

    def _csrf_headers(self) -> dict:
        return {"Origin": self.client.base_url, "X-CSRFToken": self.client.cookies.get("csrftoken") or ""}

    def _register(self) -> None:
        if self._registered:
            return
        self._ensure_csrf()
        with self.client.post(
            "/api/auth/register",
            json={
                "name": f"LoadTest User {random.randint(0, 9999)}",
                "email": self._email,
                "password": self._password,
                "consent": True,
                "marketing_opt_in": False,
            },
            headers=self._csrf_headers(),
            name="POST /api/auth/register",
            catch_response=True,
        ) as response:
            if response.status_code in (201, 409):
                self._registered = True
                response.success()
            else:
                response.failure(f"register returned {response.status_code}")

    def _login(self) -> None:
        if self._authenticated:
            return
        self._ensure_csrf()
        with self.client.post(
            "/api/auth/login",
            json={"email": self._email, "password": self._password},
            headers=self._csrf_headers(),
            name="POST /api/auth/login",
            catch_response=True,
        ) as response:
            if response.status_code == 200:
                self._authenticated = True
                response.success()
            else:
                response.failure(f"login returned {response.status_code}")

    @task(40)
    def browse(self) -> None:
        self.client.get(random.choice(BROWSE_ENDPOINTS), name="GET /api/browse")
        if random.random() < 0.3:
            self.client.post(
                "/api/events",
                json={"name": random.choice(["cta_click", "pricing_view", "report_upgrade_click"]), "path": "/pricing"},
                headers=self._csrf_headers(),
                name="POST /api/events",
            )

    @task(15)
    def auth(self) -> None:
        if not self._authenticated:
            self._login()
            return
        if random.random() < 0.7:
            self.client.get("/api/auth/session", name="GET /api/auth/session")
        else:
            self.client.post(
                "/api/auth/logout",
                headers=self._csrf_headers(),
                name="POST /api/auth/logout",
            )
            self._authenticated = False
            self._login()

    @task(20)
    def account(self) -> None:
        if not self._authenticated:
            self._login()
        endpoint = random.choice(ACCOUNT_ENDPOINTS)
        self.client.get(endpoint, name=f"GET {endpoint}")

    @task(25)
    def scanner(self) -> None:
        if not self._authenticated:
            self._login()
        self.client.post(
            random.choice(["/api/verify", "/api/v1/verify"]),
            json=_scan_payload(),
            headers={"Origin": self.client.base_url},
            name="POST /api/verify*",
        )


class ScannerHeavyUser(HttpUser):
    wait_time = between(0.5, 3)
    tasks = [VulnCultUser.scanner]
    weight = 1

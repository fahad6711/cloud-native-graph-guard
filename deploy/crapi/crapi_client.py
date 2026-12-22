"""A tiny crAPI client used by traffic.py (normal usage) and attack.py (the challenges).

Everything goes through the Envoy proxy (default http://localhost:8080), so every call is written to
deploy/crapi/logs/access.log for Graph Guard. Attack calls carry an `X-GG-Attack: <name>` header,
which Envoy logs as `x_attack`; the adapter turns it into the event's ground-truth `attack` label.

The vehicle BOLA challenge needs a real vehicleId. crAPI emails each new user their car's VIN and
pincode; this reads that mail from MailHog's API, claims the vehicle, then lists it.
"""

from __future__ import annotations

import json
import os
import re
import time

import requests

BASE = os.environ.get("CRAPI_URL", "http://localhost:8080").rstrip("/")
MAILHOG = os.environ.get("CRAPI_MAILHOG", "http://localhost:8025").rstrip("/")
ENVOY_ADMIN = os.environ.get("CRAPI_ENVOY_ADMIN", "http://localhost:9901").rstrip("/")
PASSWORD = os.environ.get("CRAPI_PASSWORD", "Crapi!Pass9")


class CrapiError(RuntimeError):
    pass


class User:
    def __init__(self, name: str, email: str):
        self.name = name
        self.email = email
        self.token: str | None = None
        self.session = requests.Session()
        self.vehicles: list[dict] = []

    # ---- low-level

    def _hdrs(self, attack: str | None) -> dict:
        h = {"Content-Type": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if attack:
            h["X-GG-Attack"] = attack
        return h

    def call(self, method: str, path: str, *, json=None, attack: str | None = None,
             params=None, timeout: float = 20.0) -> requests.Response:
        return self.session.request(method, f"{BASE}{path}", json=json, params=params,
                                    headers=self._hdrs(attack), timeout=timeout)

    # ---- auth

    def signup(self) -> None:
        number = str(9000000000 + abs(hash(self.email)) % 999999999)
        r = self.call("POST", "/identity/api/auth/signup",
                      json={"name": self.name, "email": self.email, "number": number, "password": PASSWORD})
        if r.status_code not in (200, 201, 403):   # 403 == already registered, fine to re-run
            raise CrapiError(f"signup {self.email}: {r.status_code} {r.text[:200]}")

    def login(self) -> None:
        r = self.call("POST", "/identity/api/auth/login", json={"email": self.email, "password": PASSWORD})
        if r.status_code != 200:
            raise CrapiError(f"login {self.email}: {r.status_code} {r.text[:200]}")
        self.token = r.json().get("token")
        if not self.token:
            raise CrapiError(f"login {self.email}: no token in {r.text[:200]}")

    # ---- vehicle onboarding (needed for the BOLA target)

    def onboard_vehicle(self, retries: int = 10) -> dict | None:
        if self.list_vehicles():
            return self.vehicles[0]
        self.call("POST", "/identity/api/v2/vehicle/resend_email")
        for _ in range(retries):
            vin, pin = _vehicle_from_mail(self.email)
            if vin and pin:
                r = self.call("POST", "/identity/api/v2/vehicle/add_vehicle",
                              json={"vin": vin, "pincode": pin})
                if r.status_code in (200, 201):
                    break
            time.sleep(2)
        self.list_vehicles()
        return self.vehicles[0] if self.vehicles else None

    def list_vehicles(self) -> list[dict]:
        r = self.call("GET", "/identity/api/v2/vehicle/vehicles")
        if r.status_code == 200:
            data = r.json()
            self.vehicles = data if isinstance(data, list) else data.get("vehicles", data.get("vehicleLocationResponse", []))
        return self.vehicles


def _vehicle_from_mail(email: str) -> tuple[str | None, str | None]:
    """Pull the VIN and pincode crAPI emailed to `email` out of MailHog. The mail is HTML with
    quoted-printable soft breaks and the values wrapped in <font> tags, so strip tags first."""
    try:
        items = requests.get(f"{MAILHOG}/api/v2/messages", timeout=10).json().get("items", [])
    except Exception:
        return None, None
    for msg in items:                               # MailHog returns newest first
        to = [a.get("Mailbox", "") + "@" + a.get("Domain", "") for a in msg.get("To", [])]
        if email not in to:
            continue
        raw = json.dumps(msg)                       # the body lives in the message; grab it all
        text = raw.replace("=\\r\\n", "").replace("=3D", "=")
        text = re.sub(r"<[^>]+>", " ", text)         # drop HTML tags around the values
        vin = re.search(r"VIN:?\s*([A-HJ-NPR-Z0-9]{17})", text)
        pin = re.search(r"[Pp]in[cC]?[a-z]*:?\s*(\d{3,6})", text)
        if vin and pin:
            return vin.group(1), pin.group(1)
    return None, None


def make_users(n: int) -> list[User]:
    return [User(f"GG User {i}", f"gguser{i}@example.com") for i in range(1, n + 1)]


def wait_until_up(timeout: float = 180.0) -> None:
    """Block until Envoy + crAPI answer, so the generators can be run right after `compose up`.
    Probes Envoy's admin port, which is not proxied or access-logged: a probe through the API port
    would itself show up in the telemetry as an odd anonymous call."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            ready = requests.get(f"{ENVOY_ADMIN}/ready", timeout=5).status_code == 200
            stats = requests.get(f"{ENVOY_ADMIN}/clusters", timeout=5).text
            if ready and "crapi_web" in stats and "health_flags::healthy" in stats:
                return
        except Exception:
            pass
        time.sleep(3)
    raise CrapiError(f"crAPI not reachable at {BASE} after {timeout}s")

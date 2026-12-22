"""QuickCart: the example microservice app used throughout the project report.

Endpoints are (service, method, path-template) triples.
"""

SERVICES = ("login", "product", "cart", "order", "payment", "legacy-export")

# The official API inventory (what the OpenAPI spec lists).
# legacy-export's endpoint is deliberately missing: it is the forgotten shadow API.
DOCUMENTED_ENDPOINTS = frozenset({
    ("login", "POST", "/login"),
    ("product", "GET", "/products"),
    ("product", "GET", "/products/{id}"),
    ("cart", "POST", "/cart"),
    ("cart", "GET", "/cart"),
    ("order", "POST", "/orders"),
    ("order", "GET", "/orders/{id}"),
    ("payment", "POST", "/pay"),
})

SHADOW_ENDPOINT = ("legacy-export", "GET", "/api/v1/export-customers")

# What a logged-in customer token may call (IAM scopes).
USER_ALLOWED = frozenset(e for e in DOCUMENTED_ENDPOINTS if e[0] != "payment")

# Least privilege for service principals: who may call whom inside the mesh.
SERVICE_ALLOWED = {
    "order": frozenset({("cart", "GET", "/cart"), ("payment", "POST", "/pay")}),
    "cart": frozenset({("product", "GET", "/products/{id}")}),
    "product": frozenset(),
    "login": frozenset(),
    "payment": frozenset(),
    "legacy-export": frozenset(),
}

# Crown jewels: endpoints that hold money or customer data.
SENSITIVE_ENDPOINTS = frozenset({
    ("payment", "POST", "/pay"),
    ("order", "GET", "/orders/{id}"),
    SHADOW_ENDPOINT,
})

BASE_LATENCY_MS = {
    ("login", "POST", "/login"): 60,
    ("product", "GET", "/products"): 35,
    ("product", "GET", "/products/{id}"): 25,
    ("cart", "POST", "/cart"): 45,
    ("cart", "GET", "/cart"): 30,
    ("order", "POST", "/orders"): 120,
    ("order", "GET", "/orders/{id}"): 40,
    ("payment", "POST", "/pay"): 180,
    SHADOW_ENDPOINT: 1500,
}


def is_allowed(principal_type: str, principal: str, endpoint: tuple) -> bool:
    if principal_type == "user":
        return endpoint in USER_ALLOWED
    if principal_type == "service":
        return endpoint in SERVICE_ALLOWED.get(principal, frozenset())
    return False

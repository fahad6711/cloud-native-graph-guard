# Graph Guard on a real microservice app (OWASP crAPI + Envoy)

This replaces the QuickCart simulator with a real, deliberately vulnerable microservice app
([OWASP crAPI](https://github.com/OWASP/crAPI), Apache-2.0) and real HTTP traffic through an Envoy
service-mesh proxy. Envoy writes JSON access logs that `graphguard/adapters.py` ingests, so Graph
Guard runs on exactly the telemetry a real mesh produces.

```
client ──HTTP──▶ Envoy (:8080) ──▶ crapi-web ──▶ identity / community / workshop
                   │
                   └── logs/access.log  (one JSON line per request)  ──▶ analyze_logs
```

## 1. Start the stack (one command)

```bash
docker compose -f deploy/crapi/docker-compose.yml up -d
```

First run pulls these images (sizes approximate): `envoyproxy/envoy:v1.31-latest` ~160 MB,
`crapi/crapi-identity` ~500 MB, `crapi/crapi-workshop` ~180 MB, `crapi/crapi-community` ~25 MB,
`crapi/crapi-web` ~30 MB, `crapi/mailhog` ~15 MB, `postgres:14` ~150 MB, `mongo:4.4` ~430 MB
(~1.5 GB total). The chatbot + chromadb + standalone gateway services from upstream crAPI are left
out: they need an OpenAI key and a large image and none of the challenges here use them.

crAPI takes a minute or two to become healthy. Envoy is on `http://localhost:8080`; the MailHog UI
(where crAPI mails each new user their vehicle VIN + pincode) is on `http://localhost:8025`.

## 2. Generate traffic

Normal usage first (the baseline Graph Guard trains on), then the attacks:

```bash
.venv/Scripts/python deploy/crapi/traffic.py --users 5 --minutes 4
.venv/Scripts/python deploy/crapi/attack.py  --intensity 40
```

`traffic.py` signs up users, onboards each one's vehicle (reading the VIN/pincode mail from MailHog),
and loops through dashboard / vehicle-location / community / shop calls. `attack.py` reproduces the
crAPI challenges and tags every attack request with an `X-GG-Attack` header (logged as `x_attack`):

| Label | crAPI class | What it does |
|---|---|---|
| `exposure` | API3 Excessive Data Exposure | `posts/recent` leaks other users' email + vehicle id |
| `bola` | API1 Broken Object Level Authorization | reads other users' vehicle locations and mechanic reports by id |
| `undocumented` | shadow API | calls endpoints absent from crAPI's own OpenAPI spec |

## 3. Run Graph Guard

```bash
.venv/Scripts/python -m graphguard.analyze_logs ingest --format envoy \
    --input "deploy/crapi/logs/access.log" --db data/crapi.db

.venv/Scripts/python -m graphguard.analyze_logs train --db data/crapi.db --out models/crapi \
    --window-hours 0.0167 --baseline-fraction 0.55 \
    --openapi deploy/crapi/crapi-openapi-spec.json --openapi-service crapi_web

.venv/Scripts/python -m graphguard.analyze_logs detect --db data/crapi.db --model models/crapi \
    --out reports/crapi --labeled
```

* `--window-hours 0.0167` = 1-minute windows (the run spans only minutes of real time).
* `--baseline-fraction 0.55` puts the early, normal-traffic windows in the baseline and the later,
  attack windows in the test set.
* `--openapi ...` overlays crAPI's published spec as the authoritative *documented* endpoint set, so
  an endpoint the spec never mentions but the app still serves is detected as a shadow API. crAPI
  paths are templated automatically (`/vehicle/<uuid>/location` → `/vehicle/{id}/location`).
* `--labeled` scores the real `X-GG-Attack` labels already in the logs: precision / recall per
  attack class land in `reports/crapi/summary.md`.

## Tear down

```bash
docker compose -f deploy/crapi/docker-compose.yml down -v
```

# ThreatFeed

[![CI](https://github.com/RubenDelgadoPareja/threatfeed/actions/workflows/ci.yml/badge.svg)](https://github.com/RubenDelgadoPareja/threatfeed/actions/workflows/ci.yml)

**Public API:** `PLACEHOLDER-SET-AFTER-FIRST-DEPLOY` — the read API runs as a serverless function
on Vercel's free plan, reading the hosted Neon store. `/health` and `/health/feeds` are open;
everything else needs a bearer key (`python -m threatfeed.keys create`). Honest limits of the
free tier: request bodies cap at 4.5 MB (so `/analyze/logs` only accepts small logs), and with
no Redis there the `/check` cache and the rate limits fail open by design.

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?logo=fastapi&logoColor=white)
![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-4169E1?logo=postgresql&logoColor=white)
![Managed with uv](https://img.shields.io/badge/deps-uv-DE5FE9)
![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)

> A small threat intelligence platform. It ingests public indicator-of-compromise (IoC) feeds,
> normalizes and deduplicates them into PostgreSQL, and answers one question over a REST API:
> **"Is this IP / domain / URL / hash known to be malicious? Who says so, and since when?"**

**Status:** phases 1–3 complete, plus a third feed (PhishTank) and a fourth (Blocklist.de).
See the [roadmap](#roadmap).

## Why

Security teams rely on *threat feeds*: continuously updated lists of IoCs published by
organizations such as [abuse.ch](https://abuse.ch/). IPs of botnet command-and-control servers,
URLs currently distributing malware, hashes of known malicious files. Firewalls block them, SIEMs
alert on them, analysts look them up by hand. Consuming the raw feeds is painful, though:

- **Every feed speaks its own dialect.** Different columns, comment lines, casing, trailing dots.
- **They overlap.** The same indicator appears in several feeds. Without deduplication you cannot
  tell how many unique indicators you have, and you lose a valuable signal: independent sources agreeing.
- **Indicators expire.** IP addresses get reassigned. Blocking forever creates false positives,
  so every indicator needs a *first seen* and a *last seen*.
- **Provenance matters.** When something gets blocked, the first question is: who says it is
  malicious, and since when?

ThreatFeed aggregates several feeds into one normalized, deduplicated, queryable store that keeps
provenance and freshness for every indicator. It is strictly defensive: it consumes public data
and organizes it. It does not scan, attack, or analyze malware.

## How it works

```mermaid
flowchart LR
    subgraph feeds["Public feeds (abuse.ch + PhishTank + Blocklist.de + CERT.pl)"]
        U[URLhaus CSV]
        T[ThreatFox CSV]
        P[PhishTank CSV]
        B[Blocklist.de IP list]
        C[CERT.pl domain registry]
    end

    subgraph ingest["Ingest · python -m threatfeed.ingest &lt;feed&gt;"]
        D[Download] --> P[Parse] --> N[Normalize] --> UP["Upsert<br/>UNIQUE(type, value)"]
    end

    U --> D
    T --> D
    P --> D
    B --> D
    C --> D
    UP --> DB[("PostgreSQL<br/>indicators · ingest_runs")]
    DB --> API["FastAPI<br/>/check · /indicators · /stats · /health"]
    API --> SOC[Analyst / SOC tooling]
```

1. **Ingest.** One ingestor per feed downloads and parses it (CSV, a ZIP containing one, or a
   plain-text IP list), skipping comment lines, normalizes each indicator (lowercase scheme and
   host, no trailing dot, no default port or fragment) and upserts it. Every run is recorded in
   `ingest_runs` with counters and status.
2. **Deduplicate.** An indicator's identity is the pair `(type, value)`, enforced by a unique
   constraint. Re-ingesting never creates duplicates: it updates `last_seen` and appends the new
   source. Ingestion is idempotent, so a crashed or repeated run is always safe to re-run.
3. **Serve.** A FastAPI service answers lookups, lists indicators with pagination, reports
   totals per type and source, scores confidence from source agreement and freshness, and
   matches nginx access logs against the store.

## Data model

**`indicators`**

| Column | Type | Notes |
| --- | --- | --- |
| `id` | uuid | Primary key, `uuidv7()` by default (time-ordered) |
| `type` | enum | `ip`, `domain`, `url`, `hash_sha256`, `hash_md5` |
| `value` | text | Normalized form |
| `first_seen` | timestamptz | Earliest date any feed reported it |
| `last_seen` | timestamptz | Most recent date any feed still reports it |
| `raw` | jsonb | Latest original payload, kept for reprocessing |

Unique constraint on `(type, value)`. Deduplication happens in the database with an upsert
(`INSERT ... ON CONFLICT DO UPDATE`), not in application code. ThreatFox's `sha1_hash` IOCs are
skipped because the vocabulary is closed; they are counted in `rows_skipped`.

**`indicator_sources`**: provenance per feed, so "who says so" survives a feed that stops
reporting an indicator. Columns: `indicator_id` (FK, `ON DELETE CASCADE`), `feed`,
`first_seen`, `last_seen`, `listed`, `last_listed_run_id`; primary key `(indicator_id, feed)`.
Rows are upserted, never deleted implicitly: a truncated download must not wipe provenance, and
the exports are not equivalent — URLhaus `recent.csv` is a rolling recent window, ThreatFox's
full export is cumulative, Blocklist.de keeps 48 hours — so absence does not mean the indicator
is clean, only that it is no longer listed. `listed` records exactly that: it is true when the
indicator appeared in the feed's latest **successful, complete** export, recomputed when such a
run finishes. `last_seen` is a different thing: the feed's own reported activity date.

Blocklist.de publishes no dates at all: its `first_seen` is when we first ingested the address
and `last_seen` advances while it stays listed, never an invented start time. Its `raw` records
`list` and `window_hours` so that limitation is visible. CERT.pl's registry works the other way
around: `first_seen` is the real registration date from the registry, while `last_seen` is the
ingestion time, because the registry asserts membership, not activity. Rows already struck out
(`DataWykreslenia`) are never ingested, and a stored domain that leaves the registry unlists
through the usual presence semantics.

**`ingest_runs`**: `feed`, `started_at`, `finished_at`, `status` (`running`, `succeeded`,
`failed`), `rows_read`, `rows_skipped`, `indicators_new`, `indicators_updated`, `error`. The
audit trail of every ingestion; the row is written as `running` before the feed is touched, so
a crash leaves evidence.

**`ip_enrichment`**: 1:1 with an IP indicator (`indicator_id` is PK and FK with
`ON DELETE CASCADE`). Columns: `country_code`, `country_name`, `asn`, `as_org`, `enriched_at`.
Filled at ingestion and by `python -m threatfeed.enrich`; absent for non-IP indicators and for
IPs without a GeoIP hit. Keeping it separate avoids four nullable columns on every domain, URL
and hash.

**`listing_events`**: append-only history of listing transitions. Columns: `indicator_id`
(FK, `ON DELETE CASCADE`), `feed`, `listed` (true = the feed listed it again, false = it
stopped), `occurred_at`, `run_id` (FK). Written in the same transaction as the flip itself, and
only for rows that actually change, so the current state and its history cannot disagree. This
is the evidence base for a per-feed persistence study ("of the indicators listed in week N, how
many survive to week N+4?"); it starts accumulating at the first ingestion after its migration,
and there is deliberately no backfill, because transitions that happened before it are
unrecoverable.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /check?value=...` | Is this indicator known? Returns type, sources, dates and confidence |
| `GET /indicators?type=&listed=&limit=&offset=` | Paginated listing, optionally filtered by type and by listing |
| `GET /stats` | Totals per type and per source |
| `POST /analyze/logs` | Match an nginx `combined` access log against the store |
| `GET /health` | Liveness check |
| `GET /health/feeds` | Ingestion health per feed: last success, cadence, stale and stalled runs |

`/check` infers the type (IP, domain, URL, MD5 or SHA256) and normalizes the value with the same
rules used at ingestion; it returns **404** when the value is valid but unknown and **422** when it
cannot be classified. `/indicators` returns `{items, total, limit, offset}` (default 50, max 200,
newest first). `listed=true` keeps indicators some feed still lists and `listed=false` those every
feed dropped; omitting it returns everything, and the filter applies to `total` as well as to the
page. `/stats` returns `{total, listed, by_type, by_source, listed_by_source, listed_by_type}`
with every type present: `by_source` counts all provenance rows, `listed` the indicators some
feed still lists, `listed_by_source` only the source rows still listed by each feed, and
`listed_by_type` the listed indicators of each type.

Both indicator endpoints include `confidence: {score, level, reasons}`: how many **independent
operators** still list the indicator (40/70/90 for one/two/three, all abuse.ch feeds counting
as one voice) plus a freshness bonus (+10 within 7 days, +5 within 30). Levels are
`low`/`medium`/`high` at 60/80, so a single source can never reach `medium`, whatever its
freshness: `medium` and `high` are reserved for cross-operator agreement. It is computed on
read, never stored, and the measurements behind these numbers are in
`docs/analysis/confidence-calibration-2026-12-01.md`: 99.74 % of the store has a single listed
source, so anything else would sell recency as corroboration. They also include `listed`
(top-level and per source): whether the indicator appeared in each feed's latest successful
export. An indicator that every feed has dropped still answers 200 —
it is history, not a deletion — with `listed: false` and confidence 0, reason
`no feed lists it anymore`. Only complete, successful runs change `listed`: a failed or
`--limit`ed run proves nothing about the rows it never reached. Responses also include
`geo: {country_code, country_name, asn, as_org}` for enriched IP indicators, and `null` for
everything else.

Every endpoint except `/health` requires a bearer key:

```bash
uv run python -m threatfeed.keys create --name reporting
# Created API key "reporting" (prefix tf_ab12cd34).
# Copy it now: it will not be shown again.

curl -H "Authorization: Bearer tf_..." "http://localhost:8000/check?value=1.1.1.1"
```

The database stores only a SHA-256 hash and a short prefix, so a dump cannot be replayed.
`python -m threatfeed.keys list` shows prefixes, status, creation, last use and expiry;
`revoke <prefix>` disables a key immediately. Unknown, revoked and expired keys all get the same
`401 invalid API key`, with `WWW-Authenticate: Bearer`. `/docs`, `/openapi.json` and `/health`
stay public: they describe the API or prove liveness. Keys travel in a header, so the API must be
served over TLS by a reverse proxy; the app does not terminate TLS itself.

`/check` is cached in Redis under a versioned namespace. Every ingestion increments the version
key, so invalidation is O(1) and does not need a `SCAN`; old entries expire by TTL (300 s by
default). Hits and negative lookups are both cached. If Redis is unavailable, the endpoint falls
back to PostgreSQL and only logs a warning.

Rate limits are per API key in fixed one-minute windows: `/check`, `/indicators` and `/stats`
share **120 req/min**, while `/analyze/logs` gets **5 req/min**. A second, looser counter per
client IP (twice the key quota) stops one host from rotating through many keys. Failed
authentication attempts are capped at **10 per minute per IP** (`AUTH_FAILURE_PER_MINUTE`) and
return 429. Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining` and
`X-RateLimit-Reset`; a 429 carries `Retry-After`. The limits are configurable
(`RATE_LIMIT_PER_MINUTE`, `RATE_LIMIT_LOGS_PER_MINUTE`). `/health`, `/docs` and
`/openapi.json` are unauthenticated and exempt. `/health/feeds` is public too: it reports each
feed's expected cadence, last success, age and last status, and two flags. `stale` means the feed
has missed three of its own cadences (3 h for URLhaus and Blocklist.de, 18 h for PhishTank, 3 days
for ThreatFox), and `stalled` means a `running` row is older than two hours, which is a dead
worker's row rather than a live one. Stalled runs are reported, never rewritten, so the evidence
of the crash survives. The client is `request.client.host`.
`X-Forwarded-For` and `X-Forwarded-Proto` are only believed when the peer is listed in
`TRUSTED_PROXIES` (comma-separated IPs or CIDRs, empty by default); the shipped compose stack
trusts only the Caddy container, so a client that reaches the API directly cannot forge its
address. If Redis is down, requests are allowed.

### Log analysis

`POST /analyze/logs` takes a multipart file in nginx `combined` format and streams it line by
line, looking up observables in batches of 500 lines:

```bash
curl -H "Authorization: Bearer tf_..." \
  -F "file=@access.log" "http://localhost:8000/analyze/logs?max_matches=10"
```

It extracts the **client IP** and **absolute URLs** found in the request and the referer. An
origin-form path (`GET /x HTTP/1.1`) has no host, so it is ignored rather than guessed; use a log
format with `$host` if you need path matching. The response summarizes `lines_read`,
`lines_skipped`, `unique_indicators`, `listed_indicators` (unique matches some feed still
lists — a delisted match is history, not a live hit) and `truncated`, with one entry per
indicator: `hits`, `first_line`, `last_line`, `matched_on` and the full indicator including
confidence. Uploads are capped at 10 MB (413 above that) and at 100 matches by default (max 1000).

## Stack

| Layer | Choice | Why |
| --- | --- | --- |
| Web framework | FastAPI | Type-driven validation with Pydantic, OpenAPI for free, async-ready |
| ORM / migrations | SQLAlchemy 2 (sync) + Alembic | Explicit SQL model, versioned schema changes |
| Database | PostgreSQL 18 | `jsonb`, `timestamptz`, native upsert |
| GeoIP / ASN | `geoip2` + MMDB | Local lookups, no per-request network call; GeoLite2 or DB-IP Lite |
| Queue / scheduling | Celery + Redis | Scheduled ingestion, retries, one run per feed; Redis also backs the versioned `/check` cache |
| Driver | psycopg 3 | Modern, actively maintained Postgres driver |
| Config | pydantic-settings | Typed settings from environment / `.env`, 12-factor style |
| Tooling | uv · pytest · ruff | Fast, reproducible installs; tests; lint + format in one tool |
| Local env | Docker Compose | One command to bring up the database, broker, API, worker and scheduler |

## Getting started

Requirements: [uv](https://docs.astral.sh/uv/) and Docker with Compose v2.

```bash
git clone https://github.com/RubenDelgadoPareja/threatfeed.git
cd threatfeed
cp .env.example .env                          # dev credentials + ABUSECH_AUTH_KEY (free)
docker compose up -d db redis                 # PostgreSQL + Redis
uv sync                                       # creates .venv and installs everything
uv run alembic upgrade head                   # apply migrations
uv run python -m threatfeed.ingest urlhaus    # URLhaus: ~60k URLs
uv run python -m threatfeed.ingest threatfox  # ThreatFox: ~150k IOCs of every type
uv run python -m threatfeed.ingest phishtank  # PhishTank: ~40k verified phishing URLs
uv run python -m threatfeed.ingest blocklist_de  # Blocklist.de: ~24k IPs that attacked in 48 h
uv run python -m threatfeed.ingest certpl      # CERT.pl: ~128k phishing domains, dated
uv run uvicorn threatfeed.main:app --reload   # API on http://localhost:8000 (docs at /docs)
```

To run the whole stack in containers instead:

```bash
docker compose up -d --build                  # db, redis, api, worker and beat
```

The API is on `http://localhost:8000`. Beat schedules URLhaus every 60 minutes, ThreatFox
daily at 00:30 UTC (the export quota resets at 00:00), PhishTank every 6 hours, Blocklist.de
every 60 minutes and CERT.pl every 6 hours. All are configurable in `.env` through
`URLHAUS_INTERVAL_MINUTES`, `THREATFOX_SCHEDULE_HOUR`, `THREATFOX_SCHEDULE_MINUTE`,
`PHISHTANK_INTERVAL_HOURS`, `BLOCKLIST_DE_INTERVAL_MINUTES` and `CERTPL_INTERVAL_HOURS`.
Blocklist.de needs no key and regenerates its list every 30
minutes, so the hourly download stays well under that cadence. CERT.pl (CERT Polska / NASK)
publishes its phishing domain registry openly with real registration dates; no key either. The worker and Beat share `.cache/`
through a bind mount, so the ThreatFox ZIP and GeoIP files are reused inside the containers. The
`/check` cache TTL is `CHECK_CACHE_TTL_SECONDS` (300 by default) and the API limits are
`RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_LOGS_PER_MINUTE` (120/5). For local development you can run
only the infrastructure and start the worker and Beat yourself:

```bash
uv run celery -A threatfeed.celery_app worker --loglevel=INFO
uv run celery -A threatfeed.celery_app beat --loglevel=INFO
```

Manual task dispatch is useful for smoke tests:

```bash
uv run python -c "from threatfeed.tasks import ingest_feed; ingest_feed.delay('urlhaus', limit=10)"
```

Both abuse.ch feeds need a free key from [auth.abuse.ch](https://auth.abuse.ch/), set as
`ABUSECH_AUTH_KEY` in `.env` (`URLHAUS_AUTH_KEY` is still accepted as the old name). The key
travels in the URL path and is redacted from logs. `URLHAUS_EXPORT` selects the URLhaus file
(`recent.csv` by default); other exports are named in your abuse.ch account. PhishTank needs no
key; its data is published by OpenDNS/Cisco Talos under
[CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/), so keep the attribution.

ThreatFox limits downloads to four times the export size per UTC day, counting partial
transfers. The full ZIP is cached in `.cache/threatfeed/` for the current UTC day, so repeated
runs reuse it; on a cache miss and a 429 the run fails with the reset time. Add `--limit N` to
ingest only the first N rows, and rely on the exit code: 0 if the run ended `succeeded`, 1 if it
ended `failed`.

GeoIP enrichment is optional. Download the MMDB files — [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
or [DB-IP Lite](https://db-ip.com/) — set `GEOIP_COUNTRY_DB` and `GEOIP_ASN_DB` in `.env`
(relative paths such as `.cache/geoip/country.mmdb` work both locally and in the containers),
and backfill the IPs already stored:

```bash
uv run python -m threatfeed.enrich
```

New IPs are enriched during ingestion. The examples use DB-IP Lite (CC BY 4.0); GeoLite2 works
through the same reader and only changes the paths.

Today three ingestors run end to end, the distributed stack schedules them through Celery, the
API serves `/check`, `/indicators`, `/stats`, `/analyze/logs` and `/health`, IPs carry country
and ASN, `/check` is cached with versioned invalidation, the API requires hashed API keys and is
rate limited, and CI lints, tests and builds on every change. The five sources are URLhaus,
ThreatFox, PhishTank, Blocklist.de and CERT.pl.

Development:

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

Database tests skip themselves when PostgreSQL is unreachable. Set `THREATFEED_REQUIRE_DB=1`
to turn that skip into a failure; CI sets it so a missing database can never look green.

CI (`.github/workflows/ci.yml`) runs three jobs on every push to `develop` and every pull
request: `lint` (lock file, ruff check, ruff format), `test` (migrations, `alembic check`,
pytest against PostgreSQL 18) and `docker` (compose validation and image build, no push).
Dependabot opens one grouped weekly PR for action updates.

`develop` is protected: `Lint`, `Tests` and `Docker image` must pass before a merge, history
stays linear (squash or rebase merges), and direct pushes are rejected — for admins too. Work
on a branch and open a pull request; the only bypass is editing the branch protection settings,
which shows up as an audited change.

## Deployment

Compose publishes only what cannot stay private: the API, PostgreSQL and Redis bind to
`127.0.0.1`, so they are reachable from the host and from the containers, not from the network.
To expose the API, add the `proxy` profile:

```bash
docker compose --profile proxy up -d --build
```

**For an always-on deployment** (which is what the `listing_events` persistence study and a
real certificate need), follow [`docs/deploy.md`](docs/deploy.md), or run the guided path:

```bash
./scripts/deploy-wizard.sh
```

**If a server is not an option** (or Oracle will not let you sign up), the ingestion pipeline
can run entirely on free infrastructure — GitHub Actions on cron writing to Neon's free
Postgres — so the persistence clock runs 24/7 without hosting anything.
[`docs/deploy.md`](docs/deploy.md) has the setup (two secrets, three variables) and its honest
limits.

The wizard walks through the parts only a human can do (creating the VPS, the DNS record) and
runs the server-side commands over SSH with confirmation at each step. `scripts/backup.sh`
takes a daily full dump (~38 MB gzipped; the event log is only restorable together with the
indicators it references, because re-ingestion never reproduces their uuidv7 ids) and keeps 30
days. Backups on the same host are not a real backup: pull them off it.

Caddy then listens on `80/443` and proxies to `api:8000`. For `THREATFEED_DOMAIN=localhost`
(the default) it issues a certificate from its internal CA, so local clients get a warning
until they trust it once:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
# import caddy-root.crt into your OS/browser trust store, then:
curl https://localhost/health
```

Set `THREATFEED_DOMAIN=feed.example.com` with DNS pointing at the host to get a Let's Encrypt
certificate instead; nothing else changes.

Proxy trust is explicit and minimal. Caddy gets the fixed address `172.28.0.2` on the `edge`
network, the API `172.28.0.3`, and the API trusts only `172.28.0.2` (`TRUSTED_PROXIES`). An
empty value disables proxy headers entirely, including uvicorn's default trust in
`127.0.0.1`; `python -m threatfeed.serve` is what wires the setting to the server. Traffic
arriving on the published `127.0.0.1:8000` port keeps its real peer address, so a forged
`X-Forwarded-For` is ignored.

All containers run as a non-root user, UID/GID `1000` by default (the usual Linux/WSL
developer) because the worker writes the shared `.cache` bind mount. On a host where your user
has another id, set `THREATFEED_UID`/`THREATFEED_GID` and make `.cache` writable by it. The API
has a `healthcheck` on `/health`; Caddy waits for it and Compose reports `healthy`. Beat keeps
its schedule in `/tmp` because `/app` is read-only for the non-root user.

The API itself does not terminate TLS: keys travel in a header, so it must sit behind a TLS
proxy as above.

## Project layout

```
src/threatfeed/
├── main.py             # FastAPI app and router wiring
├── config.py           # settings (pydantic-settings, .env)
├── celery_app.py       # Celery app and Beat schedule
├── tasks.py            # ingest_feed task
├── classification.py   # infer the type of an incoming value and normalize it
├── normalize.py        # URL canonicalization shared by ingestion and lookups
├── logs.py             # nginx combined log parser
├── geoip.py            # MMDB readers (GeoLite2 / DB-IP Lite)
├── enrichment.py       # persistence of geo rows
├── db/                 # declarative base, engine/session, Alembic migrations
├── models/             # SQLAlchemy models
├── schemas/            # Pydantic response schemas
├── ingest/             # BaseIngestor, runner, lock, CSV/HTTP helpers, feeds
├── enrich/             # GeoIP backfill CLI
└── api/                # routers
tests/
├── fixtures/           # real CSV excerpts
└── conftest.py         # test database, transaction rollback, seeded indicators
docs/agents/            # conventions for coding agents: issue tracker, triage labels, domain docs
```

## Roadmap

- [x] **Phase 1: backend.**
  - [x] Scaffold: `src/` layout, Docker Compose with PostgreSQL 18, typed settings, Alembic wired
    to the app settings, FastAPI app with lifespan and `GET /health`, pytest + ruff.
  - [x] Models and first migration (`indicators`, `indicator_sources`, `ingest_runs`).
  - [x] URLhaus ingestor (`python -m threatfeed.ingest urlhaus`).
  - [x] REST API: `/check`, `/indicators`, `/stats`.
  - [x] ThreatFox ingestor on a shared `BaseIngestor`.
  - [x] Tests: parser fixtures from real CSV excerpts, API against a test database.
- [x] **Phase 2: applied security.**
  - [x] Multi-source confidence score on `/check` and `/indicators`.
  - [x] `POST /analyze/logs` to match an nginx access log against the indicators, parsed as a
    stream.
  - [x] GeoIP / ASN enrichment (MaxMind GeoLite2 or DB-IP Lite).
- [x] **Phase 3: distributed.**
  - [x] Celery + Redis scheduled ingestion with parallel workers.
  - [x] Retries with exponential backoff.
  - [x] Idempotent tasks: upsert plus a PostgreSQL advisory lock per feed.
  - [x] Full Docker Compose: database, Redis, API, worker and Beat.
  - [x] Redis cache for `/check` with invalidation after each ingestion.
  - [x] Rate limiting.
- [x] **Extensions.**
  - [x] Third independent feed: PhishTank (verified online phishing URLs, every 6 h).
  - [x] Fourth feed: Blocklist.de (independent operator, IPs that attacked in the last 48 h,
    every 60 min).
  - [x] Indicator lifecycle: `listed` per source from the latest successful export, with
    delisted indicators scoring 0 instead of staying malicious forever.
  - [x] Ingestion observability: public `/health/feeds` with per-feed staleness and stalled-run
    detection.
  - [x] Confidence recalibrated from measurement: operator-based agreement, levels at 60/80
    (`docs/analysis/confidence-calibration-2026-12-01.md`).
  - [x] Fifth feed: CERT.pl phishing domain registry (third operator, dated, every 6 h).
  - [x] Persistence instrumentation: `listing_events` records every listing transition in the
    same transaction as the flip, starting the clock on the per-feed survival study.
  - [x] API keys: hashed at rest, revocable, with per-key rate limits.
  - [x] Deployment: Caddy TLS profile, minimal proxy trust, localhost-only ports, non-root
    containers and an API healthcheck.

## Design decisions

Short version; detailed notes will grow with the project.

- **Deduplicate in the database, not in Python.** A unique constraint plus upsert is atomic and
  race-free even with several workers ingesting at once.
- **Provenance in a join table, not a `jsonb` array.** `indicator_sources` records when each feed
  reported an indicator, so "who says so" can expire and independent sources can be counted.
  A jsonb list of names would keep claiming a feed forever after it stops reporting.
- **UUIDv7 primary keys.** Time-ordered, so inserts keep index locality unlike uuid4, and
  generated by PostgreSQL 18 (`uuidv7()`) rather than duplicated in application code.
- **Commit per batch, not per file.** 500 rows per transaction keeps locks and WAL bounded; a
  crash leaves committed batches plus a `failed` run, and the idempotent upsert makes re-running
  converge. All-or-nothing would mean one bad row discards an entire download.
- **The batch is stored with a fixed number of statements, not one per row.** Over a WAN to a
  hosted database, two sequential upserts per row at 40-100 ms of latency capped ingestion at
  6-12 rows a second (measured: a 25k-row feed ran for over an hour on a GitHub runner). The
  batch is deduplicated first — PostgreSQL refuses an ON CONFLICT that would affect one row
  twice, and the merge keeps the earliest first_seen, the latest last_seen and the last payload,
  exactly as consecutive per-row upserts did — and sent as multi-row VALUES upserts whose
  returned ids build the source rows. One batch costs three statements (four with GeoIP rows),
  measured at ~1,500 rows a second from a laptop, ~50× the per-row path.
- **Known unsupported types are skipped; malformed rows fail the run.** ThreatFox's `sha1_hash`
  IOCs do not fit the closed vocabulary, so they are counted in `rows_skipped` without tripping
  the guard. More than 10% malformed rows still fail the run: that is a format change.
- **The ThreatFox ZIP is cached for the UTC day.** The provider allows four times the file size
  per day, counting partial transfers, so a fresh cache avoids burning quota on repeated runs.
- **Redis is the broker, not the source of truth.** No result backend: run state lives in
  `ingest_runs`. `acks_late`, one prefetch and a two-hour visibility timeout keep a slow
  ThreatFox run from being delivered twice.
- **One advisory lock per feed.** The CLI and the Celery task share it; PostgreSQL releases it
  when the connection closes, so a dead worker cannot leave a feed locked. The upsert is still
  the final guarantee of idempotency.
- **Retries are classified.** Transient network and database errors retry with exponential
  backoff; 429s, auth failures and malformed feeds do not, because retrying them only burns the
  provider's quota or repeats the same mistake.
- **The `/check` cache is versioned, not scanned.** Each ingestion increments a version key and
  entries are namespaced by it, so invalidation is O(1) and old keys expire by TTL. Negative
  lookups are cached too; a Redis outage falls back to PostgreSQL instead of failing the API.
- **Rate limits are fixed-window and fail-open.** One-minute counters in Redis, keyed by API key
  and window, plus a looser per-IP backstop. `X-Forwarded-For` is not trusted, so behind a
  reverse proxy the IP guard applies to the proxy address until trusted proxies are configured.
  A Redis outage allows requests: the limiter protects the service but must not become a new way
  to take it down.
- **API keys are stored hashed, never encrypted or in clear.** The token has 256 bits of
  entropy, so SHA-256 is enough; bcrypt would only slow every request. The CLI prints the secret
  once, the database keeps a hash and a 12-character prefix, and revocation is immediate. Keys
  carry the primary quota; the IP limit stays as a backstop for one host cycling through keys.
- **Only the TLS proxy is public, and only it may report the client address.** The API,
  PostgreSQL and Redis bind to `127.0.0.1`; Caddy publishes `80/443`. Caddy has the fixed address
  `172.28.0.2` on a dedicated network, and that single address is the only trusted proxy. The
  subnet gateway is deliberately excluded because traffic on published ports can arrive from it.
- **Proxy trust lives in settings, not in server defaults.** uvicorn trusts `127.0.0.1` unless
  told otherwise; `python -m threatfeed.serve` disables proxy headers when `TRUSTED_PROXIES` is
  empty, so the safe behaviour is the default and the trusted peer is a reviewed value.
- **Containers run as a non-root UID shared with the host.** UID/GID 1000 matches the usual
  Linux/WSL developer, which keeps the `.cache` bind mount shared between the CLI and the worker
  and avoids copying the cache into a volume. `THREATFEED_UID`/`THREATFEED_GID` cover other
  hosts; Beat writes its schedule to `/tmp` so `/app` can stay read-only.
- **The third feed is PhishTank, not another abuse.ch export.** It is independently operated by
  Cisco Talos/OpenDNS, provides verified online phishing URLs with submission and verification
  dates, and is published under CC BY-SA 2.5. Only rows with `verified=yes` and `online=yes` are
  accepted; non-compliant rows are malformed, not silently imported.
- **Blocklist.de adds corroboration from a different operator, with no invented dates.** Its
  `all.txt` lists addresses that attacked a partner in the last 48 hours — a different category
  from botnet C2s — so agreement between feeds means agreement between operators. The list has
  no dates: `first_seen` is the ingestion timestamp and `last_seen` advances while the address
  stays listed, rather than estimating a 48-hour-old start. Leaving the list stops its freshness
  from advancing; nothing is deleted, matching the other rolling-window feeds. Plain text is
  wrapped as a one-column CSV so batching, upserts and the malformed-row guard stay shared.
- **The fifth feed is CERT.pl, after the alternatives proved dead or opaque.** DigitalSide's
  "latest 7 days" lists had not been regenerated since October 2024; CyberCrimeTracker,
  Phishing Army and CyberCure were unreachable; threatview.io publishes half a million domains
  with no dates and unclear per-row provenance. CERT Polska's registry is an official CSIRT
  feed, updated daily, with real registration and deregistration dates — the third independent
  operator. Measured effect: cross-operator agreement went from 49 to 69 indicators, all of them
  `high`, because a presence-dated feed makes every pair "seen today"; `medium` still only fills
  when two operators agree on a row that is *not* fresh. Rows already struck out of the registry
  are skipped rather than stored as malicious, and the export is downloaded whole before
  parsing: upserting 128k rows keeps a streamed response open for minutes, and the registry
  server drops it mid-transfer (learned the hard way at 69,500 rows).
- **Listing history is recorded, not reconstructed.** `indicator_sources.listed` answers today;
  a per-feed persistence study needs the past, so every real flip writes a `listing_events` row
  in the same transaction as the state change. Rows that do not change are not touched, and
  there is no backfill: transitions before the table existed are unrecoverable, and inventing
  them would corrupt the study it exists to support. The analysis runs once weeks of
  transitions have accumulated.
- **"Still listed" is presence in the latest successful export, not a TTL.** Feeds define their
  own windows (Blocklist.de 48 h, URLhaus `recent.csv`, cumulative ThreatFox), so deriving
  activity from `last_seen` would invent semantics: for three feeds that column is the feed's
  reported activity date, not presence. Each source therefore records which run last saw it, and
  one `UPDATE` per feed at the end of a successful run recomputes `listed`. Failed or limited
  runs change nothing, so a broken download cannot delist the store, and nothing is ever deleted.
- **The hosted pipeline runs on GitHub Actions writing to Neon's free Postgres.** An always-on
  VPS was the first choice, but Oracle's signup rejected the owner and the free alternatives were
  measured short: Vercel's Hobby daemons grant 420 GB-hours a month (a single instance exhausts
  them in about nine days) and 5 active CPU-hours (our ingestions need dozens). A public
  repository gets Actions for free and Neon's free tier is real Postgres — migrations and
  advisory locks work unchanged — with 1 GB of storage (we use ~475 MB) and a six-hour restore
  window, which is why a daily full dump goes to an Actions artifact. The clock keeps running
  when the local machine is off; the API stays local and reads the hosted store on demand.
- **abuse.ch feeds stay off the hosted runners: they throttle datacenter IPs.** URLhaus from a
  GitHub runner received 1 MB of a 31 MB export in nineteen minutes before the server closed the
  connection — that is deliberate strangling, not a network blip. URLhaus and ThreatFox are
  ingested from the local machine (when it is on) against the same hosted store; Cert.pl,
  Blocklist.de and PhishTank run on Actions around the clock.
- **Confidence counts operators that still list the indicator, not feeds.** A dropped source no
  longer vouches for it, and the abuse.ch feeds share methodology and blind spots, so two of
  them are one voice. Measured on the live store (`docs/analysis/`): 99.74 % of indicators have
  one listed source, 412 of the 461 "high" scores were two abuse.ch feeds, and the 3+ feeds tier
  never fired. With levels at 60/80, a single source caps at `low` and `medium`/`high` can only
  mean independent operators agreeing — honest scarcity instead of recency dressed up as
  corroboration. Per-feed reliability weights wait for a labelled set or a persistence study on
  `listed` history.
- **Staleness is measured against each feed's own cadence, and dead runs are reported, not
  rewritten.** `/health/feeds` derives expectations from the Beat schedule itself (three missed
  cadences = stale), so adding a feed does not require a second threshold to maintain. A
  `running` row older than two hours is surfaced as `stalled` but left intact: it is the only
  evidence that a worker died mid-run. The endpoint is public because it exposes cadences and
  dates, not indicators.
- **Listing filters use `EXISTS`, never `NOT IN`.** On 280k indicators, `id NOT IN (SELECT
  DISTINCT indicator_id ...)` took 12 minutes and had to be cancelled, while the correlated
  `NOT EXISTS` answered in 0.9 s and `count(DISTINCT indicator_id)` on the sources side in
  0.3 s. Query shapes are measured against the real store, not assumed.
- **The 2048-character value cap is enforced at ingestion.** The API and `classify_indicator`
  already treat 2048 as the maximum; the shared ingestor now skips longer feed values instead of
  letting them hit PostgreSQL's btree row limit. PhishTank contributes a handful of very long
  redirect URLs; they are counted as malformed, not silently stored unqueryable.
- **One `BaseIngestor`, two feeds.** Download and row mapping differ; batching, upsert,
  provenance, counters and the malformed-row guard are shared rather than copied.
- **`/check` takes `?value=` and classifies it.** URLs contain `/` and `?`, so a path parameter
  would force double encoding; and the caller should not have to declare the type. The value is
  normalized with the same code as ingestion, or lookups miss on a trailing dot or default port.
- **Malformed input is 422; a valid but unknown indicator is 404.** Keeping the two cases
  distinguishable matters when debugging why a lookup "did not find anything".
- **Confidence is computed, not stored.** One feed scores 40, two 70, three or more 90; a report
  from the last 7 days adds 10, from the last 30 adds 5, capped at 100. It counts *feeds*, not
  providers, because both current feeds are abuse.ch; cross-provider weighting waits for a third,
  genuinely independent source.
- **Log matching is conservative.** Only the client IP and absolute URLs in the request/referer
  are looked up; an origin-form path has no host, and inventing one would create false positives.
  Observables are queried in batches of 500 lines, and uploads are capped at 10 MB.
- **GeoIP lives in its own optional table.** `ip_enrichment` is 1:1 with IP indicators; non-IPs
  and IPs without a hit have no row. It is filled at ingestion and by an idempotent backfill, so
  refreshing the MMDB is a re-run rather than a migration.
- **Synchronous SQLAlchemy.** FastAPI runs plain `def` endpoints in a threadpool, so sync database
  calls do not block the event loop, and the phase 3 Celery workers are synchronous anyway.
  Async would add complexity without a measurable gain at this scale.
- **Keep the raw payload.** If a parser bug is found, indicators can be reprocessed from `raw`
  without hitting the feeds again.
- **One `.env` for everything.** Docker Compose and the application read the same `POSTGRES_*`
  variables, so there is a single source of truth for local configuration.

## Glossary

| Term | Meaning |
| --- | --- |
| IoC | Indicator of compromise: an observable (IP, domain, URL, file hash) tied to malicious activity |
| Feed | A continuously updated list of IoCs, usually published as CSV or JSON |
| C2 | Command-and-control server from which an attacker issues orders to infected machines |
| Botnet | A set of infected machines controlled by the same C2 |
| False positive | Flagging something legitimate as malicious |
| Normalization | Reducing each indicator to a canonical form so that equal indicators compare equal |
| Confidence | How strongly the stored sources agree that an indicator is malicious, weighted by freshness |
| ASN | Autonomous System Number: the network that announces an IP range |

---

Built by [Rubén Delgado Pareja](https://github.com/RubenDelgadoPareja) to go deep on Python
backend engineering, threat intelligence and distributed systems.

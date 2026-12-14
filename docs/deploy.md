# Deploying ThreatFeed on an always-on host

Two things only a permanently running host provides: the `listing_events` clock (the
persistence study needs weeks of uninterrupted ingestion) and a real ACME certificate. The
guided path is `scripts/deploy-wizard.sh`; this document is the same procedure as a reference,
plus the update and recovery procedures the wizard does not cover.

## Prerequisites

- A host that stays on. **Free forever: Oracle Cloud Always Free** — 2 Ampere A1 OCPU and
  12 GB RAM at no charge (verified limits, June 2026; signup requires a credit card that is
  not charged, and free ARM capacity in some regions takes retries). Every image in the stack
  publishes ARM64 builds, so the wizard works unchanged. Any other Ubuntu 24.04 VPS works too.
- A domain (or subdomain) you control, with an A record pointing at the server.
- Your `ABUSECH_AUTH_KEY` (free, from auth.abuse.ch).

## Setup (what the wizard automates)

1. Create the server, connect over SSH, and open only the needed ports. On Oracle this means
   **two firewall layers**: the VCN security list in the console (ingress for 80/443, which
   only you can do) and the image's own iptables, which `ufw` does not manage — the wizard
   inserts ACCEPT rules above the built-in REJECT and persists them with
   `netfilter-persistent save`. Miss either layer and Caddy is unreachable with no error
   message to tell you why.
2. Install Docker, clone this repository into `/srv/threatfeed`, and write the server's
   `.env` from `.env.example` with a generated `POSTGRES_PASSWORD` and your abuse.ch key.
3. Apply migrations and create the first API key
   (`docker compose exec -T api python -m threatfeed.keys create --name admin`).
4. Point the domain's A record at the server, then start everything:
   `docker compose --profile proxy up -d --build`. Caddy obtains the certificate on first
   use; `curl https://YOUR-DOMAIN/health` should answer within a minute or two.
5. Verify exposure: `/health` and `/health/feeds` answer publicly, everything else answers
   401 without a bearer key, and `/stats` answers 200 with one.
6. Install the daily backup cron and run it once:

```bash
ssh deploy@YOUR-SERVER
sudo crontab -l 2>/dev/null | grep -v backup.sh > /tmp/cron
echo '17 4 * * * cd /srv/threatfeed && ./scripts/backup.sh >> /srv/threatfeed/backups.log' >> /tmp/cron
sudo crontab /tmp/cron
cd /srv/threatfeed && ./scripts/backup.sh
```

Backups land in `/srv/threatfeed/backups/` (30 days). **Backups on the same VPS are not a
real backup**: pull them off-host (`scp deploy@YOUR-SERVER:/srv/threatfeed/backups/*.gz .`)
or point `BACKUP_DIR` at a mounted volume.

## Hosted ingestion on GitHub Actions + Neon (free)

When an always-on server is not an option, the ingestion pipeline can live entirely on free
third-party infrastructure: **GitHub Actions** runs the ingestors on cron (the repository is
public, so the runners cost nothing) against **Neon's free-tier Postgres** (1 GB, real
Postgres, so migrations and the advisory locks work unchanged; signup needs no card). This is
what `.github/workflows/ingest.yml` does — it replaces Celery Beat for the hosted store.
Nothing needs Redis: the cache invalidation after each ingestion is best-effort by design.

Only feeds that tolerate datacenter IPs run there: **abuse.ch throttled URLhaus to 1 MB of a
31 MB export over nineteen minutes from a runner**, so the hosted schedule carries
Blocklist.de (hourly) plus Cert.pl and PhishTank (every sixth hour), and the two abuse.ch
feeds are ingested from the local machine against the same store with
`docker-compose.hosted.yml`:

```bash
docker compose -f docker-compose.yml -f docker-compose.hosted.yml up -d worker beat
```

That override points the worker and Beat at the hosted database using `HOSTED_*` values in
your gitignored `.env`; the API, the tests and the local migrations keep using the local
database. When the local stack is up, Beat also runs the hosted feeds — harmless, because
the per-feed advisory lock lives in the same Postgres the Actions runs use, so an overlap
is a skip, not a race.

Ingestion itself is batch-oriented: one batch costs three statements (four with GeoIP rows),
which is what makes a WAN-separated database viable at all — per-row upserts capped it at
6-12 rows a second, and a 128k-row Cert.pl run now finishes in under five minutes.

Setup, once, by hand:

1. Create a project at neon.tech (Free plan) and copy its connection details: the host
   (`ep-…neon.tech`), the user, the database name and the password.
2. In the repository: **Settings → Secrets and variables → Actions**: add the secrets
   `POSTGRES_PASSWORD` and `ABUSECH_AUTH_KEY`, and the variables `POSTGRES_HOST`,
   `POSTGRES_USER`, `POSTGRES_DB`.
3. Run the workflow manually once: **Actions → Ingest → Run workflow** (with `hourly`).
   Each run prints the per-feed results and the database size in its summary.
4. To move an existing store, dump it locally and restore into the hosted database with
   `pg_dump --no-owner --no-privileges` — the hosted role differs from the local one.

To read the hosted store from your machine, start the local API against Neon — environment
variables take precedence over `.env`, so nothing else changes and the tests keep using the
local database:

```bash
POSTGRES_HOST=ep-…neon.tech POSTGRES_USER=… POSTGRES_PASSWORD=… POSTGRES_DB=threatfeed \
  POSTGRES_SSLMODE=require uv run uvicorn threatfeed.main:app
```

Honest limits of this arrangement: the store grows toward the 1 GB ceiling (the ingestion
summary prints the size so it cannot arrive as a surprise), Neon's restore window is only six
hours — which is why `.github/workflows/backup.yml` dumps the whole database daily to an
Actions artifact with 90 days of retention — GeoIP enrichment is off on the runners (the
local worker covers it while it is on), and there is no public API: the data is always-on,
the API stays wherever you run it.

## Public API on Vercel (free)

The API is the request-driven half of the system, so it fits serverless even though the
ingestion pipeline never could: `api/index.py` exposes the FastAPI app, `vercel.json` builds
it into a single Python function with `src/threatfeed/**` shipped along, and `requirements.txt`
carries only what a request needs (celery included, solely because `/health/feeds` imports the
Beat schedule to derive cadences). Every merge to `develop` redeploys through the GitHub
integration.

It connects to Neon through the **pooled** endpoint: serverless scales many short-lived
connections, which is exactly what the pooler exists for, and the read paths never touch the
session advisory locks that made ingestion use the direct endpoint instead. Environment
variables in the Vercel project: `POSTGRES_HOST` (pooled), `POSTGRES_USER`,
`POSTGRES_PASSWORD`, `POSTGRES_DB=threatfeed`, `POSTGRES_SSLMODE=require`. No abuse.ch key —
the function never ingests.

Verified behavior to expect on the free plan: `/health` and `/health/feeds` answer publicly,
`/stats` is 401 without a key, request bodies above 4.5 MB are rejected by the platform
(`413`) before reaching `/analyze/logs`, and with no Redis configured the `/check` cache and
the rate limits fail open — the same measured behavior as ingestion without Redis — with a
warning per request in the function logs. The app runs in a single region; cold starts after
idle are a few hundred milliseconds plus Neon's compute wake-up.

## Updating

```bash
ssh deploy@YOUR-SERVER 'cd /srv/threatfeed \
  && git pull --ff-only \
  && docker compose build api \
  && docker compose --profile proxy up -d \
  && docker compose exec -T api alembic upgrade head'
```

Watch `/health/feeds` afterwards: every feed should report `ok` within its cadence. Never
rebuild while an ingestion is running — check for a `running` row first.

## Recovery

```bash
gunzip -c threatfeed-DATE.sql.gz | \
  docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB"'
```

The dump is complete: `listing_events` and `api_keys` only restore together with the
indicators they reference, because indicator ids are uuidv7 values that a re-ingestion never
reproduces. Losing everything except the backups costs the feed history since the last dump;
losing the backups too costs the event log permanently.

## Security posture when public

Measured and in place: bearer keys stored hashed, per-key rate limits with a per-IP backstop,
a 10/minute cap on failed authentication, API/Postgres/Redis bound to `127.0.0.1`, Caddy as
the only public port, proxy headers trusted only from Caddy's fixed address, containers
running non-root. Worth adding on the host: disable SSH password authentication, and consider
fail2ban. Re-check the whole surface with the `security-review` skill before pointing real
traffic at it.

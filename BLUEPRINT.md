# OpenCTI variant: blueprint and runbook

For 32 GB+ servers. For the standard dashboard on one PC, see `README.md`.

OpenCTI is the core. This repo adds four small modules around the official OpenCTI compose file: a clearnet collector, a breach-exposure tool, an isolated .onion collector, and an alert console.

## 1. Architecture

```
 CISA KEV, NVD, RSS, crt.sh,          .onion allowlist
 GitHub, CIRCL passive DNS                  |
          |                           +-----v-----+  tor_egress
          |                           |    tor    |  (onion only)
          |                           +-----^-----+
          |                                 | darknet (internal, no internet)
   +------v------+                  +-------+---------+
   |  collector  |                  | onion-collector |
   +--+-------+--+                  +-------+---------+
      |       |                             | JSON files (spool volume)
      |  +----v-----+   STIX 2.1    +-------v---------+
      |  | RabbitMQ <---------------+    ingester     +--> Slack / Discord / email
      |  +----+-----+-------------->+--+-----------+--+
      |                                |           |
   +--v--------------------------------v--+   +----v------------------------+
   | PostgreSQL: state, alerts, exposure  |   | OpenCTI (STIX 2.1 graph)    |
   +--^-------------------------------^---+   | Elasticsearch, Redis, S3    |
      |                               |       +-----------------------------+
   breach CLI (HIBP, leaker, dumps)   console :8088          UI :8080
```

## 2. Components

| Need | Choice | Notes |
|---|---|---|
| Knowledge base, search, graph, timelines, STIX export | OpenCTI | STIX-native, so there is no custom schema or index mapping to maintain |
| Search index | Elasticsearch | Comes with the official compose. An OpenSearch variant is in `opencti/` |
| Queue | RabbitMQ | Durable; rejected objects go to `cti.bundles.dead` |
| Platform metadata | PostgreSQL | For this repo's modules only. OpenCTI does not store its data there |
| Breach exposure | HIBP domain search, `leaker` | `leaker` covers DeHashed, Snusbase, LeakCheck and Intelligence X |
| Dark web, small scale | `onion-collector` | Fixed page list, watchlist matching |
| Dark web, large scale | AIL Framework | Run it on its own VM. Not included here |
| Ad hoc dark web queries | VoidAccess | Optional analyst tool. Not included here |
| Sharing with other teams | MISP | Add when you have a partner to share with. Not included here |

## 3. Data flow

1. **Ingest.** Each connector runs on its own schedule with rate limiting, retry and backoff.
2. **Normalise.** Items become STIX 2.1 with deterministic IDs, so the same CVE from KEV, NVD and RSS is one object.
3. **Deduplicate.** PostgreSQL tracks what was seen. The first run of a source is a silent baseline.
4. **Enrich and correlate.** OpenCTI merges objects and links them. Add its AbuseIPDB, GreyNoise, Shodan or OTX connectors there.
5. **Alert.** Alerts go to the console and, above `notify.min_severity`, to chat or email. Outgoing messages hold titles only.

Dark web entities arrive as observables inside a low-confidence report. They are never made into indicators automatically: appearing on a page does not make an IP malicious.

## 4. Deploy

Needs Linux, Docker with Compose v2.24.4+, git and python3.

```bash
./setup.sh                                  # pinned OpenCTI files + .env with random secrets
echo vm.max_map_count=1048576 | sudo tee /etc/sysctl.d/99-xtm-elasticsearch.conf && sudo sysctl --system
nano config/config.yml                      # assets + authorization, watchlist, connectors
nano .env                                   # optional API keys and webhooks
./ctl up && ./ctl ps
```

- OpenCTI: http://localhost:8080 (`OPENCTI_ADMIN_EMAIL` / `OPENCTI_ADMIN_PASSWORD` in `.env`)
- Alert console: http://localhost:8088 (`CONSOLE_USER` / `CONSOLE_PASSWORD`)
- Both listen on localhost only. From another machine: `ssh -L 8080:localhost:8080 -L 8088:localhost:8088 host`

After first boot, create an OpenCTI service account in the `Connectors` group, put its token in `CTI_OPENCTI_TOKEN`, and run `./ctl up`.

**Breach exposure**

```bash
./ctl breach hibp
echo example.com | leaker domain -s leakcheck,dehashed -j --no-write-db | ./ctl breach import --format leaker -
./ctl breach import --format combo --name some-dump - < dump.txt
./ctl breach score
```

Always pass `--no-write-db`. Without it `leaker` saves plaintext passwords to a local SQLite file.

**Dark web.** Add pages to `darkweb.pages`, then run `./ctl darkweb`.

**Upgrade.** Change `OPENCTI_VERSION` in `.env` and `pycti` in `app/requirements.txt` together. They must match.

**New connector.** Add `app/cti/connectors/<name>.py` with an async `collect(conf, ctx)` that yields `Item`, plus a block with the same name in `config.yml`.

## 5. Sizing

| | Small lab (one analyst) | Production (3-5 analysts) |
|---|---|---|
| RAM | 16 GB, below OpenCTI's documented 32 GB minimum | 64 GB |
| Disk | 50 GB+ SSD | 500 GB+ SSD, sized to retention |
| `.env` | `ELASTIC_MEMORY_SIZE=2G`, `OPENCTI_NODE_MEMORY_MB=4096`, `OPENCTI_WORKERS=1` | `ELASTIC_MEMORY_SIZE=8G`, `OPENCTI_WORKERS=3` or more |
| Modules | KEV, NVD, RSS, HIBP | All connectors, dark web zone, AIL on its own VM, MISP |
| Access | SSH tunnel | TLS reverse proxy, per-user accounts, SSO |
| Resilience | Volume snapshots | 3-node Elasticsearch, daily tested backups, central logs |

The small-lab, disk and worker figures are estimates to tune, not vendor guidance.

Before production: put TLS in front, replace the shared console login with your SSO proxy, pin the remaining `latest` image (`minio`), and store `.env` in a secret manager. Losing `OPENCTI_ENCRYPTION_KEY` makes encrypted settings unreadable.

## 6. Legal and compliance

Not legal advice. Confirm with counsel for each country you operate in.

| Risk | Control in this repo |
|---|---|
| Processing strangers' personal data | Records outside `assets` are discarded in memory. An asset without an `authorization` note is ignored |
| Holding stolen credentials | No column exists for a password or hash. Only the type is stored: none, hash, plaintext, stealer |
| Keeping data too long | Daily purge: exposures 180 days, acknowledged alerts 90 days (`retention_days`) |
| Illegal content on .onion sites | Text only, no images or files, fixed page list, no link following. Unmatched pages are not stored |
| Unauthorised access | GET only. No logins, forms or CAPTCHA handling |
| Collector compromise | No internet, database, broker or credentials. Read-only container, all capabilities dropped |

Your part:
- Record the lawful basis and complete a DPIA before enabling breach lookups on employees. HIBP matching on a domain you control is the lowest-risk source.
- Paid breach services resell stolen data. Check that their terms, and buying from them, are lawful for you. Having an official API does not settle that.
- Raw dumps may be unlawful to possess. The importer does not delete the source file; you must.
- Check that Tor use is allowed by local law and your network's owner.
- If the page collector ever meets child abuse material, stop, do not copy it, and report it to the authorities.

## 7. Known limits

- Snippet redaction is pattern based. Unusual credential formats on dark web pages can get through to the alert detail and the OpenCTI report.
- There is no paste-site connector.
- The team dashboard (priorities, cases, briefs, feeds) belongs to the lite variant. Here, OpenCTI provides those functions and the console shows alerts, cases and exposure only.
- `match` is exact text. Misspellings and transliterations need their own watchlist entries.
- Dead-letter items need a manual look: `./ctl exec rabbitmq rabbitmqctl list_queues`.

## 8. Tests

```bash
cd app && pip install -r requirements.txt pytest stix2 && python -m pytest
```

Set `DATABASE_URL` and `AMQP_URL` to throwaway services to include the integration tests. They erase that database.

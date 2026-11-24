# Deployment notes (not executed)

> **No external deployment has been performed.** This directory is a
> configuration artifact for a generic host. Nothing here authorizes a public
> endpoint, a billable service, a miner registration or a third-party action.
> The operator must review and explicitly authorize each step.

The layout separates two roles:

| Role | Container | State mount | Network |
| --- | --- | --- | --- |
| HTTP service | `provider` | snapshot **read-only** | loopback port for the TLS proxy; no target-host access needed |
| Snapshot updater | `updater` (one-shot) | state **read-write**; only writer | configured feed endpoints only |

### State volume identities

| Stack | Compose project | Reader | Writer | Explicit Docker volume |
| --- | --- | --- | --- | --- |
| Production | `telegraph-provider` | read-only | read-write | `telegraph-provider-state` |
| Local demo | `telegraph-provider-demo` | read-only | read-write | `telegraph-provider-demo-state` |

Both mounts use `/var/lib/telegraph` inside the container. The volume names are
declared with an explicit `name:` in the Compose files, so they are global to
the Docker daemon. Compose project prefixes do **not** apply to explicitly
named volumes, and `-p`/`COMPOSE_PROJECT_NAME` cannot separate them. Always use
the demo stack for demo seeding; never point the demo override at
`telegraph-provider-state`, and never point the operational updater at
`telegraph-provider-demo-state`.

Explicitly named volumes outlive a Compose project and are shared by name on the
host. Stop both stacks before removing one deliberately with
`docker volume rm telegraph-provider-demo-state`. Do not use `docker volume
prune`, and do not treat `docker compose down -v` as routine demo cleanup,
without first checking the actual volume name.

The service runs as unprivileged UID/GID `10001`, with a read-only root
filesystem, no Linux capabilities and `no-new-privileges`. Access logging is
disabled in the image entry point because request paths and headers are
caller-controlled. Do not enable a proxy access log that records request
bodies or query strings.

If you replace the named volumes with bind mounts, the updater target must be
writable by UID `10001`; the service mount can remain read-only. Keep the
production and demo bind paths distinct. Do not mount the Docker socket, a home
directory or any secret material into either container.

## Files

- `Dockerfile` — Python 3.11 slim image, pinned install from
  `requirements.lock`, local package install, non-root entry point:
  `uvicorn threat_provider.api:app`.
- `docker-compose.yml` — loopback-bound service, read-only production state
  volume, liveness check, resource limits, a separately invoked updater profile
  and a one-shot `/readyz` readiness profile. Production mode is the default.
- `docker-compose.demo.yml` — local-only demo stack: separate project name,
  `THREAT_PROVIDER_MODE=demo`, the synthetic fixture clock, the explicit
  `telegraph-provider-demo-state` volume for both reader and writer, and a
  fixture-mode updater command. Never use it for an operational deployment.
- `probe.py` — stdlib `/healthz` and `/readyz` probe used by Docker and
  operators. It prints status and short readiness reason codes, never a body.
- `check_static.py` — static checks that resolve both Compose configurations
  with PyYAML and compare the actual provider/updater volume names, plus the
  compose mode default, production `AS_OF` absence, read-only mounts, loopback
  bind, operational updater default, fixture-mode demo command, absence of a
  baked PhishTank key and non-root image. It does not build the image.
- [docs/feed-operations.md](../docs/feed-operations.md) — updater commands,
  permissions, cadence, state ownership and failure semantics.

## Build

From the repository root:

```bash
docker build -f deploy/Dockerfile -t telegraph-provider:local .
```

Tag release images with immutable identifiers, for example
`telegraph-provider:2026-11-21-app0.1.0-policy<policy-id>`. Do not deploy a
mutable tag that cannot be mapped back to an app revision.

The local review host used for this checkout has **no Docker executable**.
The Dockerfile and Compose files were therefore inspected statically and
resolved with PyYAML; they were not built or executed. The exact unexecuted
commands for a Docker-capable host are:

```bash
# Build once; both stacks use the same image.
docker build -f deploy/Dockerfile -t telegraph-provider:local .

# Resolve and inspect the actual volume names. Expect
# telegraph-provider-state for both production services and
# telegraph-provider-demo-state for both demo services.
docker compose -f deploy/docker-compose.yml config
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.demo.yml config

# Production stack: non-root reader, read-only state, writable updater.
docker compose -f deploy/docker-compose.yml up -d provider
docker compose -f deploy/docker-compose.yml exec provider id -u          # 10001
docker compose -f deploy/docker-compose.yml exec -T provider \
  sh -c 'test ! -w /var/lib/telegraph && echo state-read-only'
docker compose -f deploy/docker-compose.yml --profile updater run --rm \
  --entrypoint sh updater -c 'id -u; test -w /var/lib/telegraph && echo state-writable'

# Restart policy and liveness after restart.
docker compose -f deploy/docker-compose.yml ps
docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' \
  "$(docker compose -f deploy/docker-compose.yml ps -q provider)"         # unless-stopped
docker compose -f deploy/docker-compose.yml restart provider
docker compose -f deploy/docker-compose.yml exec provider \
  python -m deploy.probe --path /healthz
docker compose -f deploy/docker-compose.yml --profile readiness run --rm readiness
```

The static check resolves both Compose files, asserts the production and demo
mode defaults, checks that no forwarded `THREAT_PROVIDER_AS_OF` appears in the
production service, verifies the actual reader/writer volume identities and
confirms the read-only mount and non-root image user. Run it from the
repository root (PyYAML is in the locked environment):

```bash
python -m deploy.check_static
```

The demo stack uses the same image and runtime user. Repeat the `id -u` and
`test -w` checks with both `-f` flags after seeding the demo; expect UID
`10001`, a read-only provider mount and a writable
`telegraph-provider-demo-state` updater mount.

On 22 November 2026 the expanded static check passed on this host. That is a
configuration check, not an image build or container smoke test; the
non-root/read-write, restart and startup commands above remain unexecuted.

## Bootstrap order

Readiness is enabled only after a validated snapshot exists. Do not start the
proxy route first and wait for readiness.

1. **Publish with the updater.** The updater is the only writer and alone
   receives the read-write state mount. The default command is the CERT-only
   operational refresh:

   ```bash
   docker compose -f deploy/docker-compose.yml --profile updater run --rm updater
   ```

   It runs `--mode operational --source cert --allow-network` and publishes
   `synthetic=false`. It makes one bounded request to the configured CERT
   endpoint; confirm the live transport before scheduling it. See
   [docs/feed-operations.md](../docs/feed-operations.md) for cadence,
   permissions, state ownership, partial-failure behavior and verification.

   For an **offline synthetic demo only**, use the demo stack. It has its own
   project name, demo mode, demo volume and fixture-mode updater command. Seed
   it with the same stack that later serves it:

   ```bash
   docker compose -f deploy/docker-compose.yml \
     -f deploy/docker-compose.demo.yml --profile updater run --rm \
     --volume "$PWD/fixtures/feeds/demo:/fixtures:ro" \
     updater
   ```

   This publishes `synthetic=true` into `telegraph-provider-demo-state` and must
   be labelled as such. Do not seed the demo through the base operational
   updater and do not use `-p` to try to separate the two stacks: the explicit
   volume names are global.

   Do not point operational mode at the demo fixture or at a state directory
   whose current generation is synthetic; the updater refuses it. Conversely,
   fixture mode must refuse a state directory whose current generation is
   operational (`synthetic=false`), including when the fixture timestamps are
   newer. The acceptance case is
   `tests/test_deploy.py::test_fixture_sync_refuses_operational_state_with_newer_fixture_timestamps`.

2. **Confirm publication.** The summary prints a snapshot identifier, `mode`,
   `synthetic`, source coverage and counts. Keep that record with the report.
   Never copy raw feed rows, entry keys or submitted URLs into a report.

   CERT-only coverage is honest but incomplete: under the current configuration
   PhishTank is not selected. A previously selected source is carried forward
   with its original check time and appears as
   `last_result: "retained_after_error"` with
   `error_category: "source_not_selected"`. It is never presented as freshly
   checked. Do not describe CERT-only coverage as full two-source coverage.

3. **Start the read-only service:**

   ```bash
   docker compose -f deploy/docker-compose.yml up -d provider
   docker compose -f deploy/docker-compose.yml ps
   ```

   Compose starts the container with `THREAT_PROVIDER_MODE=production` by
   default and its `/healthz` health check. A missing snapshot leaves the
   process live but not ready. For the local synthetic demo only, use the same
   demo stack that performed the seeding:

   ```bash
   docker compose -f deploy/docker-compose.yml \
     -f deploy/docker-compose.demo.yml up -d provider
   docker compose -f deploy/docker-compose.yml \
     -f deploy/docker-compose.demo.yml ps
   ```

   That service reads `telegraph-provider-demo-state`, never the production
   volume. Do not start the demo override after seeding through the base
   updater.

4. **Check liveness, then readiness:**

   ```bash
   docker compose -f deploy/docker-compose.yml exec provider \
     python -m deploy.probe --path /healthz
   docker compose -f deploy/docker-compose.yml --profile readiness run --rm readiness
   ```

   For the demo stack, add both `-f` flags to the same commands. The first
   command checks liveness inside the container. The second is a one-shot
   container that calls `/readyz` over the compose network and exits 0 only for
   HTTP 200 with `"status":"ready"`. You can also run the probe directly inside
   the provider:

   ```bash
   docker compose -f deploy/docker-compose.yml exec provider \
     python -m deploy.probe --path /readyz
   ```

   `/readyz` must return HTTP 200 with `"status":"ready"` before the reverse
   proxy route is enabled. A 503 with reason codes such as `no_store`,
   `no_generation`, `no_policy`, `no_usable_required_source`,
   `required_evidence_future`, `misconfigured_pinned_clock` or
   `synthetic_evidence_forbidden` means stop and fix configuration. A degraded
   source can still be ready; record the reason codes.

5. **Enable TLS termination at the reverse proxy.** Keep the provider port on
   loopback. Do not publish the container port directly.

6. **Schedule the updater separately.** The updater must not run inside the
   service container and must remain the only state writer. One updater
   process at a time; serialize refreshes.

## Operational updater and the optional PhishTank path

The base compose file intentionally defaults to CERT-only:

```bash
docker compose -f deploy/docker-compose.yml --profile updater run --rm updater
```

This is the supported operational configuration while CERT recurring transport
remains unverified and PhishTank permission is absent. Capture the JSON summary,
`snapshot_id`, source counts, `coverage: "cert-only"` and check times. A
CERT-only generation does not replace PhishTank evidence; when a previously
selected PhishTank source is not refreshed, its retained record ages out under
the three-hour stale limit and is reported as `source_not_selected`.

PhishTank is contacted only after the operator confirms permitted recurring
access. Add the opt-in flags and mount a mode-`0600` key file read-only; never
put the key in this YAML, the image, a command-line literal or a report:

```bash
docker compose -f deploy/docker-compose.yml --profile updater run --rm \
  --volume /etc/telegraph/phishtank.key:/run/secrets/phishtank.key:ro \
  updater --mode operational --state-dir /var/lib/telegraph \
  --source cert --source phishtank --allow-network --allow-phishtank \
  --phishtank-key-file /run/secrets/phishtank.key
```

For a service manager, `TELEGRAPH_PHISHTANK_KEY` is an alternative environment
slot. Do not commit its value, print it in a report or pass it as a shell
argument. The command refuses PhishTank without `--allow-phishtank` plus a key
or an explicit permission statement. See
[docs/feed-operations.md](../docs/feed-operations.md) for the full contract.

Keep operational state on the production volume and synthetic demo state on the
demo volume. Operational mode refuses a state directory whose current
generation is synthetic. The fixture publisher refuses a state directory whose
current generation is operational, and that refusal does not change the
pointer. The request service is read-only in both cases.

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `THREAT_PROVIDER_MODE` | service | `production` (default), `demo` or `replay`. Production rejects a pinned clock and synthetic evidence with HTTP 503 and sanitized reason codes. `demo` and `replay` require both a pinned clock and a synthetic generation. |
| `THREAT_PROVIDER_STATE_DIR` | service and updater | Directory containing the published snapshot, generation metadata and `current.json` pointer. The image sets `/var/lib/telegraph`; production compose mounts `telegraph-provider-state` and the demo compose stack mounts `telegraph-provider-demo-state` there. The application itself has no default. |
| `THREAT_PROVIDER_AS_OF` | service, demo/replay only | Pins the decision clock for local synthetic review. **Never set it for a production snapshot.** Demo and replay refuse to start ready without it; production refuses to serve with it. |
| `TELEGRAPH_PHISHTANK_KEY` | updater, optional | Alternative to `--phishtank-key-file` for a service manager after permission is confirmed. Never commit or log the value. |
| `PROVIDER_IMAGE_TAG` | compose | Immutable image tag to run (`local` by default). |
| `PROVIDER_PORT` | compose | Loopback host port for the proxy (`8000` by default). |

Production is the default mode. Do not forward an empty `THREAT_PROVIDER_AS_OF`
into production: absence and pinned time are distinct configuration states.

### Local synthetic demo stack

`docker-compose.demo.yml` selects the separate `telegraph-provider-demo`
project, `THREAT_PROVIDER_MODE=demo`, the documented fixture clock and the
explicit `telegraph-provider-demo-state` volume for both the reader and the
updater. It also replaces the updater command with `--mode fixture` pointing at
`/fixtures`. It is a local-review artifact only.

Seed first, using the same stack and volume that will serve the demo:

```bash
docker compose -f deploy/docker-compose.yml \
  -f deploy/docker-compose.demo.yml --profile updater run --rm \
  --volume "$PWD/fixtures/feeds/demo:/fixtures:ro" \
  updater
```

Then start the read-only provider from the demo stack:

```bash
docker compose -f deploy/docker-compose.yml \
  -f deploy/docker-compose.demo.yml up -d provider
docker compose -f deploy/docker-compose.yml \
  -f deploy/docker-compose.demo.yml exec provider \
  python -m deploy.probe --path /readyz
```

An empty `telegraph-provider-demo-state` volume accepts this fixture publish. A
repeated normal demo refresh is also supported. The fixture publisher refuses
an operational pointer (a state directory whose current generation has
`synthetic=false`), including when the fixture timestamps are newer, with a
stable `operational_state_rejected` error and no pointer or readiness change.
The operational updater already refuses synthetic state with
`synthetic_state_rejected`. This matters even on a single host because the
explicit volume names are global; a Compose project prefix or `-p` flag does
not isolate them.

Label every report from this path as **synthetic**. Never point production mode
at the demo fixture, never seed through the base operational updater, and never
leave the demo override in an operational compose invocation. The operational
path is implemented as CERT-only by default; live CERT transport and PhishTank
permission remain unverified. See
[docs/feed-operations.md](../docs/feed-operations.md) for the command-level
refresh contract and mode boundaries.

## TLS termination example

Use reserved documentation names only. These examples are not run.

**Caddy** on the same host:

```caddyfile
provider.example.invalid {
    reverse_proxy 127.0.0.1:8000

    # Match the application ingress limit (8 KiB) or use a smaller value.
    request_body {
        max_size 8KB
    }

    # Request paths and headers are caller-controlled. Disable access logs or
    # redact them before production; never log request bodies.
    log {
        output discard
    }
}
```

**Nginx**:

```nginx
server {
    listen 443 ssl http2;
    server_name provider.example.invalid;

    ssl_certificate     /etc/ssl/certs/provider.example.invalid.pem;
    ssl_certificate_key /etc/ssl/private/provider.example.invalid.key;

    # Do not record request bodies or query strings.
    access_log off;
    # Match the application ingress limit (8 KiB) or use a smaller value.
    client_max_body_size 8k;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 10s;
    }
}
```

The application does not need to visit a submitted URL. Give the service no
outbound target-host access, and give the updater only the configured feed
endpoints.

### Request-body limit

The application enforces `MAX_REQUEST_BODY_BYTES = 8 * 1024` before JSON
decoding, including a chunked body without `Content-Length`. It returns a
sanitized 413 for an oversize body and a sanitized 400 for an invalid
`Content-Length`. Configure the reverse proxy at **8 KiB or smaller** so the
proxy and application reject the same class of input. The per-URL 4 KiB parser
limit is a separate, smaller check applied after body decoding. If the
application limit changes, change both proxy examples and the load-driver
expectations together.

## Retention, versioning and rollback

Record three identifiers for every release:

1. the immutable image tag (app revision and policy id),
2. the `/readyz` `policy_id`,
3. the `/readyz` `snapshot_id` and the generation filename/checksum.

Keep previous tags, previous policy artifacts and at least one previous
known-good generation. `tools.sync_feeds --keep-generations` defaults to five;
do not delete a generation that a running service may still have pinned.

Before an update:

- copy `current.json` and the referenced generation database to protected
  storage outside the service mount, and record its checksum;
- record the current `/readyz` identifiers;
- keep the previous image tag pulled locally.

Rollback:

1. Stop the service (or remove it from the proxy upstream) before changing the
   pointer.
2. If the new **app or policy** is bad, start the previous immutable image tag.
3. If the new **snapshot** is bad, restore the previous `current.json` pointer
   and the generation file it references. Restore them atomically; never edit
   a live database in place.
4. Start the service and require `/healthz` 200 and `/readyz` 200 with the
   previous `snapshot_id` and `policy_id`.
5. Re-enable the proxy route only after both probes pass, then run the local
   load smoke command from the project README.

An updater failure leaves the last good generation in place; the service
should continue serving it until its source freshness boundary. At expiry the
decision must become inconclusive rather than silently favorable. Check
`/readyz` reason codes and the load report's review/error counts.

## Local load check after deployment

```bash
python -m tools.load_test --base-url http://127.0.0.1:8000 \
  --concurrency 50 --seconds 600 --report .local/load-report.json
```

Use `--server-pid <pid>` for sampled server RSS. Pass the actual serving
process ID. On Windows a `.venv\Scripts\python.exe` launcher can spawn the
real interpreter as a child, so pass the child listener PID (for example from
`Get-NetTCPConnection -LocalPort 8000`); otherwise the report measures the
small launcher. Inside a container, pass a PID visible in the driver's PID
namespace or run the sample from that namespace. Without a PID the report sets
the server RSS to `null` with a reason and still records the driver's RSS. A
loopback base is required unless `--allow-remote` is passed; that flag only
permits the run and does not authorize an external load test.

## Explicitly excluded

- No public hostname, certificate, DNS record, wallet key or secret is
  included.
- No paid service, feed registration or miner registration is configured.
- No automatic public exposure, port forwarding or proxy activation is
  performed.
- No external deployment or load result is claimed by this artifact.

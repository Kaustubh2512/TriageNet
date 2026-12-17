# Deployment

> **Use only on PCAPs you own or have permission to analyze.**
>
> Uploaded captures are parsed as data. Do not place real malware samples in the
> repository, image or build context.

TriageNet ships as one stateless Python service. The API, dashboard and report
views are served by Uvicorn; analysis is bounded in-process; reports live only
in memory and expire.

## Artifacts

| File | Purpose |
| ---- | ------- |
| [`Dockerfile`](../Dockerfile) | Multi-stage build; non-root runtime; honours `PORT` |
| [`.dockerignore`](../.dockerignore) | Keeps secrets, captures, tests and caches out of builds |
| [`compose.yaml`](../compose.yaml) | Hardened local container run |
| [`render.yaml`](../render.yaml) | Render blueprint for the web service |
| [`ci.yml`](../.github/workflows/ci.yml) | Quality gates, security gates and image build/publish |
| [`deploy.yml`](../.github/workflows/deploy.yml) | Optional Render deploy-hook trigger |

## Local Quick start

Requirements: Docker with BuildKit, or Docker Compose.

```powershell
# Build and run with Compose (read-only root filesystem, tmpfs for uploads)
docker compose up --build

# Or build and run directly
docker build -t triagenet:local .
docker run --rm -p 8000:8000 -e PORT=8000 triagenet:local
```

Check the service:

```powershell
curl http://127.0.0.1:8000/health
```

Open <http://127.0.0.1:8000/>, press **Run demo analysis**, and confirm the
verdict, chart and JSON report link. The image contains the vendored Chart.js
bundle and both Jinja templates, so the dashboard works with no internet
access.

## Environment variables

Secrets are never baked into the image. Copy `.env.example` as a local starting
point, or inject values through Compose/Render.

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `PORT` | `8000` | Platform-provided bind port; Render sets this automatically |
| `ABUSEIPDB_KEY` | unset | AbuseIPDB v2 key; enrichment is skipped when absent |
| `VT_KEY` | unset | VirusTotal v3 key; enrichment is skipped when absent |
| `TRIAGENET_ENRICHMENT_ENABLED` | `true` | Set `false` for air-gapped/offline deployments |
| `TRIAGENET_CORS_ORIGINS` | `[]` | JSON array of exact origins; wildcards are rejected |
| `TRIAGENET_MAX_UPLOAD_MB` | `25` | Hard ceiling; cannot be raised past 25 |
| `TRIAGENET_MAX_PACKETS` | `200000` | Hard ceiling; cannot be raised past 200,000 |
| `TRIAGENET_ANALYSIS_TIMEOUT_S` | `30` | Hard deadline; cannot be raised past 30 |
| `TRIAGENET_REPORT_TTL_S` | `300` | Report lifetime; minimum 30 seconds |
| `TRIAGENET_REPORT_STORE_MAX_ENTRIES` | `50` | Oldest reports are evicted first |
| `TRIAGENET_API_UPLOADS_PER_MINUTE` | `10` | Per client IP, per process |
| `TRIAGENET_API_REQUESTS_PER_MINUTE` | `120` | Per client IP, per process |

Example with an explicit CORS allow-list:

```powershell
docker run --rm -p 8000:8000 `
  -e TRIAGENET_CORS_ORIGINS='["https://soc.example"]' `
  -e TRIAGENET_ENRICHMENT_ENABLED=false `
  triagenet:local
```

## CI/CD flow

Every push and pull request runs:

1. Ruff lint and format check.
2. mypy type check.
3. pytest with 80% coverage gate.
4. Bandit static security analysis.
5. pip-audit over the exported locked requirements.
6. A Docker image build.

On pushes to the default branch, the image is also logged in to GHCR and
published as `ghcr.io/<owner>/triagenet:<branch|sha|latest>`. Pull requests
build but never publish. Cache layers are shared through GitHub Actions cache.

## Deploy to Render

The repository includes a Blueprint, so the setup is:

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the GitHub repository and select the branch to deploy.
3. Render detects `render.yaml` and creates the `triagenet` Docker web service.
4. In the service dashboard, fill `ABUSEIPDB_KEY` and `VT_KEY` if you want
   external enrichment. Leave them empty for offline operation.
5. Confirm `healthCheckPath` is `/health` and wait for the service to be Live.
6. Add `RENDER_DEPLOY_HOOK` as a repository Actions secret to get CI-gated
   deploys from [deploy.yml](../.github/workflows/deploy.yml). Without the
   secret, deploy manually from the Render dashboard; auto-deploy is disabled so
   a failing quality gate cannot reach production.

Render provides TLS and the public hostname. The free plan sleeps when idle, so
the first request after inactivity may be slower. Use a paid plan for an
always-on SOC demo.

To deploy from the published image instead of the Blueprint, change a Render
service to **Docker** runtime and set the image to
`ghcr.io/<owner>/triagenet:latest`. If the package is private, configure a
Render registry credential with read-only access.

## Production checklist

- [ ] Use only captures you own or are authorised to analyze.
- [ ] Set `TRIAGENET_CORS_ORIGINS` to explicit origins; never `*`.
- [ ] Decide whether external enrichment is allowed; set keys or disable it.
- [ ] Confirm private/RFC1918 addresses never leave the network (enforced in code).
- [ ] Keep upload, packet and timeout limits at their defaults or tighten them.
- [ ] Terminate TLS at the platform or a reverse proxy; the container speaks HTTP.
- [ ] Restrict who can reach the dashboard: report metadata can be sensitive.
- [ ] Verify `/health` returns `{"status":"ok",...}` from the public URL.
- [ ] Confirm reports expire and are not written to disk.
- [ ] Pin or review the base image and dependencies on a regular schedule.

## Security model

- **Non-root:** the runtime user is UID 10001 with no login shell.
- **Minimal image:** only production dependencies and package files are copied.
- **Read-only root filesystem:** Compose mounts `tmpfs` at `/tmp` for the
  short-lived uploads and demo captures; all capabilities are dropped.
- **Input validation:** extension, byte ceiling and magic bytes are checked
  before parsing; parsing has packet and time ceilings.
- **Output safety:** Jinja autoescape, `textContent` in JavaScript, strict CSP,
  `nosniff`, frame denial, referrer and permissions policies.
- **Rate limits:** per client IP and per process; front the service with a proxy
  that sets `X-Forwarded-For` only when you trust it.
- **Secrets:** environment variables only, masked by Pydantic `SecretStr`,
  never logged or committed.

## Troubleshooting

| Symptom | Likely cause | Action |
| ------- | ------------ | ------ |
| `400 unsupported file type` | Extension is not `.pcap`/`.pcapng` | Rename the capture or use a supported file |
| `400 PCAP or PCAPNG header` | Renamed non-capture file | Provide a real capture |
| `400 MB upload limit` | File exceeds `TRIAGENET_MAX_UPLOAD_MB` | Split the capture or lower traffic volume |
| `400 Could not analyse capture` | Corrupt or truncated header | Recreate the capture |
| `429 Too Many Requests` | Rate limit reached | Wait a minute or raise the configured limit within bounds |
| `504 analysis exceeded ... safety limit` | Capture too complex for the 30s budget | Reduce packets or split the capture |
| `404 report not found or expired` | TTL passed, eviction occurred, or wrong ID | Upload again and follow the fresh link |
| Dashboard chart does not load | Static path blocked by a proxy | Allow `/static/chart.umd.min.js` |

## Retention, scaling and rollback

There is no database. Reports expire after the TTL and are evicted when the
store is full; temporary captures are deleted immediately after analysis. A
report ID belongs to the process that created it, so keep a **single replica**
unless you add sticky routing. If you need multiple replicas, introduce a
short-lived shared store and centralized rate limits deliberately.

Rollback is a redeploy of the previous commit or image tag. Because there is no
persistent state, no data migration is required. The previous GHCR SHA tag
stays available for that purpose.

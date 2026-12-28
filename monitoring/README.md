# Capstone Observability Stack

Local observability stack for the Capstone To-Do application using Prometheus, Node Exporter, Loki, Grafana Alloy, and Grafana. Alloy replaces Promtail (EOL).

> **Note:** Previously referenced remediation scripts (`../../monitoring-remediation/rollout-20261222/`) are not present in this workspace. Always verify container vulnerability scans (including Grafana VEX expiry `2026-12-29T06:42:59Z`) before deploying image digests from `images.reviewed.env` or `.env.example`.

## Files and Coverage

- `compose.observability.yaml`: Defines `prometheus`, `node-exporter`, `loki`, `alloy`, and `grafana`.
- `../compose.metrics.overlay.yaml`: Compose overlay for `compose.dev.yaml` to run a backend image that exposes `/metrics` (`METRICS_BACKEND_IMAGE_ID`).
- `prometheus/prometheus.yml`: Scrapes Prometheus self-metrics, `node-exporter:9100`, and `backend:5000/metrics`.
- `loki/config.yml`: Local filesystem TSDB (`v13` schema), deletion retention disabled.
- `alloy/config.alloy`: Discovers `capstone-dev` / `capstone-prod` containers via `/var/run/docker.sock` and labels logs by `environment` and `service`. Does not collect Kubernetes pod logs yet.
- `grafana/provisioning/` & `grafana/dashboards/`: Auto-provisions Prometheus/Loki datasources and two dashboards:
  - **Capstone Infrastructure** (`infrastructure.json`): Host availability, CPU, memory, and Docker VM disk throughput (root filesystem capacity is excluded on Docker Desktop).
  - **Capstone Application** (`application.json`): API throughput, 5xx error rate, p95 latency (`http_requests_total`, `http_request_duration_seconds_bucket`), and correlated backend logs.

## Prerequisites

1. **Backend `/metrics` image**:
   - The backend `/metrics` endpoint is implemented in `devops-bootcamp-todolist-backend-api` (`src/metrics.ts`, `src/app.ts`) on branch `codex/d33-semver` (not yet merged to `master`).
   - Build or supply a reviewed backend image containing `/metrics` and set `METRICS_BACKEND_IMAGE_ID` when applying `../compose.metrics.overlay.yaml`.
2. **Environment file**:
   - Copy `monitoring/.env.example` to `monitoring/.env` (gitignored) and verify `DEV_NETWORK_NAME` matches your running DEV network (`docker network ls`).
3. **Grafana admin secret**:
   - Create `devops-capstone-infrastructure/secrets/grafana-admin-password.txt` (gitignored) with a strong password (no trailing newline required, or match `GRAFANA_ADMIN_PASSWORD_FILE` in `monitoring/.env`).
4. **Scanned image digests**:
   - Verify or update the `@sha256:` image digests in `monitoring/.env` using Trivy before rollout.

## Local Setup & Validation

Run from `devops-capstone-infrastructure/`:

```powershell
# 1. Prepare local config and secret (do not commit)
Copy-Item monitoring\.env.example monitoring\.env
# Create secrets\grafana-admin-password.txt with your chosen Grafana admin password

# 2. Validate Compose syntax (DEV + metrics overlay)
$env:METRICS_BACKEND_IMAGE_ID = "<reviewed-backend-image-with-metrics>"
docker compose --env-file release.dev.env -f compose.dev.yaml -f compose.metrics.overlay.yaml config --quiet

# 3. Validate Observability Compose syntax
docker compose --env-file monitoring\.env -f monitoring\compose.observability.yaml config --quiet
```

## Access and Security Scope

- Only Grafana (`127.0.0.1:3002`) and Prometheus (`127.0.0.1:9090`) bind to localhost. Loki, Alloy, and Node Exporter remain on the internal `tools` network.
- Backend `/metrics` is scraped internally over the `dev` network; `nginx/dev/default.conf` does not expose `/metrics` publicly.
- Loki auth is disabled for this private local lab network; do not expose it publicly.
- Alloy mounts `/var/run/docker.sock:ro` (privileged Docker API read capability within the trusted local operator model).
- On Windows, `node-exporter` observes the Docker Desktop Linux VM, not native Windows hardware.

## Retention and Manual Rollback

- Loki deletion retention is disabled (`retention_enabled: false`).
- Prometheus uses upstream default TSDB retention and removes aged blocks automatically.
- To stop only the observability stack without deleting data volumes:

```powershell
docker compose --env-file monitoring\.env -f monitoring\compose.observability.yaml down
```

Do not use `down -v` unless you explicitly intend to wipe `prometheus_data`, `loki_data`, `alloy_data`, and `grafana_data`.

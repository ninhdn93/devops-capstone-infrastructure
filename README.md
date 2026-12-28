# DevOps Capstone — Automated 3-Tier Application Deployment

A hands-on DevOps portfolio project implementing containerized application deployment, security-hardened CI/CD automation, Kubernetes (Kind) orchestration, and centralized observability.

## Project Overview

This project deploys a three-tier To-Do application fronted by an Nginx reverse proxy:

- **Reverse Proxy:** Nginx (Alpine, digest-pinned)
- **Frontend:** Next.js 16 / React 19 / TypeScript (same-origin `/api` routing)
- **Backend:** Node.js 22 / Express / TypeScript / PostgreSQL client + Prometheus `/metrics`
- **Database:** PostgreSQL (Alpine, hardened `su-exec` entrypoint)
- **Containerization:** Docker & Docker Compose (`compose.dev.yaml` + `compose.metrics.overlay.yaml`)
- **CI/CD:** Jenkins LTS + custom inbound agent (`compose.jenkins.yaml`, `jenkins/Jenkinsfile`, Trivy scan binding, GHCR digest verification, and preflight contract gates)
- **Production Orchestration:** Kubernetes with Kind (`kubernetes/`)
- **Observability:** Prometheus, Node Exporter, Loki, Grafana Alloy, and Grafana (`monitoring/`)

## Architecture

```text
Browser (http://127.0.0.1:3001)
   |
   v
Nginx Reverse Proxy (:80)
   |-- "/"               --> Next.js Frontend (:3000, internal)
   |-- "/api/, /health, /ready" --> Express Backend API (:5000, internal)
                                       |
                                       +--> PostgreSQL (:5432, internal)
                                       +--> Prometheus /metrics (scraped internally)
```

## Related Repositories

- [Frontend](https://github.com/ninhdn93/devops-bootcamp-todolist-frontend)
- [Backend API](https://github.com/ninhdn93/devops-bootcamp-todolist-backend-api)

## Local Development Deployment (DEV)

### Prerequisites

- Docker Engine / Docker Desktop
- Docker Compose
- Git

### 1. Configure environment variables

Inside `devops-capstone-infrastructure`:

```powershell
Copy-Item .env.example .env
```

Replace `REPLACE_WITH_SECURE_PASSWORD` in `.env` with a strong, unique password. Never commit `.env` or real credentials.

### 2. Start the pinned DEV stack

```powershell
docker compose --env-file .env --env-file release.dev.env -f compose.dev.yaml up -d
docker compose --env-file .env --env-file release.dev.env -f compose.dev.yaml ps
```

### 3. Access endpoints

- Application (via Nginx): `http://127.0.0.1:3001`
- Nginx Health: `http://127.0.0.1:3001/nginx-health`
- Backend Health / Readiness: `http://127.0.0.1:3001/health`, `http://127.0.0.1:3001/ready`

### 4. Stop the application

```powershell
docker compose --env-file .env --env-file release.dev.env -f compose.dev.yaml down
```

The PostgreSQL named volume (`postgres_dev_data`) is retained.

## CI/CD, Observability, and Kubernetes

- **Jenkins CI**: See [compose.jenkins.yaml](compose.jenkins.yaml), [jenkins/Jenkinsfile](jenkins/Jenkinsfile), and [jenkins/scripts/README.md](jenkins/scripts/README.md).
- **Observability Stack**: See [monitoring/README.md](monitoring/README.md) (Prometheus on `127.0.0.1:9090`, Grafana on `127.0.0.1:3002`, Loki, Alloy, Node Exporter).
- **Kubernetes (Kind)**: See [kubernetes/README.md](kubernetes/README.md) for `capstone-prod` manifests and Kind configuration.

## Project Roadmap

- [x] Local three-tier deployment using Docker Compose & Nginx reverse proxy
- [x] Application API, CRUD verification, and automated tests (Vitest & Node.js test runner)
- [x] Docker image security hardening & immutable GHCR digest pinning
- [x] Jenkins CI pipeline with `npm audit`, Trivy scan binding, and preflight contract gates
- [x] Observability stack (Prometheus, Node Exporter, Loki, Alloy, Grafana)
- [x] Kubernetes (Kind) hardened workload and PostgreSQL templates
- [ ] Production Kind database TLS / final PROD acceptance & live CD automation

## Security Considerations

- Database credentials are injected through environment variables or out-of-band Secrets.
- PostgreSQL, Backend `/metrics`, and internal services are not published directly to the host.
- Local application, Jenkins, Prometheus, and Grafana ports bind strictly to `127.0.0.1`.
- Sensitive configuration files (`.env`, `secrets/`) are excluded from Git.
- Kubernetes example secrets contain placeholders only.

## Acknowledgements

Application source repositories originate from the DevOpsWay bootcamp. This portfolio documents the deployment implementation, security hardening, CI/CD automation, observability, and operational validation.

# Capstone Kubernetes (Kind) Production Templates

Hardened Kubernetes manifests/templates for deploying the Capstone 3-tier To-Do application (`nginx`, `frontend`, `backend`, `postgres`) into namespace `capstone-prod`.

## Files

- `kind-config.yaml`: Local Kind cluster definition (`capstone-prod`).
- `prod/workloads.template.json`: `Namespace`, `ConfigMap` (`nginx-prod`), `Deployment` and `Service` definitions for `backend`, `frontend`, and `nginx` with `readOnlyRootFilesystem`, non-root `securityContext`, `seccompProfile: RuntimeDefault`, and digest placeholders.
- `prod/postgres.template.yaml`: Headless `Service` and `StatefulSet` for PostgreSQL with persistent storage (`1Gi` PVC) and digest placeholder `${POSTGRES_IMAGE_DIGEST_REFERENCE}`.
- `prod/database-secret.example.yaml`: Secret template for `capstone-prod-database` (placeholders only; never commit real credentials).

## Prerequisites

1. Docker Desktop running and `kind` + `kubectl` installed.
2. Reviewed immutable `@sha256:` image references for:
   - `BACKEND_IMAGE_DIGEST_REFERENCE`
   - `FRONTEND_IMAGE_DIGEST_REFERENCE`
   - `NGINX_IMAGE_DIGEST_REFERENCE`
   - `POSTGRES_IMAGE_DIGEST_REFERENCE`
3. Out-of-band creation of `capstone-prod-database` Secret (never commit real passwords).

## Local Validation & Usage

```powershell
# 1. Create Kind cluster (when ready to deploy)
kind create cluster --config kubernetes/kind-config.yaml

# 2. Validate static template manifests (after substituting image digest placeholders)
kubectl apply --dry-run=client -f kubernetes/prod/database-secret.example.yaml
```

To expose `nginx` locally without an Ingress controller, use port-forwarding after pods are ready:

```powershell
kubectl -n capstone-prod port-forward svc/nginx 8080:80
```

# LeafLock Helm Chart

Helm chart for LeafLock. Note titles and content are encrypted in the browser (XChaCha20-Poly1305); the server stores ciphertext.

## What the chart deploys

- Backend and frontend Deployments, with an optional HorizontalPodAutoscaler and PodDisruptionBudget.
- PostgreSQL 19 and Redis 8 as StatefulSets on the official `postgres` and `redis` images, pinned by digest. Point `externalDatabase` / `externalRedis` at your own instead.
- NetworkPolicies, RBAC and restricted security contexts.
- Optional Ingress, ServiceMonitor, PrometheusRule and a backup CronJob.
- Per-environment values in `values-dev.yaml` and `values-prod.yaml`.

## Prerequisites

- Kubernetes cluster 1.24+
- Helm 3.8+
- NGINX Ingress Controller (for ingress)
- Cert-Manager (for TLS certificates)
- Container registry with backend and frontend images

## Architecture

```plaintext
┌─────────────────────────────────────────────────────────────────┐
│                         LEAFLOCK                                │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐        │
│  │   Ingress   │    │  Frontend   │    │   Backend   │        │
│  │  (NGINX)    │───▶│   (React)   │───▶│    (Go)     │        │
│  └─────────────┘    └─────────────┘    └─────────────┘        │
│                             │                   │              │
│                             │                   ▼              │
│                             │          ┌─────────────┐        │
│                             │          │ PostgreSQL  │        │
│                             │          │ (official)  │        │
│                             │          └─────────────┘        │
│                             │                   │              │
│                             ▼                   ▼              │
│                    ┌─────────────┐    ┌─────────────┐        │
│                    │    Redis    │    │   Secrets   │        │
│                    │ (official)  │    │   Manager   │        │
│                    └─────────────┘    └─────────────┘        │
└─────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Create Namespace

```bash
kubectl create namespace leaflock
```

### 2. Install the Chart

#### Development Installation

```bash
helm install leaflock ./helm/leaflock \
  --namespace leaflock \
  --values ./helm/leaflock/values-dev.yaml
```

`values-dev.yaml` generates `AUTH_SECRET` on first install and keeps it on upgrade.

#### Production Installation

```bash
# Create production secrets first. AUTH_SECRET is required (>= 32 characters).
kubectl create secret generic leaflock-auth \
  --from-literal=auth-secret="$(openssl rand -base64 48)" \
  --namespace leaflock

kubectl create secret generic leaflock-postgresql-prod \
  --from-literal=password="$(openssl rand -base64 32)" \
  --namespace leaflock

kubectl create secret generic leaflock-redis-prod \
  --from-literal=redis-password="$(openssl rand -base64 32)" \
  --namespace leaflock

# Install with production values
helm install leaflock ./helm/leaflock \
  --namespace leaflock \
  --values ./helm/leaflock/values-prod.yaml \
  --set secrets.existingSecret=leaflock-auth \
  --set ingress.hosts[0].host="leaflock.yourdomain.com" \
  --set config.backend.corsOrigins="https://leaflock.yourdomain.com"
```

### 4. Verify Installation

```bash
# Check deployment status
kubectl get pods -n leaflock

# Run tests
helm test leaflock -n leaflock

# Check ingress
kubectl get ingress -n leaflock
```

## Configuration

### Environment-Specific Values

The chart includes pre-configured values files for different environments:

- `values.yaml` - Base configuration
- `values-dev.yaml` - Development overrides (minimal resources, no TLS)
- `values-prod.yaml` - Production overrides (high availability, security hardening)

### Key Configuration Areas

#### Application Images

```yaml
backend:
  image:
    repository: your-registry/leaflock/backend
    tag: "1.0.0"

frontend:
  image:
    repository: your-registry/leaflock/frontend  
    tag: "1.0.0"
```

#### Secrets

The backend reads one secret, `AUTH_SECRET`. It signs sessions and derives the
keys for MFA secrets and share links, so it must not change after the first
install. With `APP_ENV=production` the backend exits if it is shorter than
32 characters. Sources, in order of precedence:

```yaml
secrets:
  existingSecret: ""              # 1. existing Secret (recommended for production)
  existingSecretKey: "auth-secret"
  authSecret: ""                  # 2. plain-text value, stored in <release>-leaflock-secret
  autoGenerate: true              # 3. random 64 characters, kept across upgrades
```

`values-prod.yaml` sets `autoGenerate: false`, so rendering fails until
`secrets.existingSecret` is set. A generated Secret carries
`helm.sh/resource-policy: keep` and survives `helm uninstall`.

#### Backend Settings

`config.backend` is rendered into the ConfigMap and loaded with `envFrom`
(`backend/config/config.go`):

| Value | Env var | Default |
| ----- | ------- | ------- |
| `appEnv` | `APP_ENV` | `production` |
| `corsOrigins` | `CORS_ORIGINS` | `https://leaflock.app` |
| `frontendUrl` | `FRONTEND_URL` | `https://leaflock.app` |
| `enableRegistration` | `ENABLE_REGISTRATION` | `true` |
| `trustedProxies` | `TRUSTED_PROXIES` | private ranges (`10.0.0.0/8,...`) |
| `clientIpHeader` | `CLIENT_IP_HEADER` | `""` |
| `trustProxyHeaders` | `TRUST_PROXY_HEADERS` | `false` |
| `enableMetrics` | `ENABLE_METRICS` | `true` |
| `logLevel` | `LOG_LEVEL` | `info` |

`config.smtp.*` maps to `SMTP_*`; the password comes from `config.smtp.existingSecret`.
Database and Redis settings come from the bundled `postgresql` and `redis`
(`POSTGRESQL_*`, `REDIS_URL`, `REDIS_PASSWORD`), or from `externalDatabase` /
`externalRedis` when they are disabled.

#### Frontend

The frontend image runs Caddy (`frontend/Caddyfile`). The chart sets `PORT`
from `frontend.containerPort` (default `8080`) and `BACKEND_INTERNAL_URL` to the
backend service, so `/api/*` is proxied in-cluster. Override the upstream with
`frontend.backendInternalUrl`.

#### Security Configuration

```yaml

# RBAC and security contexts are enabled by default
rbac:
  create: true

networkPolicy:
  enabled: true  # Restrict network traffic between pods
```

#### Database Configuration

```yaml
postgresql:
  enabled: true
  auth:
    database: "notes"
    username: "notes"
    # Use existing secret in production
    existingSecret: "leaflock-postgresql-prod"
  persistence:
    size: 20Gi
    storageClass: "fast-ssd"  # Production recommendation
  # Appended to postgresql.conf
  configuration: |
    max_connections = 100
```

`postgresql.image.tag` and `redis.image.tag` carry a digest
(`19-alpine@sha256:...`), and Renovate updates them. Keep the PostgreSQL major
version in step with `docker-compose.yml`: a new major needs a dump and restore.
Without `auth.existingSecret` the chart generates the passwords and keeps them
on upgrade. With `tls.enabled` and no `tls.existingSecret` it generates a
self-signed certificate (the backend uses `sslmode=require`, which encrypts
but does not verify).

#### Redis Configuration

```yaml
redis:
  enabled: true
  auth:
    enabled: true
    # Use existing secret in production
    existingSecret: "leaflock-redis-prod"
  persistence:
    size: 8Gi
  # Renamed to "" in redis.conf
  disableCommands: [FLUSHDB, FLUSHALL]
```

#### Ingress and TLS

```yaml
ingress:
  enabled: true
  className: "nginx"
  annotations:
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
  hosts:
    - host: leaflock.example.com
      paths:
        - path: /
          pathType: Prefix
          service:
            name: frontend
        - path: /api
          pathType: Prefix
          service:
            name: backend
  tls:
    - secretName: leaflock-tls
      hosts:
        - leaflock.example.com
```

### Production Scaling

```yaml
backend:
  replicaCount: 3
  autoscaling:
    enabled: true
    minReplicas: 3
    maxReplicas: 20
    targetCPUUtilizationPercentage: 60
  
  resources:
    requests:
      cpu: 200m
      memory: 512Mi
    limits:
      cpu: 1000m
      memory: 1Gi

frontend:
  replicaCount: 3
  autoscaling:
    enabled: true
    minReplicas: 3
    maxReplicas: 10
```

## Security

### Secrets

Keep `AUTH_SECRET` and the database and SMTP passwords out of values files. Create a Kubernetes Secret yourself, or with a tool that writes one (External Secrets, Sealed Secrets), and set `secrets.existingSecret`. `secrets.existingSecretKey` names the key that holds `AUTH_SECRET` (default `auth-secret`). Changing `AUTH_SECRET` signs everyone out and makes share links and templates unreadable.

### Network

With `networkPolicy.enabled`:

- **Frontend**: Can only communicate with backend
- **Backend**: Can only access database and cache
- **Database/Cache**: Only accept connections from backend

### Pods

All pods run as a non-root user with a read-only root filesystem and all capabilities dropped.

### TLS

- Ingress terminates TLS
- PostgreSQL uses TLS when `postgresql.tls.enabled` is true (set in `values-prod.yaml`); the backend then connects with `sslmode=require`

## Monitoring and Observability

### Prometheus Integration

With `config.backend.enableMetrics` (default `true`), the backend serves `/metrics` on `backend.metricsPort` (9090). The chart adds a `metrics` port to the backend Pod and Service, and a NetworkPolicy rule that lets the namespaces in `networkPolicy.ingress.metricsFrom` (default `monitoring`) reach it. The ingress routes only the `http` port. If Prometheus runs in another namespace, change `metricsFrom`.

The ServiceMonitor and PrometheusRule render only when the `monitoring.coreos.com/v1` CRDs exist. The default rules are `LeafLockBackendDown` and `LeafLockHighErrorRate` (over 10% of requests returning 5xx). `up{job="leaflock-backend"}` assumes the release is named `leaflock`; the job label is the backend Service's name. The backend has no backup metrics; alert on the backup CronJob's Jobs with kube-state-metrics.

```yaml
monitoring:
  enabled: true
  serviceMonitor:
    enabled: true
    namespace: monitoring
  
  prometheusRule:
    enabled: true
    rules:
      - alert: LeafLockBackendDown
        expr: up{job="leaflock-backend"} == 0
```

### Health Checks

| Probe | Backend | Frontend (Caddy) |
| ----- | ------- | ---------------- |
| Startup | `/api/v1/health/live` | - |
| Liveness | `/api/v1/health/live` | `/health` |
| Readiness | `/api/v1/health/ready` | `/health` |

`helm test` checks both backend endpoints, `GET /` on the frontend, and
`/api/v1/health/live` through the frontend proxy.

### Logging

Structured logging is enabled by default:

```bash
# View backend logs
kubectl logs -l app.kubernetes.io/component=backend -n leaflock

# View frontend logs  
kubectl logs -l app.kubernetes.io/component=frontend -n leaflock
```

## Troubleshooting

### Common Issues

#### 1. Backend Won't Start
```bash
# Check database connectivity
kubectl exec -it leaflock-postgresql-0 -n leaflock -- pg_isready
kubectl logs statefulset/leaflock-postgresql -n leaflock
```

#### 2. Frontend 502 Errors
```bash
# Check backend health
kubectl port-forward svc/leaflock-backend 8080:8080 -n leaflock
curl http://localhost:8080/api/v1/health/ready
```

#### 3. TLS Certificate Issues
```bash
# Check cert-manager status
kubectl get certificaterequests -n leaflock
kubectl describe certificate leaflock-tls -n leaflock
```

### Debug Mode

Enable debug logging:

```yaml
config:
  backend:
    logLevel: debug  # debug | info | warn | error | fatal (default info)

postgresql:
  configuration: |
    log_statement = 'all'
```

## Upgrade Guide

### Minor Version Upgrades

```bash
helm upgrade leaflock ./helm/leaflock \
  --namespace leaflock \
  --values ./helm/leaflock/values-prod.yaml
```

### Major Version Upgrades

1. **Backup Data**
   ```bash
   kubectl exec -it leaflock-postgresql-0 -n leaflock -- \
     pg_dump -U notes notes > backup.sql
   ```

2. **Test in Staging**
   ```bash
   helm install leaflock-staging ./helm/leaflock \
     --namespace leaflock-staging
   ```

3. **Rolling Update**
   ```bash
   helm upgrade leaflock ./helm/leaflock \
     --namespace leaflock \
     --values ./helm/leaflock/values-prod.yaml
   ```

## Development

### Local Development

```bash
# Install development version
helm install leaflock ./helm/leaflock \
  --namespace leaflock-dev \
  --values ./helm/leaflock/values-dev.yaml \
  --create-namespace

# Port forward for local access
kubectl port-forward svc/leaflock-frontend 3000:80 -n leaflock-dev
kubectl port-forward svc/leaflock-backend 8080:8080 -n leaflock-dev
```

### Template Testing

```bash
# Render templates
helm template leaflock ./helm/leaflock \
  --values ./helm/leaflock/values-dev.yaml \
  --debug

# Validate manifests
helm template leaflock ./helm/leaflock | kubectl apply --dry-run=client -f -
```

## Contributing

See `AGENTS.md` in the repository root. For chart changes: bump the version in `Chart.yaml`, run `helm lint` and `helm template`, and install on a throwaway kind cluster.

## Support

For issues and questions:

- **Issues**: Open GitHub issue with debug output
- **Security**: Email <security@leaflock.app> for vulnerabilities

## License

This Helm chart is licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE file for details.

# INDPNS Cloud — Control Plane Starter

INDPNS Cloud is the evolution of the original INDPNS Auth application into a modular cloud-management console. It preserves the existing account, OAuth 2.0 and OpenID Connect foundation and adds an authenticated Cloud console with project management and a first resource-request registry.

**Target URL:** `https://cloud.indpns.com`  
**UI direction:** light, Google Cloud Console-inspired (original INDPNS branding; not a copy of Google assets or source code).

## Important product status

This archive is a **Cloud control-plane foundation / MVP**, not a production-ready global infrastructure provider. The dashboard, account integration, project CRUD, resource request records and project API are implemented. Compute instances, Kubernetes clusters, managed databases, object storage, DNS, CDN, live metrics, automated billing and multi-region execution are not provisioned by this code yet. They require infrastructure providers, credentials, queues/workers, quotas, billing integrations, monitoring and operational procedures. The UI marks these service areas as not yet connected to avoid implying that real infrastructure is available.

## Included

- Existing INDPNS Auth: accounts, sessions, 2FA, OAuth/OIDC, provider integrations, consent, API keys and admin tools.
- `/cloud/`: authenticated Cloud Console.
- `/cloud/projects`: create and list projects.
- `/cloud/projects/<project-id>`: project details and resource request registry.
- `/cloud/api/v1/projects`: authenticated JSON API (GET/POST; POST requires the Cloud CSRF token header).
- `/cloud/api/v1/health`: control-plane health endpoint.
- SQLAlchemy tables: `cloud_projects`, `cloud_resources`.
- Google Cloud-inspired light UI, responsive navigation, tables, forms, metrics and status labels.
- `.env.example`, Docker Compose, deployment notes and provider integration roadmap.

## Local setup (Docker Compose)

1. Install Docker Engine and Docker Compose v2.
2. Copy `.env.example` to `.env`.
3. Replace `SECRET_KEY`, `INTERNAL_API_TOKEN`, `FERNET_KEY`, database password and admin email with your own values. Generate secrets; do not reuse examples.
4. For local Docker Compose, configure `DATABASE_URL` to point to the `db` service and set the matching PostgreSQL credentials. The compose file supplies its own database URL to the app.
5. Run:

   ```bash
   docker compose up --build
   ```

6. Open `http://localhost:5000`, create an account, sign in, then open `/cloud/`.

The Compose file includes PostgreSQL and Redis for local development. Do not expose database or Redis ports publicly in production.

## Render / production deployment

- Deploy the Docker service from this repository.
- Set the custom domain `cloud.indpns.com` on the new Render service and configure the DNS record Render provides.
- Configure a managed PostgreSQL database and Redis/Valkey instance; use their private connection URLs where available.
- Set all required secrets as Render environment variables. Never upload `.env`.
- Set `BASE_URL=https://cloud.indpns.com` and `ISSUER=https://cloud.indpns.com` **only when this service is intended to become the canonical OAuth/OIDC issuer**. Changing the issuer from a previous production hostname can invalidate relying-party configuration and existing tokens; plan the migration and update every OAuth client first.
- Configure `SECRET_KEY`, `INTERNAL_API_TOKEN`, `FERNET_KEY`, `DATABASE_URL`, `REDIS_URL`, `RATELIMIT_STORAGE_URL`, `ADMIN_EMAILS`, email delivery and provider OAuth credentials.
- Verify `/internal/health`, `/.well-known/openid-configuration`, `/cloud/api/v1/health`, signup/signin, 2FA and OAuth callbacks.
- Run database backups and test restore before migrating production users.

Do not point `indpns.com` at this service merely to deploy the Cloud console. Keep the corporate root domain separate and use `cloud.indpns.com` for this application.

## Database notes

Cloud models are registered in `models_init.py` and `models.py`; the existing startup schema discovery should create their tables when the database is reachable. For production, use reviewed Alembic/Flask-Migrate migrations rather than relying indefinitely on startup table creation. Back up the database before the first deployment.

## Provider integration architecture

Provisioning is intentionally not faked. The next implementation stage should add a provider adapter interface and background job queue. Each adapter should implement create, read, update, delete, health and usage operations, with idempotency keys, audit events, per-tenant quotas, encrypted credentials and compensation/rollback. Candidate integrations include Render, AWS, Hetzner, DigitalOcean or other providers selected by INDPNS. Kubernetes requires a real cluster and secure credential management. Billing must meter actual provider usage before charging customers.

## Security checklist before public launch

- Review the inherited authentication code and all OAuth redirect allowlists.
- Enforce CSRF protection on every state-changing form and API endpoint; the new Cloud forms use a session-bound CSRF token, but the legacy Auth forms still require a separate full review.
- Add organization membership and role-based authorization before team sharing.
- Add strict rate limits, audit events and ownership checks to every new API.
- Encrypt provider secrets at rest and never return them to browsers.
- Configure secure cookies, HTTPS, HSTS and trusted proxy behavior for the actual hosting platform.
- Add tests, dependency scanning, SAST, backups, restore drills and incident response.
- Perform an independent security assessment before handling customer workloads or payment data.

## Project structure additions

```text
cloud/
  routes.py              # authenticated console and project API
models_cloud.py          # CloudProject and CloudResource SQLAlchemy models
templates/cloud/         # Cloud Console pages
static/css/cloud-console.css
static/js/cloud-console.js
docs/                    # architecture and release checklist
```

## API quick reference

- `GET /cloud/api/v1/health` — public control-plane status (does not assert provider availability).
- `GET /cloud/api/v1/projects` — list projects for the signed-in account.
- `POST /cloud/api/v1/projects` — create project; JSON `{ "name": "My app", "region": "us-east" }`, authenticated session and `X-CSRF-Token` required. Obtain token from the signed-in Cloud page's session cookie and rendered `cloud_csrf` value.

## License and ownership

Review the existing `LICENSE` and ensure it matches the intended INDPNS commercial distribution before offering the platform as a service.

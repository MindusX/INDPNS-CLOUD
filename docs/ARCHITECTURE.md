# INDPNS Cloud architecture (initial control plane)

```text
Browser / CLI / SDK
        |
        v
Flask application (existing INDPNS identity + Cloud console)
        |-- Auth / OAuth 2.0 / OpenID Connect / 2FA
        |-- Cloud API (/cloud/api/v1)
        |-- Projects and resource intent (PostgreSQL)
        |-- Audit and authorization (existing foundation; Cloud org IAM pending)
        |
        +--> Provider adapter registry (scaffold only; none enabled)
                  |
                  +--> Future background provisioning workers
                            |
                            +--> Selected infrastructure providers
```

## Control plane vs data plane

The application in this archive is the control plane: it authenticates users, records projects and stores requested resource intent. It is not a hypervisor, container scheduler, object store or managed database service. The data plane must be supplied by real providers or by INDPNS-operated infrastructure. The provider interface scaffold deliberately has no default implementation, so a request cannot silently create fake infrastructure.

## Tenant boundary

Current project and resource queries are scoped to `session.user_id`. This is a single-user ownership MVP, not organization/team IAM. Before teams are enabled, introduce organizations, membership records, explicit roles, policy checks and tests for cross-tenant access on every endpoint.

## Provisioning lifecycle to implement

`requested -> queued -> provisioning -> running | failed -> deleting -> deleted`

Transitions must be persisted, auditable, idempotent and reconciled with provider state. Workers need retry/backoff, dead-letter handling, cancellation, cleanup and per-tenant quotas. Secrets must live in a secret manager and never be stored in the `config_json` column.

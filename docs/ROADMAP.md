# INDPNS Cloud — implementation roadmap

## Delivered in this archive
- Preserve the Auth/OIDC foundation and register Cloud models with the SQLAlchemy model registry.
- Authenticated Cloud dashboard and responsive light console.
- User-owned projects, region selection, detail pages and resource-request records.
- Session-bound CSRF validation on new HTML mutations and project-creation API.
- Authenticated project listing/creation API and explicit control-plane health response.
- Deployment, configuration and security documentation.

## Required before external beta
1. Review inherited Auth code, resolve known issues, add comprehensive automated tests and security review.
2. Introduce organizations, memberships, role-based IAM and invitations.
3. Implement Alembic migrations for all Cloud tables and a tested backup/restore process.
4. Add provider adapter contract and secrets vault; choose actual infrastructure provider(s).
5. Implement background job queue, provisioning state machine, retries, idempotency and cleanup.
6. Implement real compute/app hosting, image builds, deployment logs and rollback.
7. Implement managed database and object-storage integrations with backups and quotas.
8. Implement networking, DNS, TLS certificate automation and isolation boundaries.
9. Implement monitoring, usage metering, budgets, billing provider and invoice reconciliation.
10. Add organization-level audit logs, abuse controls, incident response, support and legal compliance.
11. Add multi-region failover, disaster recovery and public status page.

## Non-negotiable launch gates
- No customer workload is accepted until isolation, secrets handling, quotas, monitoring, backups and incident response are tested.
- No customer is billed until usage metering is reconciled against provider invoices.
- No UI may display a resource as running unless a provider confirms its real state.

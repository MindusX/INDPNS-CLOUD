# Production deployment checklist — cloud.indpns.com

## Before deployment
- [ ] Confirm the new Render service is separate from the existing `indpns.com` site.
- [ ] Create a PostgreSQL database and Redis/Valkey instance; test private networking.
- [ ] Back up the existing authentication database and test a restore into staging.
- [ ] Review `BASE_URL` and `ISSUER`. Set both to `https://cloud.indpns.com` only after the OAuth/OIDC issuer migration is planned.
- [ ] Configure `SECRET_KEY`, `INTERNAL_API_TOKEN`, `FERNET_KEY`, database and Redis URLs, admin email, mail provider, OAuth provider secrets.
- [ ] Configure Google/GitHub/GitLab/Bitbucket redirect URLs for the new host; review allowed redirect hosts.
- [ ] Configure HTTPS and secure cookies.
- [ ] Run signup, email verification, signin, signout, 2FA, password reset and OAuth/OIDC integration tests.
- [ ] Run Cloud project create/list/detail tests using two users to verify tenant isolation.
- [ ] Verify Cloud form CSRF rejection when token is absent or invalid.
- [ ] Verify backups, restore, database migrations and logs.

## Before inviting external beta users
- [ ] Add organization/team memberships and roles.
- [ ] Add infrastructure provider adapters and background provisioning workers.
- [ ] Enforce quotas and per-tenant resource isolation.
- [ ] Implement real resource health polling and reconciliation.
- [ ] Add audit logging for Cloud project and resource operations.
- [ ] Add metering and billing only after usage reconciliation is correct.
- [ ] Perform independent security review and penetration testing.

## DNS
Create the CNAME/Alias record requested by Render for `cloud.indpns.com`. Do not change the apex `indpns.com` record. Do not publish a second auth hostname unless a later architecture decision requires it.

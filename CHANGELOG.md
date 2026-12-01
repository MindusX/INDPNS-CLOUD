# Changelog

## INDPNS Cloud control-plane foundation — 2026-12-01

- Preserved the original INDPNS Auth/OIDC application and its existing routes.
- Added the authenticated `/cloud/` Google Cloud Console-inspired light interface.
- Added project creation, listing, project details and resource-intent records.
- Added authenticated project API and a public control-plane health endpoint.
- Added session-bound CSRF validation to new Cloud write routes.
- Registered Cloud SQLAlchemy models with existing model initialization and startup table discovery.
- Set default public BASE_URL and OIDC ISSUER to `https://cloud.indpns.com`; explicit environment variables still override these defaults.
- Added provider adapter contract/registry scaffold, deployment docs, security checklist and `.env.example`.
- No live infrastructure provisioning or customer billing is enabled in this version.

---
status: accepted
---

# Live telemetry is owner-only

The owner rejected public live telemetry. The dashboard requires the owner's email login, and the API checks that login again before it returns devices, alerts, rollups, or metrics. A missing login configuration fails closed. Reads can be turned off with one switch (`TELEMETRY_READS_ENABLED=false`). The health check stays public and returns no telemetry. Seed data is not live telemetry.

Source: `STATUS.md` lines 7-11 and 27-29, `README.md` line 13, `docs/security_audit_2026-10-31.md` line 80.

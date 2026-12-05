## Parent

the spec issue (draft, not on GitHub yet)

## What to build

A second deployment serves a dashboard of seed data only. It is not the production deployment. A reader of the tests can see that ingest is off, that no sensor token is required, and that a live row cannot be read. This ticket does not deploy it.

## Acceptance criteria

- [ ] The demo is a separate Worker and a separate D1 database from production (ADR-0004)
- [ ] The demo store is seed data only, and a test fails if a non-seed row is readable
- [ ] Ingest is disabled on the demo, and the demo boots with no sensor token
- [ ] Demo telemetry reads do not require the owner login
- [ ] Production telemetry reads still require the owner login and still fail closed when login settings are missing
- [ ] `GET /api/health` on the demo returns `{"ok":true}` and no devices, alerts, or rollups
- [ ] Tests run in the existing Worker harness. No new test framework
- [ ] ADR-0004 status changes to accepted
- [ ] No secret values are added

## Blocked by

- None (can start immediately)

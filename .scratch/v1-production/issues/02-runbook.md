## Parent

the spec issue (draft, not on GitHub yet)

## What to build

An operator can deploy, roll back, monitor, and follow on-call steps from one runbook. The runbook uses the path-to-production note for targets, setting names, and the health check.

## Acceptance criteria

- [ ] Deploy steps cover the production cloud deploy, the seed-only demo deploy, and the sensor compose script
- [ ] Roll back covers four stops: redeploy the previous cloud version, set `TELEMETRY_READS_ENABLED` false, set `INGEST_ENABLED` false, and stop the sensor compose stack
- [ ] Monitor covers the public health check and the owner-only metrics after login (queue depth, sensor liveness, row counts)
- [ ] On-call steps cover a full disk, a stuck sensor queue, ingest disabled, and a write-budget failure
- [ ] The runbook states there is one operator and no rotation
- [ ] The README links the runbook
- [ ] The runbook contains setting names only, no values and no live telemetry

## Blocked by

- Path to production: deploy target, settings, health check

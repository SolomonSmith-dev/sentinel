## Problem Statement

Sentinel v1.0.0 is the production cut of the home-network monitor. The sensor, the private dashboard, and the cloud store already run. Four gaps still keep this from a finished production release:

- There is no URL that works without cloning. The live dashboard is owner-only, and that stays. A reader cannot open a seed-data view.
- The non-local deploy is the owner's own network. There is no second, customer-like cloud deploy that serves seed data only.
- Deploy, roll back, monitor, and on-call steps are scattered. There is no production runbook.
- The synthetic detection eval is written down, and CI never runs it. There is no SECURITY.md, no CHANGELOG, and no v1.0.0 release.

## Solution

Ship v1.0.0 with the private production system unchanged, plus the missing production surface:

- Live telemetry stays owner-only (ADR-0003). Device identity stays on the LAN (ADR-0001). The dashboard and the API stay one deployment, and the store keeps 60 second rollups for 7 days (ADR-0002).
- A public demo URL serves seed data only, from a second deployment and a second store (ADR-0004). Ingest on that demo is off. No sensor is attached. The production hostname does not change.
- That demo is a real Cloudflare deploy, not a local process. No second paid host. The sensor half of a customer deploy stays the documented compose stack, proved by the existing pcap replay.
- A production runbook covers deploy, roll back, monitor, and on-call for the single operator.
- A path-to-production note names the deploy target, the setting names, and the health check.
- CI runs the synthetic detection eval and fails if the published rates drift without an edit to the published table. The table still says these are not real-LAN detection rates.
- SECURITY.md and CHANGELOG land before the tag. The owner says yes before the v1.0.0 release.

## User Stories

1. As a reader, I want a URL that loads the dashboard on seed data without cloning, so that I can see the product in a minute.
2. As a reader, I want that URL to contain no live telemetry, so that I am not looking at a real home network.
3. As a reader, I want the demo to be a deployed service, not a command I run locally, so that I see a customer-like environment.
4. As a reader, I want the README to point at that URL and at the private-production limit, so that I know which one I am looking at.
5. As a reader, I want a runbook linked from the README, so that I can see how the system is operated.
6. As a reader, I want the runbook to say how to deploy, roll back, monitor, and handle an on-call page, so that I can see the production path.
7. As a reader, I want the detection eval in CI, so that the published rates cannot rot.
8. As a reader, I want the eval table to keep saying the rates are synthetic, so that I am not shown a fake real-world accuracy.
9. As a reader, I want a SECURITY.md, so that I can see how to report a problem.
10. As a reader, I want a CHANGELOG and a v1.0.0 release, so that I can see what shipped.
11. As the owner, I want live telemetry to stay behind my login, so that the public demo cannot show the LAN.
12. As the owner, I want the demo on its own store, so that a demo mistake cannot read production rows.
13. As the owner, I want ingest off on the demo, so that no sensor can push real rollups into the public store.
14. As the owner, I want the demo store to hold seed data only, so that a stray live row never renders there.
15. As the owner, I want the demo to have no sensor token, so that a copied config cannot authenticate a sensor.
16. As the owner, I want reads of live telemetry to fail closed when login settings are missing, so that a bad production deploy does not go public.
17. As the owner, I want one switch to disable telemetry reads, so that I can stop exposure without a code change.
18. As the owner, I want one switch to disable ingest, so that I can stop new rollups without a code change.
19. As the operator, I want the deploy target written down, so that I know where production and the demo run.
20. As the operator, I want every required setting named, with no values in the doc, so that I can configure a host without leaking secrets.
21. As the operator, I want the health check to return ok and no telemetry, so that an uptime probe learns nothing about the LAN.
22. As the operator, I want the health check to work without a login, so that a probe does not need the owner's email.
23. As the operator, I want roll-back steps for the cloud deploy, the read switch, the ingest switch, and the sensor stack, so that I can undo a bad release.
24. As the operator, I want on-call steps for a full disk, a stuck sensor queue, a disabled ingest, and a write-budget failure, so that a night page has a path.
25. As the operator, I want monitoring to include the public health check and the owner-only metrics, so that I can see liveness and the real pipeline.
26. As the operator, I want the sensor deploy to stay push-only, so that the network does not open an inbound port for this system.
27. As the operator, I want no second paid host, so that the customer-like deploy stays on the same free cloud shape.
28. As the maintainer, I want CI to run the synthetic detection eval on every pull request, so that a model change shows up before merge.
29. As the maintainer, I want CI to fail when the published false-positive rate or the scan or flood recall changes and the published table was not updated, so that the README cannot drift.
30. As the maintainer, I want the eval to stay local and free, so that CI does not spend money or need a key.
31. As the maintainer, I want SECURITY.md to tell a reporter not to include live telemetry, so that a report does not leak the LAN.
32. As the maintainer, I want the v1.0.0 tag to wait for the owner's yes, so that nothing is published without that yes.
33. As an agent, I want tickets to use the glossary (sensor, window, rollup, device, device hash, alert, anomaly score, rule, dashboard, live telemetry, seed data, ingest, demo), so that the words match.

## Implementation Decisions

Vocabulary follows the glossary. ADR-0001, ADR-0002, and ADR-0003 are accepted. They describe production as it is. ADR-0004 is proposed and becomes accepted in the change that builds the demo.

**Production, unchanged**
- The cloud target is one Worker and one D1 database on the existing hostname. The dashboard is static assets on that same origin.
- The sensor target is Docker compose on the sensor host: capture, shipper, and Suricata. The sensor pushes out. Nothing inbound is added.
- Rollups are 60 seconds. Windows stay on the sensor at 10 seconds. Rows older than 7 days are pruned.
- Owner login stays on every telemetry read. The health check is not a telemetry read.

**Public demo (ADR-0004)**
- A second Worker and a second D1 database. The demo does not use the production database.
- The demo store is filled with seed data only. A test fails if a non-seed row can be read from it.
- Ingest is disabled. The demo boots with no sensor token.
- Telemetry reads on the demo do not ask for the owner login, because the rows are seed data. The production deployment still requires that login.
- The README links the demo URL and states that the production dashboard is private.

**Path to production**
- Deploy target, setting names, and the health check live in the runbook.
- Cloud setting names: `INGEST_ENABLED`, `TELEMETRY_READS_ENABLED`, `ACCESS_AUD`, `ACCESS_ISSUER`, `ACCESS_EMAIL`, `SENTINEL_TOKEN`.
- Sensor setting names: `SENTINEL_TOKEN`, `SENTINEL_SALT`, `SENTINEL_API`, `SENTINEL_RETRAIN_AT`, `SENTINEL_SENSOR_ID`, `SENTINEL_WINDOWS_DIR`, `SENTINEL_STATE_DIR`, `SENTINEL_EVE`, `SENTINEL_WAN_IP`, `SENTINEL_GEO_DB`, `SENTINEL_OUI_DB`, `SENTINEL_INTERVAL_S`.
- No values are written down. `SENTINEL_TOKEN` and `SENTINEL_SALT` stay secrets.
- Health check: `GET /api/health` returns `{"ok":true}`, does not read the store, and does not require a login.

**Runbook**
- Deploy: cloud migrate and deploy for production, the same shape for the demo, then the sensor script for a sensor host.
- Roll back: redeploy the previous cloud version, or set `TELEMETRY_READS_ENABLED` false, or set `INGEST_ENABLED` false, or stop the sensor compose stack.
- Monitor: public health check, plus owner-only metrics after login (queue depth, sensor liveness, row counts).
- On-call: the single operator follows the written steps. There is no rotation.

**Detection eval**
- CI runs the existing offline trainer on its built-in synthetic set.
- The gate compares benign false-positive rate, scan recall, and flood recall to the table already published in the model notes.
- A drift fails CI unless that table changes in the same change.
- The notes keep the limit: this is not a measured detection rate on real traffic. Real labels do not exist.

**Release**
- SECURITY.md tells a reporter how to write, and tells them not to paste live telemetry.
- CHANGELOG has a 1.0.0 section.
- The tag and GitHub release wait for the owner.

## Testing Decisions

Test external behavior. Do not test private helpers.

- Demo and health behavior go through the existing Worker test harness, the same harness as ingest, privacy, and login tests. A good test requests the demo and asserts seed-only content, ingest disabled, and a health body with no devices and no alerts.
- The detection eval gate is a CI step that runs the trainer and diffs the three rates. It does not add a new test framework.
- The runbook is docs. The check is that the setting names and the health path match the contract, and that the doc contains no secret values.
- Prior art: Worker tests for login failure and ingest disabled, shipper privacy tests, capture pcap replay, and the trainer's printed synthetic table.

## Out of Scope

- Making live telemetry public, or adding a public read mode on the production deployment.
- A second paid host, a VPS, or a second physical sensor.
- An archive past 7 days, phone alerts, and the existing marketing issues.
- Per-device models, payload features, and a real-LAN detection rate. There are no labels.
- Re-seeding device hashes. That spends a large part of a day's write budget and is a separate deploy choice.
- The open pull requests for dependency bumps, action pinning, the pre-push hook, and the agent-notes rewrite. They stay as they are.
- Whole-LAN capture. The sensor sees the interface it is placed on. Switch mirroring is not part of this release.

## Further Notes

Open dependency and CI pull requests stay open. This spec does not close them.

Order if time runs short: (1) runbook and path to production, (2) public demo and its URL, (3) eval gate, (4) SECURITY.md, CHANGELOG, and the release.

## Open questions for the owner

None. The demo shape and the no-paid-host choice are in ADR-0004, from `STATUS.md` lines 8-10 and 30 and the existing sensor path in `README.md` lines 30-31 and 147-155.

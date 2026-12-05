## Parent

the spec issue (draft, not on GitHub yet)

## What to build

An operator can read one note that names where Sentinel runs, which settings it needs, and how to check that it is up. No deploy is performed in this ticket.

## Acceptance criteria

- [ ] The note names the production cloud target: one Worker and one D1 database, dashboard on the same origin
- [ ] The note names the demo cloud target: a second Worker and a second D1 database, seed data only (ADR-0004)
- [ ] The note names the sensor target: Docker compose on the sensor host, push only
- [ ] Cloud setting names are listed and only listed: `INGEST_ENABLED`, `TELEMETRY_READS_ENABLED`, `ACCESS_AUD`, `ACCESS_ISSUER`, `ACCESS_EMAIL`, `SENTINEL_TOKEN`
- [ ] Sensor setting names are listed and only listed: `SENTINEL_TOKEN`, `SENTINEL_SALT`, `SENTINEL_API`, `SENTINEL_RETRAIN_AT`, `SENTINEL_SENSOR_ID`, `SENTINEL_WINDOWS_DIR`, `SENTINEL_STATE_DIR`, `SENTINEL_EVE`, `SENTINEL_WAN_IP`, `SENTINEL_GEO_DB`, `SENTINEL_OUI_DB`, `SENTINEL_INTERVAL_S`
- [ ] No setting values, tokens, or addresses of the LAN appear in the note
- [ ] The health check is `GET /api/health`, returns `{"ok":true}`, does not read the store, and does not require a login

## Blocked by

- None (can start immediately)

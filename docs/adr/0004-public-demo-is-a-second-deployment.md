---
status: proposed
---

# The public demo is a second deployment with seed data only

Live telemetry stays on the production deployment, and only the owner can read it (ADR-0003). A URL that works without cloning still has to exist. That URL is a second deployment with its own store. The store holds seed data only. Ingest is disabled, and no sensor token is set. The production hostname stays owner-only.

A public mode on the production deployment was the alternative. It was rejected because public reads were already rejected, and a shared store could show live rows after one mistake. No second paid host is added. The sensor half of a customer deploy stays the documented compose stack, proved by the existing pcap replay.

Source: `STATUS.md` lines 8-10 and 30. The sensor path is `README.md` lines 147-155 and the capture replay tests named in `README.md` lines 30-31.

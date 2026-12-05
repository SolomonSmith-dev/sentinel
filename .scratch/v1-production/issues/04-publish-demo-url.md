## Parent

the spec issue (draft, not on GitHub yet)

## What to build

The seed-only demo is deployed to a customer-like Cloudflare environment, and a URL loads it without cloning the repo. The owner approves the deploy. Production stays owner-only.

## Acceptance criteria

- [ ] The owner says yes to the deploy
- [ ] The hostname is not the production hostname
- [ ] Settings are set by name through the existing secret flow. Values are not written into the repo or the issue
- [ ] The URL returns the seed-data dashboard in a browser without cloning
- [ ] `GET /api/health` on that URL returns ok and no telemetry
- [ ] The production URL still requires the owner login for telemetry reads
- [ ] The README links the demo URL and says the production dashboard is private

## Blocked by

- Seed-only public demo on a second deployment
- Production runbook: deploy, roll back, monitor, on-call

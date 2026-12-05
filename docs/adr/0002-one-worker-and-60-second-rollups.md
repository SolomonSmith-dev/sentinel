---
status: accepted
---

# One deployment serves the dashboard and the API, and the store keeps 60 second rollups

The dashboard is served by the same deployment as the API, on one origin. A separate static host was the earlier plan. It was rejected so there is one deploy and no cross-origin gap. The sensor still counts traffic in 10 second windows, and it rolls those up to 60 seconds before ingest. The store keeps the rollups, not the windows. Shipping every window would burn the free-tier write budget. The dashboard polls. It does not keep a live stream. Rollups older than 7 days are pruned. An archive past 7 days is a later decision.

Source: `STATUS.md` line 46, `README.md` lines 64-75 and 159-161, `docs/api.md` lines 3-4 and 68.

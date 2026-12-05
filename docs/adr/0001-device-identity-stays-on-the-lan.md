---
status: accepted
---

# Device identity stays on the LAN

The cloud store never holds an IP address or a MAC address. A device is a device hash: `dev-` plus a short salted hash of the hardware address. The salt stays on the sensor host. Remote endpoints become country codes before anything is sent. The sensor refuses a batch that still contains an address, and the cloud store rejects the same batch on its own. Shipping raw addresses would make the dashboard easier to debug, and it was rejected because a leaked store or a stolen laptop must not reveal the LAN.

Source: `README.md` lines 79-84, `docs/api.md` lines 9-10 and line 79.

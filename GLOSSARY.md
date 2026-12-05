# Sentinel

Sentinel watches one home network and shows the owner what is unusual. This glossary names the things on that path. Live telemetry stays private. Seed data is the only traffic a stranger may see.

## Language

### Traffic

**Sensor**:
The program on the home network that watches traffic and pushes summaries out. It does not accept connections in.
_Avoid_: Agent, probe, exporter

**Window**:
One device's traffic counters for 10 seconds. The sensor scores windows. It does not store them in the cloud.
_Avoid_: Packet, flow, capture

**Rollup**:
A 60 second summary of one device's windows. This is the traffic record the cloud keeps.
_Avoid_: Window, sample

**Device**:
A host on the LAN, named only by a device hash.
_Avoid_: MAC, IP, client, user

**Device hash**:
The short salted name of a device. It starts with `dev-`. It is not a hardware address.
_Avoid_: MAC address, hardware address

**Country code**:
The two-letter code for where remote traffic went. The raw address never leaves the sensor.
_Avoid_: IP, destination

### Detections

**Alert**:
A named detection on a device: flood, port scan, new device, geo anomaly, anomaly score, or a Suricata hit.
_Avoid_: Incident, event, log

**Anomaly score**:
A number from 0 to 1 for one window. Higher means more unusual than the recent norm. An alert fires above 0.8.
_Avoid_: Probability, confidence, risk

**Rule**:
A fixed detection with a written threshold, such as a flood or a port scan. It does not learn.
_Avoid_: Model, signature

### Surfaces

**Dashboard**:
The private page where the owner sees devices, alerts, and rollups.
_Avoid_: Console, portal, public site

**Live telemetry**:
Traffic from the real LAN. Only the owner can read it.
_Avoid_: Seed data, demo

**Seed data**:
Labeled synthetic history. It contains no real LAN traffic. A public demo may show only this.
_Avoid_: Live telemetry, production traffic

**Demo**:
A public view of seed data. It is not the dashboard, and it shows no live telemetry.
_Avoid_: Dashboard, production

**Ingest**:
The sensor's authenticated push of rollups, alerts, and devices into the cloud store.
_Avoid_: Upload, webhook

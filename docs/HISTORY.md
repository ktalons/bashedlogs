# History

What changed in 2.1, and why v2 is a rewrite of v1.

## What's new in 2.1

- SSH brute force groups by source IP and destination host, applies UTC
  offsets, and keeps file order when timestamps tie.
- Reports show how SSH events were attributed. `--ssh-named-only` drops
  position-only matches, and `possible-compromise` needs a named SSH producer.
- Wazuh and journald read structured fields. Route 53 takes fractional
  timestamps, pfSense reads its documented port fields, and web logs detect
  IPv6 clients.
- IPv6 IOC extraction, and enrichment results in NDJSON.
- Hardened file name handling, numeric options, and UTF-8 JSON. CI pins its
  actions.

Details in the [CHANGELOG](../CHANGELOG.md).

## From v1 to v2

v1 was a 3,682-line script covering about 30 formats, written fast and never
tested. v2 is a rewrite with real detections, structured output, and CI. The
CTF-oriented v1 analyzers (payments, IoT telemetry, Android logcat, SQLite,
Squid, VSFTPD) were dropped to keep this a SOC triage tool, and still live at
tag [v1.0.0](https://github.com/ktalons/bashedlogs/tree/v1.0.0).

[Back to the documentation index](README.md)

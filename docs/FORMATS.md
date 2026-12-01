# Formats

The eight analyzers, and how detection picks one for a file.

| Format | What it covers |
|---|---|
| `auth_ssh` | sshd and PAM auth: windowed brute force, compromise heuristic, user enumeration |
| `journald` | `journalctl -o short-iso` and `-o json` exports |
| `syslog` | classic syslog: OOM kills, segfaults, panics, sudo failures |
| `web_access` | Apache and NGINX common/combined logs: status mix, scanners, injection probes |
| `wazuh_alerts` | Wazuh `alerts.json`: level histogram, top rules and agents, MITRE ids |
| `dns_route53` | Route 53 public hosted-zone query logs: NXDOMAIN rate, tunneling heuristics |
| `firewall` | iptables and pfSense filterlog: port scans, repeat offenders |
| `generic` | fallback heuristics for anything unrecognized, and it says so |

`--format <name>` skips detection, and `--strict` exits 2 instead of falling
back to `generic`. Detection samples the first 200 lines (256 KiB at most),
so force the format when the records that matter sit deeper in a mixed file.
One analyzer reads each file. A system log that carries a line from sshd can be
read as an SSH log, so run it again with `--format syslog` to get its kernel
and sudo findings.

[Back to the documentation index](README.md)

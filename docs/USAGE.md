# Usage

Recipes, exit codes, and enrichment for the `bashedlogs` command line. `--help` lists every option.

## Recipes

```bash
# JSON for anything downstream
./bashedlogs -o json auth.log | jq '.findings[] | select(.severity=="critical")'

# IOCs, defanged for a ticket
./bashedlogs --iocs --defang -o json alerts.json | jq -r '.iocs.ips[]'

# Read stdin (use -- before a file name that starts with a dash)
journalctl -u sshd -o short-iso | ./bashedlogs -

# Gate cron or CI: exit 3 means a finding at or above the level
./bashedlogs --fail-level high auth.log

# Tune brute force (default: 10 failures in 60s)
./bashedlogs --bf-threshold 5 --bf-window 300 auth.log
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | analyzed, nothing at or above `--fail-level` |
| 1 | usage or runtime error |
| 2 | input unreadable, or `--strict` and detection failed |
| 3 | findings at or above `--fail-level` |

## Enrichment

Off by default. **No network call is made unless you ask for one.** Both
modes enrich IOC IPs, so pair them with `--iocs`.

| Mode | Flag | Cap | Leaves the machine |
|---|---|---|---|
| Offline GeoIP and ASN | `--mmdb-dir DIR` (GeoLite2 + `mmdblookup`) | 25 IPs | nothing |
| Online ASN (Team Cymru) and PTR | `--enrich-online` | 10 IPs | those IPs |

Results land in the JSON `enrichment` object and as NDJSON `enrichment`
records. If neither mode is available the report marks enrichment skipped and
the rest still works. With `--defang`, IPv6 colons become `[:]`.

[Back to the documentation index](README.md)

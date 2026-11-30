# BashedLogs release plan

The 2.2 preview gives SOC pipelines numeric counts and structured rankings.
Extend that opt-in schema through concrete analyst questions. Reserve 3.0.0
for the release that changes the default machine report.

## Verified baseline

| Candidate | Evidence |
| --- | --- |
| v2.1.1 | Released November 30, 2026. All 179 macOS tests passed against each entry point, and the Bash 4.0.44 and BusyBox checks passed for source and bundle. All 90 legacy comparisons matched v2.1.0 apart from the version. The release bundle was built by CI from the tag. SHA-256 `af61acaa2613855154113de221141858f3fc8c6474aea9cf5c26e87efcf7b16f`. |
| v2.2.0-alpha.1 | All 180 macOS tests passed against each entry point. The 90 legacy comparisons covered 30 fixtures in three output modes and matched apart from the version. On November 30, 2026 the maintainer reported that the Docker checks passed with Bash 4.0.44(1)-release and BusyBox awk for source and bundle. The printed 1s and 0s timings cover the dense pretty-output check. Local bundle SHA-256 `f66dc6a10817c72d6b44fa9a87387dbddbd7f0856a7d8a6600cda4e61c004d78`. |
| v2.2.0-alpha.2 | All 186 macOS tests passed against each entry point. All 90 legacy comparisons matched the released v2.1.1 binary apart from the version. The Docker checks passed with Bash 4.0.44(1)-release and BusyBox awk for source and bundle, including the exact HTTP status counts and typed SSH checks. Local bundle SHA-256 `f11e3dde27cae58690ee856385adb7bc2307deafba335f9510dbb700f42403d3`. |

The typed preview answers “Which client made the most requests?” on the web
fixture. The typed JSON report and NDJSON summary return 22 requests and
`{"ip":"203.0.113.99","count":12}` as the first ranked client. Alpha.2 adds
exact HTTP status counts and extends the typed preview to SSH. Six analyzers
still use the legacy schema.

An earlier cut of v2.1.1 and of this preview tried to fix the mixed system
log case inside format detection. It picked the syslog analyzer when the
200-line sample held no SSH authentication event. An independent review showed
that this missed bursts that begin later in the file, so the change was
withdrawn before release. SSH detection matches v2.1.0. Step 5 below is the
replacement, and `tests/detect.bats` pins each case the withdrawn change broke.

## Implementation sequence

| Order | Analyst question and change | Acceptance check |
| --- | --- | --- |
| 1. Exact web status codes | Which responses account for the 4xx spike? Add a typed `metrics.status_codes` array of numeric `code` and `count` records, sorted by code. Count the validated HTTP status during the existing parser pass. | The 22-request fixture yields 200 × 7, 304 × 1, 403 × 1, 404 × 12, and 500 × 1. Their sum equals the accepted request count. Per-class sums match existing totals in JSON and NDJSON. Empty input yields an empty array. Malformed rows count only under `unparsed_lines`. |
| 2. Typed SSH attribution | Which peer and usernames account for failed logins? Extend `--report-schema typed` to `auth_ssh`. Emit numeric counters and structured rankings for the existing source-IP and username metrics. Preserve the analyzer’s producer evidence and destination-host boundaries. | The brute-force fixture yields 12 failures, two accepted logins, top peer `203.0.113.66` with 12 failures, and user `admin` with four. A numeric-looking username stays a string. In a synthetic multi-host export, a bastion wrapper's command-audit message contributes zero authentication events. A genuine destination-side event is attributed to its logged peer. |
| 3. Syslog and journal summaries | Which programs or journal sources account for volume? Give the existing `top_programs` and `top_units` metrics structured entries using the producer fields each analyzer actually reads. Document what the journal label represents. | Repeat a producer at different times and PIDs. Assert its count, tie ordering, empty rankings, and agreement between JSON and the NDJSON summary. Exercise classic syslog, short-ISO journal text, and journal JSON. |
| 4. Complete the 2.x preview | Apply the same field-by-field approach to Wazuh, Route 53, firewall, and generic reports. Document units, optional fields, identifier types, and empty values as each analyzer lands. | Every analyzer has a synthetic fixture and a consumer query. Explicit legacy mode, default output, findings, enrichment, and exit codes pass the compatibility suite. Run the full macOS and Linux suites and the shared Bash 4.0/BusyBox checks before release. |
| 5. Mixed system logs | Which findings does a file hold when sshd, the kernel and sudo all log to it? One analyzer reads each file today, so a system log that carries an sshd line can lose its kernel and sudo findings. Run the SSH and syslog analyzers over the same file and merge their findings. Do not choose between them from the detection sample. | A system log with one sshd startup line reports its kernel and sudo findings with exit 3. A log whose sample holds only an sshd startup or key-exchange line and cron lines still reports a brute-force burst that starts after line 200. A CRLF sshd log passes strict detection. A certificate login counts as a named SSH event. |

## How the references change scope

*15 Bash One-Liners* supplies analyst questions and small fixture checks.
Ranked web clients already exist. Exact response codes add information.
For recurring errors, a future prototype should group the parsed message and
producer across timestamps and PIDs. Count whole lines only when exact line
identity is the intended question. Before adding date filters or hourly
buckets, specify timezone offsets, yearless syslog, boundary inclusion, and
the treatment of rows without usable timestamps.

*13 Advanced Bash Tricks for SSH Power Users* adds deployment cases for the
SSH test corpus. A jump host can be the peer visible to the destination. A
wrapper can log a command, and several hosts can log activity in one export.
Keep those sources distinguishable in reports. Session recording, remote
mounting, and key administration belong in the operator's collection workflow.
Use synthetic messages for regression tests. Live following and binary payload
decoding can be evaluated separately if a consumer needs them.

## v3 migration decision

Keep the typed schema opt-in throughout 2.x. Before switching the default,
publish the legacy-to-typed field table and run one real consumer's filters
against both schemas. A useful trial is a separate test index with numeric
count mappings and a dashboard query for the busiest client and most frequent
HTTP error. Compare results to the input fixture. Record the schema identifier,
the migration example, and the agreed legacy support period with the release
candidate. Consumers can pin the previous executable or explicitly select
`--report-schema legacy` during migration.

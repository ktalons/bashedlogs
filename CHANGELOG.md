# Changelog

## v2.2.0-alpha.2 (unreleased)

- Added exact HTTP status counts to typed web reports.
- Extended typed reports to SSH with numeric counters and structured peer
  and username rankings.

## v2.2.0-alpha.1 (unreleased)

- Added an opt-in typed web report for JSON and NDJSON. Request and status
  counts are numbers. Ranked clients and paths are arrays with numeric counts.
  Select it with `--report-schema typed`. Existing callers default to legacy.

## v2.1.1

A detection fix release. The default output is unchanged apart from these fixes.

- Fixed automatic detection of larger Wazuh and journald JSON samples. An
  early match could close the sample pipe and abort analysis with exit 1,
  which a normal-size Wazuh `alerts.json` was enough to trigger.
- Route 53 query-type counts now list only types present in the input.
- The Bash 4.0 and BusyBox checks moved into `tools/test-bash4.sh`, so CI and
  a local Docker run use the same script.

Known limit, unchanged from v2.1.0: one analyzer reads each file. A system log
that carries a line from sshd can be read as an SSH log, so its kernel and sudo
findings are not reported and `--fail-level` can return 0. Run a mixed file a
second time with `--format syslog`. A fix that chose between the two from the
detection sample was tried and withdrawn, because it missed SSH bursts that
start later in the file.

## v2.1.0

An accuracy release. SSH reports now say how each event was attributed, the
structured formats read their documented fields, and the hardening from a
repo-wide review is in.

- SSH windows use validated timestamps and UTC offsets, preserve ties in input
  order, and correlate per source and destination host. Equivalent IPv6
  spellings count together. PAM fallback is selected per host.
- SSH metrics disclose position-only events and losses from missing timestamps
  or ambiguous peer clauses. Added `--ssh-named-only`. Root-password and
  possible-compromise findings require named producer evidence. RFC 5424
  structured data and journal JSON fields are read at their defined boundaries.
- Wazuh and journald share a typed line-delimited JSON parser. Wazuh MITRE
  identifiers come from `rule.mitre.id`, and reports track skipped records.
- Route 53 accepts fractional timestamps in public query logs. DNS length-only
  findings use medium severity. Web validates HTTP statuses and detects IPv6
  clients. Firewall parses documented IPv4 and IPv6 filterlog fields and
  validates ports. Syslog checks the producer for kernel and sudo findings.
- Added IPv6 IOC extraction and NDJSON enrichment records. Offline lookup
  limits now count attempts, including misses.
- Hardened log path handling, numeric options, UTF-8 JSON encoding, and
  failure reporting. Detection samples are byte-bounded, and the bundle
  builder validates versions and replaces the executable after a syntax check.
- Pinned CI action and test-tool revisions and verified the ShellCheck download
  digest before extraction.

### Fixed before release

- Two SSH patterns escaped a bracket inside a bracket expression, where POSIX
  reads the backslash as a literal. busybox awk rejected one outright, so every
  run failed format detection, and read the other as a different pattern, so
  failures inside an rsyslog repeat wrapper lost their source address. The
  bash 4.0 and busybox CI job caught both.

### Known issues

- Two cases from v2.0.1's list no longer raise findings. A forged `Accepted`
  line from another program is counted under `position_only_ssh_events` and
  cannot complete a possible-compromise finding, and an accept with two peer
  clauses has no peer.
- Producer names are still taken as the log states them. A process that can
  write a line tagged `sshd` into the same log can still place an event.
- A host that logs native sshd failures is counted from those, not its PAM
  lines. A mixed export with unmatched PAM failures from that host can
  undercount.

## v2.0.1

A security release. A Claude Security review of v2.0.0 found five ways a
crafted log could mislead the analyst reading the report. This release fixes
all five, plus six more found while fixing those.

### Fixed in security review

- sshd logs the username a client sends, and the text of a client disconnect,
  verbatim and with spaces. The analyzer read the source address from the first
  `from` on the line, so an attempt with the username `x from 198.51.100.7` put
  that address on the brute force, cleared the machine that was really
  attacking, and turned a later legitimate login from the framed address into a
  critical possible-compromise finding naming a real user. Addresses now come
  from sshd's own message, which starts after the program tag: the last `from`
  on a failure, the first on an accept, where a certificate key ID can follow,
  and `rhost=` alone on a PAM line. Event words quoted inside another program's
  message are no longer read as sshd's, so a daemon that logs client text
  cannot forge a burst by naming sshd in it. What decides is position rather
  than the tag text, because relays, rsyslog templates and container runtimes
  all rewrite the tag: requiring it to name ssh made a real brute force against
  a containerized sshd report no failures at all. Journald export, one-line and
  pretty JSON, RFC 5424 with a BOM, Solaris message IDs, rsyslog repeat
  wrappers, and tagless `journalctl -o cat` output all read the same event the
  same way.
- Pretty output printed text from the log as it was: usernames, request paths,
  DNS names, program names, Wazuh rule descriptions, IOC URLs, and the file
  name. An escape sequence in a log line could erase or rewrite findings
  already on screen, retitle the terminal, or write to the clipboard where the
  terminal allows OSC 52. `--no-color` did not help, since it only drops the
  tool's own colors. Every control character in log text now prints as a
  visible escape such as `\x1b[2J`. That covers C0, DEL, and the UTF-8 C1
  controls (U+0080 to U+009F). Under ISO-8859 and EUC locales the raw C1 bytes
  are escaped too. Under GBK, Shift-JIS, Big5, KOI8, and the Windows code pages
  those bytes are parts of characters, so they are left alone and legitimate
  text displays unchanged.
- The sanitizer runs in linear time. A per-character substitution takes
  minutes on bash 4.0 for a log dense with escape bytes, which would have
  traded terminal injection for a stalled report. CI now runs such a log under
  bash 4.0 and busybox and fails if the report takes longer than 20 seconds.
- Apache logs an embedded double quote as `\"`. Splitting fields on every `"`
  ended the request early, so a SQL injection, XSS, or traversal payload placed
  after an escaped quote never reached the checks, and attacker text was read
  as the status code. Quoted fields are now parsed with their escapes, in the
  request, user, referer, and user agent.

### Fixed while fixing those

- Error messages quoted a file name or option as it was on stderr, which
  reaches the same terminal as the report. A file name carrying escape
  sequences could run them through the `cannot read`, `--strict`, and
  `unknown option` messages. Those go through the same sanitizer now.
- Under a UTF-8 or EUC locale, macOS awk stops at the first byte sequence that
  is invalid in that locale. One such byte anywhere in a log ended the run with
  exit 2 and no report, and awk echoed the raw line, escape bytes included, to
  stderr. Under EUC, bash could also add a stray byte to text it passed along.
  The analyzers now run under `LC_ALL=C` and treat log text as bytes. The
  caller's locale still decides which bytes the report shows as C1 controls.
- RFC 5424 keeps the program name in APP-NAME, which a container runtime
  rewrites exactly as it rewrites a syslog tag. That field was still required to
  name ssh after the requirement had been dropped everywhere else, so a real
  burst under a rewritten APP-NAME counted zero failures. Position decides there
  too now.
- RFC 5424 puts its timestamp after the priority and version, and only the first
  field was ever parsed as a time. Every time-window finding needs a timestamp,
  so a brute force in any 5424 log, whatever its APP-NAME, appeared in the
  metrics and raised no finding and no threat score.
- A Solaris message id and an rsyslog repeat wrapper both sit between the
  program tag and the event, and a relay that re-stamps a line already carrying
  one leaves two. Only one of each was stripped, so the second stayed in front
  of the event words and the line was not read as a failure at all. On a
  re-stamped log a six-attempt burst counted as one and never alerted.
- Reading the SSH source from sshd's own message also fixed a miscount on
  journald JSON exports, where the closing quote is glued to the last field. A
  PAM line ending `user=root"` was not counted as an attempt on root, so a
  journald export of a root brute force reported no root attempts at all.

### Fixed

- Under bash 4.0, `--iocs -o json` wrote invalid JSON (`"domains":,`)
  whenever an IOC category was empty, and still exited 0. Run with no
  arguments, it printed `$@: unbound variable` instead of the usage text.
  bash 4.0 treats an empty `"$@"` as unbound under `set -u`, and the bash 5
  that most CI jobs run does not. The bash 4.0 CI job now checks both.

### Changed

- Entries tied on count in a top-N list are now ordered by byte value under
  every locale. They used to follow the caller's collation, so two machines
  could list different entries in the top five for the same log.
- Source files follow the code notation standard: a header on every file,
  section headings, and `NOTE:`, `WARN:`, and `SECURITY:` markers. Comments
  only. No executable line changed.
- 150 bats tests, up from 106.

### Known issues

- Attribution is trusted, not proved, so an app log mixed into an auth log can
  still put an address on any event. Reading by position means any program whose
  message opens with sshd words is read as sshd, and an app that writes
  attacker-controlled text at the start of its own message into the same file
  can plant one. That is not limited to failures: a single forged `Accepted`
  line after a genuine burst produces a critical possible-compromise naming a
  real account, and a forged root accept raises root-password-login. The
  reverse rule hides a real burst behind a rewritten tag, which is worse for a
  detector, and no text-only rule separates the two: once the tag is rewritten
  the line no longer carries what wrote it. This covers RFC 5424, where the
  rewritten field is APP-NAME. A 5424 line with nothing between its structured
  data and the event words has no tag to test at all, so position alone
  decides. Classic syslog has always behaved that way; as of this release 5424
  matches it, where before it was protected only by the same gate that hid a
  containerized sshd. A test pins that case so it cannot change unnoticed.
  Three more cases are open. A journald
  `MESSAGE=` record is read whatever its `SYSLOG_IDENTIFIER` says; a tag
  holding a character the tag pattern does not cover is not seen as a tag at
  all and the line falls through untested; and an accept takes the first
  `from`, so an account that exists and whose name contains
  ` from <ip> port <n>` re-attributes its own login. A cross-vendor audit of
  this release found those three. Closing all four means the report has to
  disclose how each line was attributed instead of assuming it, which is a
  change for the next release rather than a patch to this one.

## v2.0.0

A ground-up rewrite. v1 was one 3,682-line file with no tests; v2 is a modular
tree that still ships as a single portable file.

### Added

- Eight analyzers: `auth_ssh`, `syslog`, `journald`, `web_access`,
  `wazuh_alerts`, `dns_route53`, `firewall`, `generic`.
- `-o json` / `-o ndjson` output, and an exit-code contract (`0` analyzed,
  `1` usage error, `2` unreadable input or `--strict` detection failure,
  `3` findings at or above `--fail-level`) so it works in cron and pipelines.
- Time-windowed brute-force detection (`--bf-threshold`, `--bf-window`) with a
  possible-compromise heuristic when a login succeeds right after a burst.
- IOC extraction (`--iocs`) for IPs, domains, URLs, and MD5/SHA1/SHA256, with
  optional `--defang`.
- Optional GeoIP/ASN enrichment: offline via `--mmdb-dir` (GeoLite2 +
  `mmdblookup`), or `--enrich-online` for Team Cymru ASN and PTR lookups.
  No network call is made unless `--enrich-online` is passed.
- Reads stdin with `-`, honors `NO_COLOR`, and `--list-formats` prints the
  registry.
- 106 bats tests, run in CI against both the source tree and the built
  single-file artifact, on Linux and macOS plus a bash 4.0 floor check.

### Fixed

- Brute-force detection is now a real per-source sliding window. v1 counted
  total keyword hits across the whole file, so ten failures spread over a day
  looked identical to ten in a second.
- Per-IP counts are token-exact with octet validation. v1 used
  `grep "$ip"`, where unescaped dots matched lookalike text and inflated
  counts.
- Format detection no longer relies on `return` inside a piped subshell, which
  was fragile under `set -euo pipefail`.
- `Invalid user` preamble lines are counted as enumeration signal instead of
  being double-counted as separate authentication failures.
- Removed an unreachable duplicate web-log analyzer (v1 dispatched web logs to
  a different function than the one that parsed them).

### Fixed in pre-release audit

A cross-vendor review before tagging found five real defects, all fixed with a
regression test each:

- Debian and Ubuntu sshd log both a `pam_unix` line and a `Failed password`
  line for a single failed attempt. Counting both reported double the real
  failures and alerted at roughly half the configured `--bf-threshold`. sshd's
  own line is now authoritative; PAM lines are used only when a log contains no
  sshd failure lines, and any skipped duplicates are disclosed in the report.
- IPv6 sources were invisible to every per-source detector. Failures were
  counted in the totals but produced no finding, which reads as "no attack".
  Address validation is now shared across analyzers and handles IPv6.
- ICMP firewall events have no ports, so the fields after source and
  destination are type and code. Those were being reported as ports; port
  extraction is now gated on tcp/udp.
- Wazuh alerts carry `manager.name` and `decoder.name` alongside `agent.name`,
  so a bare field lookup attributed every alert to the Wazuh server instead of
  the affected host. Lookups are now path-aware.
- Rule descriptions containing an escaped quote were truncated at the escape.

### Changed

- shellcheck-clean (v1 had 572 findings) and enforced in CI.
- Requires bash 4.0+, with a clear message on stock macOS bash 3.2.
- Dropped the CTF-oriented v1 analyzers (payments, IoT telemetry, Android
  logcat, SQLite, Squid, VSFTPD) to focus on SOC triage. They remain available
  at tag `v1.0.0`.

## v1.0.0

Original single-file release: auto-detection across ~30 log formats with
colored terminal reports.

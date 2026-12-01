![bashedlogs: security log triage in one bash file](assets/bashedlogs-banner.png)

[![ci][ci-badge]][ci]
[![Bash 4.0+][bash-badge]][bash]
[![macOS][mac-badge]][repo]
[![Linux][linux-badge]][repo]
[![License: MIT][mit-badge]][mit]
[![Report a vulnerability][report-badge]][report]

**Security log triage in one bash file.**

Point it at a log, it works out the format, and it tells you what is worth looking at. It is a SOC triage tool: v2 is a rewrite with real detections, structured output, and CI, and the CTF-oriented v1 analyzers were dropped to keep it that.

## Quick start

```bash
curl -fLO https://github.com/ktalons/bashedlogs/releases/latest/download/bashedlogs && chmod +x bashedlogs
./bashedlogs /var/log/auth.log
```

Needs bash 4.0+ and standard utilities. macOS ships bash 3.2, so
`brew install bash` first. In a checkout, run `bin/bashedlogs` or build the
single file with `tools/build.sh`.

<details>
<summary>What the output looks like</summary>

```
bashedlogs v2.1.1
  file    /var/log/auth.log
  format  auth_ssh

Metrics
  failed_auth                  12
  position_only_ssh_events     0
  ...
  top_attacking_ips            203.0.113.66 (12)
  targeted_users               admin (4), oracle (3), root (3), postgres (2)

Findings (3)
  critical possible-compromise successful login for 'admin' from 203.0.113.66 shortly after an SSH brute-force burst on the same host
  high     brute-force      12 failed logins from 203.0.113.66 within 40s (threshold: 10 in 60s)
  medium   root-attempts    3 failed login attempt(s) targeting root

Threat score  25/100 (high)
```

</details>

Recipes for JSON, IOCs, stdin, and cron gating are in [docs/USAGE.md](docs/USAGE.md). `--help` lists every option.

## What it does

- Eight analyzers, auto-detected, with a generic fallback that says so: SSH and auth, web access, DNS, firewall (iptables and pfSense), journald, syslog, and Wazuh alerts.
- Real detections: windowed brute force, compromise leads, scanners, injection probes, port scans, DNS tunneling.
- Pretty, JSON, or NDJSON output, defanged IOCs, and exit codes for cron and CI.
- Every log byte is treated as hostile. No network calls unless you ask.
- One analyzer reads each file, so a mixed log can hide records. See [docs/FORMATS.md](docs/FORMATS.md).

## Hostile logs

Whoever sends the traffic writes the log, so every byte of it is treated as hostile. Nothing from a log is executed, and no control character from a log reaches your terminal.

<details>
<summary>What that guarantees</summary>

- Nothing from a log is executed.
- No control character from a log reaches your terminal, in the report or in
  an error message. `\x1b[2J` prints as text, so a crafted line cannot rewrite
  the findings around it. Seeing one is a lead in itself.
- JSON escapes newlines, carriage returns, and tabs, drops other C0 controls,
  and replaces malformed UTF-8 with U+FFFD.
- Log text is handled as bytes in any locale, so an invalid byte cannot stop
  a run. C1 controls are escaped under UTF-8 and C, and GBK or Shift-JIS text
  displays unchanged under its own locale.

</details>

## SSH detection

Brute-force windows are per source IP and destination host, with explicit UTC offsets applied and file order kept for ties. The client controls part of every sshd line, so the source address comes only from sshd's own message. `possible-compromise` is a lead: producer names are taken as the log states them, so confirm on the host.

<details>
<summary>Known limits of SSH detection</summary>

- A host with native sshd failures is counted from those, not PAM. A mixed
  export with unmatched PAM failures from that host can undercount.
- For an SSH-only journal JSON export, use `--format auth_ssh` to get
  windowed correlation. `journalctl -o cat` has no timestamps, so it gives
  counts only.

How events are attributed, and the sources, are in
[docs/SSH_ATTRIBUTION.md](docs/SSH_ATTRIBUTION.md).

</details>

## Build and test

```bash
bats tests/
```

<details>
<summary>The full build, lint, and Bash 4.0 commands</summary>

```bash
git clone https://github.com/ktalons/bashedlogs.git && cd bashedlogs
shellcheck -x bin/bashedlogs lib/core/*.sh lib/formats/*.sh tools/*.sh
bats tests/
tools/build.sh                 # -> dist/bashedlogs, the single-file artifact
BASHEDLOGS_UNDER_TEST="$PWD/dist/bashedlogs" bats tests/   # same suite, built file
```

To run the same Bash 4.0/BusyBox compatibility checks as CI, start Docker
Desktop and run these commands from the repository root. The checks exercise
the source CLI and the release bundle using synthetic fixtures.

```bash
tools/build.sh
docker run --rm --network none -v "$PWD:/repo:ro" -w /repo bash:4.0 bash tools/test-bash4.sh
```

`bats-core` and `jq` are test-only. Enrichment optionally uses `mmdblookup`
or your installed network lookup tools.

</details>

## Documentation

- [Usage](docs/USAGE.md): recipes, exit codes, and enrichment.
- [Formats](docs/FORMATS.md): the eight analyzers and how detection picks one.
- [Development](docs/DEVELOPMENT.md): adding a format and the code notation.
- [CHANGELOG](CHANGELOG.md): every release.

<details>
<summary>Design, reference, and project records</summary>

- [SSH attribution](docs/SSH_ATTRIBUTION.md): how SSH events are attributed and the known limits.
- [Claims](docs/CLAIMS.md): every public claim mapped to the test that proves it.
- [History](docs/HISTORY.md): what changed in 2.1, and why v2 is a rewrite.
- [Project instructions](CLAUDE.md): rules that only apply inside this repo.
- [Documentation index](docs/README.md): every page in one table.

</details>

## Contributing and security

Setup and commit rules are in the [contributing guide][defaults]. Report vulnerabilities privately through the [advisory form][report], never in a public issue; [SECURITY.md](SECURITY.md) has the details.

## Follow along

<img src="assets/bashedlogs-mark-64.png" width="20" align="top" alt=""> Project page: <https://ktalons.github.io/projects/bashedlogs/><br>
<img src="assets/bashedlogs-mark-64.png" width="20" align="top" alt=""> Blog posts: <https://ktalons.github.io/blog/><br>
<img src="assets/bashedlogs-mark-64.png" width="20" align="top" alt=""> Main site: <https://ktalons.github.io/><br>
<img src="assets/bashedlogs-mark-64.png" width="20" align="top" alt=""> LinkedIn: <https://www.linkedin.com/in/ta1ons/>

## License

MIT. See [LICENSE](LICENSE).

[ci]: https://github.com/ktalons/bashedlogs/actions/workflows/ci.yml
[ci-badge]: https://github.com/ktalons/bashedlogs/actions/workflows/ci.yml/badge.svg
[bash]: https://www.gnu.org/software/bash/
[bash-badge]: https://img.shields.io/badge/Bash-4.0%2B-4EAA25?logo=gnubash&logoColor=white
[repo]: https://github.com/ktalons/bashedlogs
[mac-badge]: https://img.shields.io/badge/macOS-000000?logo=apple&logoColor=white
[linux-badge]: https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black
[mit]: https://opensource.org/licenses/MIT
[mit-badge]: https://img.shields.io/badge/License-MIT-3DA639?logo=opensourceinitiative&logoColor=white
[defaults]: https://github.com/ktalons/.github
[report-badge]: https://img.shields.io/badge/security-report_a_vulnerability-d73a49?logo=github
[report]: https://github.com/ktalons/bashedlogs/security/advisories/new

#!/usr/bin/env bash
# ******************************************************************************
# *Title: Bash 4.0 and BusyBox Compatibility Checks*
# *Author: Kyle Versluis (@ktalons)*
# *Description: Runs the source CLI and release bundle in the CI floor image.*
# ******************************************************************************
set -euo pipefail

# *--- Runtime ---*

if [[ ${BASH_VERSINFO[0]} != 4 || ${BASH_VERSINFO[1]} != 0 ]]; then
  echo "Expected Bash 4.0, found $BASH_VERSION. Use the Docker command in README.md." >&2
  exit 1
fi
awk_help=$(awk --help 2>&1 || true)
if [[ $awk_help != *BusyBox* ]]; then
  echo "Expected BusyBox awk on PATH." >&2
  exit 1
fi
echo "Checking Bash $BASH_VERSION with BusyBox awk"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'printf "Compatibility check failed at line %s (%s)\n" "$LINENO" "${bl:-setup}" >&2' ERR

# *--- CLI and SSH Regressions ---*

out=$(./bin/bashedlogs -o json tests/fixtures/generic/mixed.log)
grep -q "\"format\":\"generic\"" <<< "$out"
out=$(./dist/bashedlogs -o json tests/fixtures/generic/mixed.log)
grep -q "\"threat\"" <<< "$out"
rc=0; ./dist/bashedlogs --fail-level high tests/fixtures/generic/mixed.log >/dev/null || rc=$?
test "$rc" -eq 3
./dist/bashedlogs --fail-level low tests/fixtures/generic/clean.log >/dev/null
for bl in ./bin/bashedlogs ./dist/bashedlogs; do
  out=$("$bl" -o json tests/fixtures/wazuh/alerts.json)
  case $out in *"\"mitre_techniques\":\"T1110,T1190,T1548.003,T1565.001\""*) ;; *) echo "$bl: structured JSON fields missing"; exit 1 ;; esac
  out=$("$bl" --iocs -o json tests/fixtures/auth/normal.log)
  case $out in *"\"domains\":[],\"urls\":[],\"hashes\":{\"md5\":[],"*) ;; *) echo "$bl: empty IOC list not []"; exit 1 ;; esac
  rc=0; out=$("$bl" 2>&1) || rc=$?
  test "$rc" -eq 1
  case $out in *"Usage:"*) ;; *) echo "$bl: no usage without arguments"; exit 1 ;; esac
  # SSH source attribution is all awk string work, so busybox awk
  # gets its own check: no client-supplied address in the report,
  # the real source on both the burst and the forged tag, and a
  # real burst still counted behind a rewritten tag, stacked
  # message prefixes and an RFC 5424 header, which are the three
  # ways it can go silent.
  out=$("$bl" -o json --bf-threshold 5 --bf-window 300 tests/fixtures/regressions/ssh-framed-user.log)
  case $out in *198.51.100.7*) echo "$bl: framed address in report"; exit 1 ;; esac
  case $out in *"203.0.113.66 (12)"*) ;; *) echo "$bl: wrong brute-force source"; exit 1 ;; esac
  out=$("$bl" -o json tests/fixtures/regressions/ssh-framed-tag.log)
  case $out in *"\"top_attacking_ips\":\"203.0.113.77 (1)\""*) ;; *) echo "$bl: forged tag counted"; exit 1 ;; esac
  out=$("$bl" -o json --bf-threshold 5 --bf-window 300 tests/fixtures/regressions/ssh-rewritten-tag.log)
  case $out in *"203.0.113.88 (6)"*) ;; *) echo "$bl: rewritten tag hid a burst"; exit 1 ;; esac
  out=$("$bl" -o json --bf-threshold 5 --bf-window 300 tests/fixtures/regressions/ssh-stacked-prefix.log)
  case $out in *"203.0.113.99 (6)"*) ;; *) echo "$bl: stacked prefix swallowed failures"; exit 1 ;; esac
  # RFC 5424 has two ways to go quiet, so both are asserted: the
  # APP-NAME no longer has to name ssh, and the timestamp is read
  # from the second field, without which no windowed finding fires.
  out=$("$bl" --format auth_ssh -o json --bf-threshold 5 --bf-window 300 tests/fixtures/regressions/ssh-rfc5424-container.log)
  case $out in *"203.0.113.55 (6)"*) ;; *) echo "$bl: rewritten APP-NAME hid a burst"; exit 1 ;; esac
  case $out in *"\"category\":\"brute-force\""*) ;; *) echo "$bl: 5424 timestamp unparsed, no windowed finding"; exit 1 ;; esac
  case $out in *198.51.100.7*) echo "$bl: quoted sshd text in a 5424 line was attributed"; exit 1 ;; esac
done

# *--- Release Candidate Regressions ---*

head -n 1 tests/fixtures/dns/route53.log > "$work/dns.log"
# Probes and cron lines fill the detection sample; the burst comes after it.
awk 'BEGIN {
  for (i = 0; i < 300; i++) {
    printf "Jun 10 16:%02d:%02d webserv sshd[%d]: Connection closed by authenticating user root 203.0.113.%d port %d [preauth]\n", int(i / 60), i % 60, 1000 + i, i % 200 + 1, 40000 + i
    if (i % 10 == 0) printf "Jun 10 16:%02d:%02d webserv CRON[%d]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n", int(i / 60), i % 60, 5000 + i
  }
  for (i = 0; i < 12; i++) printf "Jun 10 17:00:%02d webserv sshd[%d]: Failed password for root from 198.51.100.9 port %d ssh2\n", i, 9000 + i, 50000 + i
}' > "$work/late-burst.log"
for fixture in wazuh/alerts.json journald/export.json; do
  awk 'NR == 1 { for (i = 0; i < 180; i++) printf "%s%1000s\n", $0, ""; exit }' \
    "tests/fixtures/$fixture" > "$work/${fixture##*/}"
done

for bl in ./bin/bashedlogs ./dist/bashedlogs; do
  rc=0
  out=$("$bl" -o json --fail-level high "$work/late-burst.log") || rc=$?
  [[ $rc == 3 && $out == *'"format":"auth_ssh"'* && $out == *'"category":"brute-force"'* ]]
  out=$("$bl" -o json "$work/dns.log")
  [[ $out == *'"query_types":"A (1)"'* ]]
  out=$("$bl" --strict -o json "$work/alerts.json")
  [[ $out == *'"format":"wazuh_alerts"'* && $out == *'"total_alerts":"180"'* ]]
  out=$("$bl" --strict -o json "$work/export.json")
  [[ $out == *'"format":"journald"'* && $out == *'"total_entries":"180"'* ]]
done

# *--- Typed Reports ---*

for bl in ./bin/bashedlogs ./dist/bashedlogs; do
  for mode in json ndjson; do
    out=$("$bl" --report-schema typed -o "$mode" tests/fixtures/web/access.log)
    [[ $out == *'"report_schema":"typed-preview-1"'* && $out == *'"total_requests":22,'* ]]
    [[ $out == *'"top_clients":[{"ip":"203.0.113.99","count":12}'* ]]
    [[ $out == *'"status_codes":['*'"code":403,"count":1},{"code":404,"count":12}'* ]]
    out=$("$bl" --format web_access --report-schema typed -o "$mode" - < /dev/null)
    [[ $out == *'"top_clients":[]'* && $out == *'"top_paths":[]'* ]]
    [[ $out == *'"status_codes":[]'* ]]
    out=$("$bl" --report-schema typed -o "$mode" tests/fixtures/auth/bruteforce.log)
    [[ $out == *'"failed_auth":12,'* && $out == *'"accepted_logins":2,'* ]]
    [[ $out == *'"targeted_users":[{"user":"admin","count":4}'* ]]
  done
done

# *--- Pretty Output Runtime ---*

esc=$(printf "\033") bel=$(printf "\007") csi=$(printf "\302\233") p=""
for ((k = 0; k < 2600; k++)); do p="$p${esc}[A"; done
for s in 1 2 3 4 5; do
  printf "203.0.113.66 - - [01/Jun/2025:10:00:0%s +0000] \"GET /%s%s%s%s HTTP/1.1\" 404 0 \"-\" \"curl/8.0\"\n" "$s" "$s" "$bel" "$csi" "$p"
done > "$work/dense.log"
for bl in ./bin/bashedlogs ./dist/bashedlogs; do
  start=$SECONDS
  out=$("$bl" --no-color "$work/dense.log")
  echo "$bl: $((SECONDS - start))s"
  test $((SECONDS - start)) -lt 20
  case $out in *"$esc"* | *"$bel"* | *"$csi"*) echo "raw control byte in pretty output"; exit 1 ;; esac
  case $out in *"/1\\x07\\xc2\\x9b\\x1b[A\\x1b[A"*) ;; *) echo "BEL, CSI or ESC not shown as text"; exit 1 ;; esac
done

printf 'Bash 4.0/BusyBox checks passed for source and bundle.\n'

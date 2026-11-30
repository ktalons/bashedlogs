#!/usr/bin/env bats
# ******************************************************************************
# *Title: Output Formats*
# *Author: Kyle Versluis (@ktalons)*
# *Description: Tests JSON and NDJSON validity plus pretty-mode color handling.*
# ******************************************************************************

load test_helper

# *--- JSON Output ---*

@test "json output parses and has the expected shape" {
  run bash -c "\"$BL\" -o json \"$FIXTURES/generic/mixed.log\" | jq -e '.tool, .format, .metrics, .findings, .threat' >/dev/null"
  [ "$status" -eq 0 ]
}

@test "json reports generic format and correct core metrics" {
  run bash -c "\"$BL\" -o json \"$FIXTURES/generic/mixed.log\" | jq -r '.format, .metrics.total_lines, .metrics.unique_source_ips, (.findings | length)'"
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "generic" ]
  [ "${lines[1]}" = "15" ]
  [ "${lines[2]}" = "3" ]
  [ "${lines[3]}" = "4" ]
}

@test "json escapes are valid for jq on every finding" {
  run bash -c "\"$BL\" -o json \"$FIXTURES/generic/mixed.log\" | jq -e '.findings[].message' >/dev/null"
  [ "$status" -eq 0 ]
}

# *--- NDJSON Output ---*

@test "v2 JSON and NDJSON agree on findings, metrics, score and exit status for all formats" {
  local format fixture expected_rc report stream
  while read -r format fixture expected_rc; do
    report="$BATS_TEST_TMPDIR/$format.json"
    stream="$BATS_TEST_TMPDIR/$format.ndjson"
    run "$BL" --fail-level high -o json "$FIXTURES/$fixture"
    [ "$status" -eq "$expected_rc" ]
    printf '%s\n' "$output" > "$report"
    run "$BL" --fail-level high -o ndjson "$FIXTURES/$fixture"
    [ "$status" -eq "$expected_rc" ]
    printf '%s\n' "$output" > "$stream"

    jq -se --slurpfile json "$report" --arg format "$format" '
      $json[0] as $r | last as $s |
      $r.format == $format and
      ($r.metrics | type == "object" and all(.[]; type == "string")) and
      ($r.threat.score | type == "number") and
      ($r.findings | all(.[]; (.data | type == "object" and all(.[]; type == "string")))) and
      ($s == ($r | .type = "summary" | .findings |= length)) and
      (.[:-1] == [$r.findings[] + {type:"finding", file:$r.file, format:$format}])
    ' "$stream"
  done <<'CASES'
auth_ssh auth/bruteforce.log 3
journald journald/export.json 3
syslog syslog/system.log 3
web_access web/access.log 3
wazuh_alerts wazuh/alerts.json 3
dns_route53 dns/route53.log 0
firewall firewall/mixed.log 3
generic generic/clean.log 0
CASES
}

@test "ndjson emits one parseable object per line, summary last" {
  run bash -c "\"$BL\" -o ndjson \"$FIXTURES/generic/mixed.log\" | jq -r .type"
  [ "$status" -eq 0 ]
  [ "${lines[${#lines[@]}-1]}" = "summary" ]
  for l in "${lines[@]}"; do
    [[ "$l" == "finding" || "$l" == "summary" ]]
  done
}

# *--- Typed Web Preview ---*

@test "typed web metrics are queryable and match the NDJSON summary" {
  local log="$FIXTURES/web/access.log" report="$BATS_TEST_TMPDIR/report.json"
  run "$BL" --report-schema typed --fail-level high -o json "$log"
  [ "$status" -eq 3 ]
  printf '%s\n' "$output" > "$report"
  jq -e '.report_schema == "typed-preview-1" and .metrics.total_requests == 22 and
    .metrics.top_clients[0] == {"ip":"203.0.113.99","count":12} and
    .metrics.status_codes == [{"code":200,"count":7},{"code":304,"count":1},
      {"code":403,"count":1},{"code":404,"count":12},{"code":500,"count":1}] and
    (.metrics.top_paths | all(.[]; (.path | type) == "string" and (.count | type) == "number")) and
    (.metrics.status_4xx | type) == "number"' "$report"
  run "$BL" --report-schema typed --fail-level high -o ndjson "$log"
  [ "$status" -eq 3 ]
  jq -se --slurpfile json "$report" 'last == ($json[0] | .type = "summary" | .findings |= length)' <<< "$output"
}

@test "typed web rankings preserve ties and path characters and return empty arrays" {
  local log="$BATS_TEST_TMPDIR/web.log"
  printf '%s\n' '192.0.2.2 - - [01/Jun/2025:10:00:00 +0000] "GET /a,b(1) HTTP/1.1" 200 1' \
    '192.0.2.1 - - [01/Jun/2025:10:00:01 +0000] "GET /001 HTTP/1.1" 200 1' > "$log"
  run "$BL" -o json --report-schema typed "$log"
  [ "$status" -eq 0 ]
  jq -e '.metrics.top_clients == [{"ip":"192.0.2.1","count":1},{"ip":"192.0.2.2","count":1}] and
    .metrics.top_paths == [{"path":"/001","count":1},{"path":"/a,b(1)","count":1}]' <<< "$output"
  : > "$log"
  run "$BL" --format web_access --report-schema typed -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.metrics.total_requests == 0 and .metrics.status_codes == [] and
    .metrics.top_clients == [] and .metrics.top_paths == []' <<< "$output"
}

@test "typed status counts exclude malformed records and reconcile with class totals" {
  local log="$BATS_TEST_TMPDIR/status.log"
  printf '%s\n' '192.0.2.1 - - [01/Jun/2025:10:00:00 +0000] "GET / HTTP/1.1" 101 1' \
    '192.0.2.1 - - [01/Jun/2025:10:00:01 +0000] "GET / HTTP/1.1" 999 1' > "$log"
  run "$BL" --report-schema typed -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.metrics | .total_requests == 1 and .unparsed_lines == 1 and
    .status_1xx == 1 and .status_codes == [{"code":101,"count":1}]' <<< "$output"
}

# *--- Typed SSH Preview ---*

@test "typed SSH findings and rankings match the NDJSON summary" {
  local log="$FIXTURES/auth/bruteforce.log" report="$BATS_TEST_TMPDIR/auth.json"
  run "$BL" --report-schema typed --fail-level high -o json "$log"
  [ "$status" -eq 3 ]
  printf '%s\n' "$output" > "$report"
  jq -e '.metrics | .failed_auth == 12 and .accepted_logins == 2 and
    .top_attacking_ips == [{"ip":"203.0.113.66","count":12}] and
    .targeted_users[0] == {"user":"admin","count":4}' "$report"
  run "$BL" --report-schema typed --fail-level high -o ndjson "$log"
  [ "$status" -eq 3 ]
  jq -se --slurpfile json "$report" 'last == ($json[0] | .type = "summary" | .findings |= length)' <<< "$output"
}

@test "typed SSH keeps numeric usernames and destination-side peer attribution" {
  local log="$BATS_TEST_TMPDIR/ssh.log"
  cat > "$log" <<'LOG'
Jun  1 10:00:00 bastion command-audit[1]: command recorded for user 007
Jun  1 10:00:01 destination sshd[2]: Failed password for 007 from 192.0.2.10 port 4321 ssh2
Jun  1 10:00:02 destination sshd[3]: Accepted publickey for 007 from 192.0.2.10 port 4321 ssh2
LOG
  run "$BL" --report-schema typed --bf-threshold 1 -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.metrics.failed_auth == 1 and .metrics.accepted_logins == 1 and
    .metrics.named_ssh_events == 2 and .metrics.position_only_ssh_events == 0 and
    .metrics.targeted_users == [{"user":"007","count":1}] and
    any(.findings[]; .category == "possible-compromise" and .data.host == "destination" and .data.ip == "192.0.2.10")' <<< "$output"
}

@test "legacy schema is the default and invalid preview combinations are usage errors" {
  local log="$FIXTURES/web/access.log" default
  run "$BL" -o json "$log"
  [ "$status" -eq 0 ]
  default=$output
  run "$BL" --report-schema legacy -o json "$log"
  [ "$status" -eq 0 ]
  [ "$output" = "$default" ]
  run "$BL" --report-schema typed "$log"
  [ "$status" -eq 1 ]
  run "$BL" --report-schema unknown -o json "$log"
  [ "$status" -eq 1 ]
  run "$BL" --report-schema typed -o json "$FIXTURES/syslog/system.log"
  [ "$status" -eq 1 ]
}

# *--- Pretty Output ---*

@test "pretty output with --no-color has no escape bytes" {
  run "$BL" --no-color "$FIXTURES/generic/mixed.log"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Threat score"* ]]
  [[ "$output" != *$'\033'* ]]
}

# *--- Input Handling ---*

@test "stdin input via - reports (stdin) as the file" {
  run bash -c "cat \"$FIXTURES/generic/mixed.log\" | \"$BL\" -o json - | jq -r .file"
  [ "$status" -eq 0 ]
  [ "$output" = "(stdin)" ]
}

# *--- Color Handling ---*

@test "NO_COLOR env disables colors even on pretty" {
  run bash -c "NO_COLOR=1 \"$BL\" \"$FIXTURES/generic/clean.log\""
  [ "$status" -eq 0 ]
  [[ "$output" != *$'\033'* ]]
}

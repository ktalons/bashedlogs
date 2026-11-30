#!/usr/bin/env bats
# ******************************************************************************
# *Title: Detection Engine*
# *Author: Kyle Versluis (@ktalons)*
# *Description: Tests format detection fallback and the --strict contract.*
# ******************************************************************************

load test_helper

# *--- SSH Producer Evidence ---*

@test "a dedicated sshd log still reports pre-authentication probes" {
  local log="$BATS_TEST_TMPDIR/sshd.log"
  printf '%s\n' 'Jun 10 16:00:00 webserv sshd[123]: Connection closed by 192.0.2.10 port 1234 [preauth]' > "$log"
  run "$BL" --strict -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.format == "auth_ssh" and .metrics.probes_preauth == "1"' <<< "$output"
}

# A burst that starts after the 200-line sample must still be found. The only
# sshd line inside the sample is the one passed in.
check_late_failures() {
  local log="$BATS_TEST_TMPDIR/late.log"
  awk -v first="$1" 'BEGIN {
    print first
    for (i = 0; i < 199; i++) print "Jun 10 16:00:00 web CRON[2]: job started"
    for (i = 0; i < 2; i++) print "Jun 10 16:00:01 web sshd[1]: Failed password for root from 192.0.2.10 port 50000 ssh2"
  }' > "$log"
  run "$BL" --bf-threshold 2 --fail-level high -o json "$log"
  [ "$status" -eq 3 ]
  jq -e '.format == "auth_ssh" and any(.findings[]; .category == "brute-force")' <<< "$output"
}

@test "failures after an sshd startup line and a full sample of cron lines are found" {
  check_late_failures 'Jun 10 16:00:00 web sshd[1]: Server listening on 0.0.0.0 port 22.'
}

@test "failures after a failed key exchange and a full sample of cron lines are found" {
  check_late_failures 'Jun 10 16:00:00 web sshd[1]: Unable to negotiate with 192.0.2.10 port 50000: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]'
}

@test "a CRLF sshd log with a blank line passes strict detection" {
  local log="$BATS_TEST_TMPDIR/crlf.log"
  printf 'Jun 10 16:00:00 sshd[1]: Server listening on 0.0.0.0 port 22.\r\n\r\n' > "$log"
  run "$BL" --strict -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.format == "auth_ssh"' <<< "$output"
}

@test "a certificate acceptance from sshd counts as a named SSH event" {
  local log="$BATS_TEST_TMPDIR/cert.log"
  printf '%s\n' 'Jun 10 16:00:00 web sshd[1]: Accepted certificate ID "alice" (serial 1) signed by CA ED25519 SHA256:example found at /etc/ssh/authorized_keys:1' > "$log"
  run "$BL" --format auth_ssh -o json "$log"
  [ "$status" -eq 0 ]
  jq -e '.metrics.named_ssh_events == "1"' <<< "$output"
}

@test "probes and cron lines ahead of a late burst still select the auth analyzer" {
  local log="$BATS_TEST_TMPDIR/auth.log"
  awk 'BEGIN {
    for (i = 0; i < 300; i++) {
      printf "Jun 10 16:%02d:%02d webserv sshd[%d]: Connection closed by authenticating user root 203.0.113.%d port %d [preauth]\n", int(i / 60), i % 60, 1000 + i, i % 200 + 1, 40000 + i
      if (i % 10 == 0) printf "Jun 10 16:%02d:%02d webserv CRON[%d]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n", int(i / 60), i % 60, 5000 + i
    }
    for (i = 0; i < 12; i++) printf "Jun 10 17:00:%02d webserv sshd[%d]: Failed password for root from 198.51.100.9 port %d ssh2\n", i, 9000 + i, 50000 + i
  }' > "$log"
  run "$BL" --fail-level high -o json "$log"
  [ "$status" -eq 3 ]
  jq -e '.format == "auth_ssh" and .metrics.probes_preauth == "300" and
    any(.findings[]; .category == "brute-force")' <<< "$output"
}

# *--- Large JSON Samples ---*

check_large_json_sample() {
  local format=$1 metric=$2 expected_status=$3 record=$4
  local log="$BATS_TEST_TMPDIR/input.json" automatic
  # Keep all 180 lines inside the sample while exceeding a typical pipe buffer.
  awk -v record="$record" 'BEGIN {
    for (i = 0; i < 180; i++) printf "%s%1000s\n", record, ""
  }' > "$log"
  run "$BL" --strict --fail-level high -o json "$log"
  [ "$status" -eq "$expected_status" ]
  jq -e --arg fmt "$format" --arg metric "$metric" \
    '.format == $fmt and .metrics[$metric] == "180"' <<< "$output"
  automatic=$output
  run "$BL" --format "$format" --fail-level high -o json "$log"
  [ "$status" -eq "$expected_status" ]
  [ "$output" = "$automatic" ]
}

@test "large Wazuh JSON sample matches forced analysis" {
  check_large_json_sample wazuh_alerts total_alerts 3 '{"rule":{"level":10}}'
}

@test "large journald JSON sample matches forced analysis" {
  check_large_json_sample journald total_entries 0 '{"__REALTIME_TIMESTAMP":"1770000000000000","MESSAGE":"ready"}'
}

# *--- Generic Fallback ---*

@test "unrecognized content falls back to generic" {
  run bash -c "\"$BL\" -o json \"$FIXTURES/generic/mixed.log\" | jq -r .format"
  [ "$status" -eq 0 ]
  [ "$output" = "generic" ]
}

@test "--strict exits 2 when only the generic fallback matches" {
  run "$BL" --strict -o json "$FIXTURES/generic/mixed.log"
  [ "$status" -eq 2 ]
}

# *--- Format Override ---*

@test "--format generic forces the generic analyzer" {
  run bash -c "\"$BL\" --format generic -o json \"$FIXTURES/generic/clean.log\" | jq -r .format"
  [ "$status" -eq 0 ]
  [ "$output" = "generic" ]
}

@test "--format bypasses --strict detection failure" {
  run "$BL" --strict --format generic -o json "$FIXTURES/generic/mixed.log"
  [ "$status" -eq 0 ]
}

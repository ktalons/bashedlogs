# SSH attribution

How `bashedlogs` decides which address and host an SSH event belongs to, and where that can go wrong.

Brute-force windows are per source IP and destination host, with explicit
UTC offsets applied and file order kept for ties. Classic syslog has no year,
so set `BASHEDLOGS_ASSUME_YEAR` for older logs.

The client controls part of every sshd line, the username and the disconnect
text, so the source address comes only from sshd's own message. Position
decides, not the program tag, because relays and container runtimes rewrite
tags. Position-only matches show up as `position_only_ssh_events`, and
`--ssh-named-only` drops them.

`possible-compromise` needs an accepted login from one unambiguous peer after
enough named-producer failures on the same host and source IP. Producer names
are taken as the log states them, so treat it as a lead and confirm on the host.

## Known limits

- A host with native sshd failures is counted from those, not PAM. A mixed
  export with unmatched PAM failures from that host can undercount.
- For an SSH-only journal JSON export, use `--format auth_ssh` to get
  windowed correlation. `journalctl -o cat` has no timestamps, so it gives
  counts only.

## References

[OpenSSH auth logging](https://github.com/openssh/openssh-portable/blob/master/auth.c) ·
[RFC 5424](https://www.rfc-editor.org/rfc/rfc5424.html) ·
[journalctl output](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)

[Back to the documentation index](README.md)

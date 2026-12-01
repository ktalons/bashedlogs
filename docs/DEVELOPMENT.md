# Development

How to add a format, and the code notation the source files follow. The build, test, and Bash 4.0 commands are in the [README](../README.md#build-and-test).

## Adding a format

To add a format, drop one file in `lib/formats/` that calls
`register_format` and defines `<name>_detect` (reads `$SAMPLE`, echoes a
0-100 confidence) and `<name>_analyze <file>` (emits findings with
`report_add <severity> <category> <message> [key=value ...]`). Fixtures go in
`tests/fixtures/<name>/` via `tools/mkfixtures.sh`, so nothing real gets
committed.

## Code notation

Source files share one notation: a five-line banner header, `# *--- Section ---*`
headings, comments that say why, `NOTE:`/`WARN:`/`SECURITY:` markers, and
numbered `TODO-n` items listed at the top of the file. Leave ShellCheck
directives where they are, since inline ones apply to the next line only.
Repo specifics are in [CLAUDE.md](../CLAUDE.md).

Every claim in the README maps to a test in [CLAIMS.md](CLAIMS.md).

[Back to the documentation index](README.md)

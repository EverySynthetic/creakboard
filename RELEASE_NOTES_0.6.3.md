# Creakboard 0.6.3 (2026-11-02)

A small privacy fix on top of 0.6.2.

- **`scan --json` and `report --json` no longer print secrets that sit in a service or scheduled-job command line.** A raw `ExecStart=` or cron line can carry a
  token or password (for example `API_KEY=...`). If you paste scan output into a bug report, the secret used to go with it. Those lines now go through the same
  redaction Creakboard already uses for shell and agent files: the name stays, the value reads `<redacted>`. The baseline file on your computer and what
  Creakboard compares do not change, so nothing needs a new baseline.
- Notes for people who build on the connector: the AI notice text stays at its first version by default; a small test of the longer version made a local model
  call every routine item a problem, so it is only selectable (`CREAKBOARD_NOTICE=v2`) until a larger test says otherwise.
- Includes everything in 0.6.2 (Windows first-run fixes, AI connector, agents view).

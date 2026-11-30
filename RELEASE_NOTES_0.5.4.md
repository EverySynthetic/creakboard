# Creakboard 0.5.4 (release candidate, built 2026-10-24)

Update: run the install line again, `curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh`.

## New checks

- **Node.js.** On 21 October the Node.js project fixed ten vulnerabilities, four rated high, including CVE-2026-111497, a
  memory-corruption flaw in the Brotli decoder that can lead to remote code execution. Fixed in 22.23.4, 24.22.1 and
  26.12.1. Creakboard reads your installed version from the package manager first and then from marks in the program file.
  It never runs `node`. It looks at the system copy, `/usr/local`, and copies under nvm, Volta, fnm and pnpm. Node 20 and
  older, and the odd lines 21, 23 and 25, are reported as end of life. A pre-release of a patched version
  (`26.12.1-rc.1`) is reported as vulnerable, a symlinked or unreadable Node is reported as not visible instead of
  being dropped, and a distribution that may have backported the fix is reported as "can't confirm", not "fine".
  A home that is a symlink, a home that is not a directory, an unlistable `/home`, a passwd that is not a
  regular file, and accounts past the passwd or `/home` cap are reported as not visible for PHP, Ollama, Node
  and LiteLLM (one shared helper), never as a green skip or absent. Each scan shares one 1 GiB / 30 s
  read budget across Node and Ollama; remaining copies are not visible. A filesystem that rejects
  `SEEK_DATA` is read sequentially. Source: https://nodejs.org/en/blog/vulnerability/october-2026-security-releases
- **LiteLLM proxy bug** (CVE-2026-114612, GHSA-7hp6-4w63-5g45). Affected: 1.91.0 up to 1.100.4, 1.101.0 up to 1.101.3,
  1.102.0 up to 1.102.2, 1.103.0 up to 1.103.1, and 1.104.0rc1 up to 1.104.0rc2. Release candidates and `.post` releases
  inside those ranges are covered. Versions 1.87 to 1.90 are affected only when a UI-login setting is on, which a
  read-only scan cannot see, so they are not flagged. This is separate from the poisoned releases 1.82.7, 1.82.8 and
  1.107.0, which are still checked.

## Secrets stay out of output

An independent review found three ways a secret could survive into Creakboard's reports. All are fixed, and each has a test:

- **Underscore flags with a space:** `--api_key VALUE`, `--client_secret VALUE`, `--db_password VALUE`, `--private_key VALUE`
  were left visible. Only the `=` form was masked.
- **A quoted value with a space** whose closing quote fell past the length cap left its tail visible.
- **A token cut short by the length cap** (for example `sk-` plus fewer than sixteen characters) escaped the pattern.

Every place that shortens a command line now masks it first and cuts it afterwards.

## From an independent adversarial audit of the new checks (Argon, 9 findings, each with a passing test)

No false all-clear from a folder name (a Node binary is read for its own marks, never trusted by its directory name); no
false all-clear from a pre-release, a symlink, a binary larger than the read cap, or 32 empty directories hiding a
vulnerable copy; no false alarm on a patched Debian package whose changelog quotes an "incomplete fix"; `creakboard fix`
no longer describes a Node finding as a PHP one; Node 22 is no longer said to be affected by CVE-2026-105483, which the
Node.js project lists for 24 and 26 only.

## What is still true

Creakboard still keeps the raw service and cron command lines of your machine in its local baseline and in
`creakboard scan --json` output. Nothing leaves your machine, but **don't paste a raw scan into a public bug report.** A
migration that masks those lines too is planned (it changes what the baseline compares, so it needs care).

Linux only. The Windows version is in testing and is not part of this release.

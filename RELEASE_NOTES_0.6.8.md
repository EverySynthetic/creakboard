# Creakboard 0.6.8 (2026-11-20)

On top of 0.6.7. A deep review of how Creakboard reads the machine found places where something could hide or be
read wrong. All of them are fixed, each with a test. Linux only; the Windows beta stays 0.6.7.

## Things that could hide, now shown
- A vendor unit and an `/etc` override or drop-in of it are kept apart, so an override cannot hide behind the package file.
- Duplicate lines in passwd, group and authorized_keys are reported instead of merged away. An exact copy of a line
  scores as harmless; a second line with the same name but different content stays high.
- When a list is too long to read in full (passwd, group, authorized_keys, folders), the report says so.
- A symlinked unit, autostart or cron entry is a finding, not only a "could not see" line. Alias and mask links of
  systemd units are facts, not findings.
- `~/.ssh/authorized_keys2` is watched too (sshd reads it by default).
- The Debian/Ubuntu `at` spool (`/var/spool/cron/atjobs`) is watched.
- `.socket` and `.path` units are read, and `ExecCondition` / `ExecStopPre` lines count.

## Things that were read wrong, now read right
- uid `00` (and a uid past 32 bits that wraps round to 0) is root.
- Exec lines with spaces around `=` are read, in units and autostart files.
- sshd settings are read in sshd's own order (drop-ins at the Include line), stopping at `Match`.
- `/usr/sbin/nologin` is a no-login shell.
- Evidence shows every Exec line systemd runs for a unit.
- The matching `.pub` sentence no longer claims a key was made here.

## Safer by itself
- The ntfy token is not carried on to a redirect target.
- Two logbook writers at once cannot share a sequence number.
- The logbook note now says plainly what its chain can and cannot prove (no secret key).

## After you update
Your baseline now records the Creakboard version that wrote it. The first check after updating lists what 0.6.8 can
see that 0.6.7 could not, once, under "newly visible after updating". It never alerts or pushes for those. A real
change made at the same time (for example a new SSH key) still alerts as usual. See "After you update Creakboard" in
the README.

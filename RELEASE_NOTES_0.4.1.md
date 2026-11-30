# Sentinel (sentinel-watch) 0.4.1: standalone package

Status: alpha, Linux only, not published anywhere. The licence is a placeholder (see OPEN_QUESTIONS.md).

This release turns the in-house Sentinel 0.4.1 code into a package that a stranger can install and run. The scanning behaviour is
the same code that was merged in the house repository: the collectors, baseline, evidence, scoring, report, notify and doctor
modules were moved, not rewritten. The changes are listed below so they can be reviewed.

## What changed against the in-house copy

Packaging
- Flat modules (`scan`, `report`, `common`, ...) became one package, `sentinel_watch`, in a `src/` layout. Imports are now
  relative. The `sys.path` hack at the top of `scan.py` was removed.
- Command: `sentinel` (entry point `sentinel_watch.scan:main`). `python -m sentinel_watch` also works.
- `pyproject.toml`: name `sentinel-watch`, version 0.4.1 (the in-house `pyproject.toml` still said 0.4.0 while the code and notes
  were 0.4.1), no dependencies, setuptools backend, licence field is a marked placeholder, classifiers, readme.
- `requires-python` is `>=3.11`, not 3.9 (in-house) and not 3.10 (requested). Reason: `agent_collectors.py` imports `tomllib`,
  which exists from Python 3.11. A static check (vermin) of the source also reports 3.11 as the minimum. `sentinel doctor` now
  tests for 3.11 too.
- Added `sentinel --version` (it did not exist). Nothing else in the CLI changed.
- The classifier `Private :: Do Not Upload` is set on purpose: PyPI refuses such uploads, so the package cannot be published by
  accident before the licence and name are decided.
- Unit templates (`packaging/sentinel.service`, `packaging/sentinel.timer`): the hard-coded `ExecStart=%h/.local/bin/sentinel run`
  became `ExecStart=@SENTINEL_BIN@ run`, a placeholder to be filled in with `command -v sentinel`. The README reproduces both
  files; a test fails if the README and the files drift apart.
- `NOTICE.txt` was replaced by a licence placeholder (the old text was the "evaluation copy, all rights reserved, do not
  redistribute" notice for hand-picked testers).
- The install README (`packaging/README.md`) became the top-level `README.md`, rewritten. Claims that could not be reproduced
  were left out (see "Not carried over").

Private details removed from shipped code and tests
- `tests/test_stageb.py`: a test read `~/claude_home/sentinel/bakeoff/bakeoff.py`, a private file, and failed on any other
  machine. It now compares against `tests/fixtures/triage_reference.json`, a recorded copy of the reference prompt and schema.
- `src/sentinel_watch/triage.py` and `baseline.py`: docstrings and the constant `SYSTEM_BAKEOFF` mentioned the private bake-off
  file; reworded / renamed `SYSTEM_REFERENCE`. Prompt text unchanged.
- `tests/test_staged.py`: a private LAN address and ntfy port (redacted) became `192.168.1.50:8080` (still a private
  address, so the same rule is tested).
- `tests/test_sentinel.py`, `tests/test_stagec.py`: the fake user name used in fixtures was the owner's first name; now `dev`.
- `doctor.py` and `scan.py`: messages that pointed at `packaging/README.md` now point at the README.
- Copyright line naming the in-house organisation removed from `NOTICE.txt` (owner and licence are open decisions).
- A search of the whole tree found no hostnames, other LAN addresses, tokens or real secrets. The remaining token-like strings
  (`tk_SECRETTOKEN1234`, `sk-CANARY...`) are fake fixtures that test redaction.

Test harness
- Tests import `sentinel_watch` from `src/`. `SENTINEL_SRC` became `SENTINEL_ROOT` (project root). The four mutation scripts copy
  the package into a temporary tree with the same layout, break one guard, and require the tests to fail.
- Mock targets were renamed to the package paths. Two pyproject mutations were replaced by package-aware ones, and tests were added
  for `--version`, the unit placeholders and README/unit drift. Total: 427 tests (424 in-house).

## Verification (from a fresh clone, environment cleared, `HOME` pointing nowhere)

- `python3 -I -m unittest discover -s tests -p "test_*.py"`: 427 tests, OK (Python 3.14.8, Arch Linux). Also OK from the
  extracted sdist.
- Mutation guards: `mutation_sentinel.py` 49/49, `mutation_stageb.py` 170/170, `mutation_staged.py` 112/112,
  `mutation_stagec.py` 364/364 (695 guards in all; none "NOT DEMONSTRATED").
- Wheel installed in a fresh virtual environment and with pipx; `sentinel --version`, `doctor`, `--agents baseline`, `report`
  and `run` executed against a throwaway home and root with `--root`, `--state` and `HOME` all pointing into a temp tree. An audit
  hook on the interpreter recorded every file open, directory listing, socket and process event: nothing was read outside the
  temp tree, the Python environment and the standard library; the only writes were inside the state folder; no network event; no
  subprocess.

## Not carried over

- The in-house notes said custom git hook paths (`core.hooksPath`) are not scanned; the code does scan them (verified with a
  fake tree), so that line was not repeated.
- The in-house install text claimed Python 3.9+ and 397 tests; both were out of date.

## Not done / not verified

- Only Python 3.14 was run. 3.11 to 3.13 are claimed from static analysis, not from running.
- Only Arch Linux. No Debian/Ubuntu/Fedora, WSL2, macOS or Windows run.
- `tests/check_unit_visibility.py` (needs `systemd-run --user` and scans the real machine) was not run, because it touches the
  real home. The unit's option list is unchanged from the in-house file apart from the placeholder.
- No run against a real `/` of a second machine.
- The systemd units were not installed or started.

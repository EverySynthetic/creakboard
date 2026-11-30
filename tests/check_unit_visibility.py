"""Run the packaged creakboard.service limits for real under systemd and demand the same view as an unsandboxed run.

Not part of the unit tests (needs a working `systemd-run --user`). Run it by hand:   python3 tests/check_unit_visibility.py
It baselines into a THROWAWAY state dir, scans once plainly and once under the unit's properties, and fails if the limited run
reports more than a couple of extra changes (listener churn). This is the check that would have caught 39 phantom findings.
Exit 0 pass, 1 fail, 77 skipped (no user systemd).
"""
import os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
UNIT = Path(os.environ.get("CREAKBOARD_UNIT") or SRC / "packaging" / "creakboard.service")
SKIP = ("Type", "ExecStart", "SuccessExitStatus", "Description")
TOLERANCE = 2


def unit_props():
    out, sect = [], None
    for line in UNIT.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"\[(.+)\]$", line)
        if m:
            sect = m.group(1)
            continue
        if sect == "Service" and "=" in line and line.split("=", 1)[0] not in SKIP:
            out.append(line)
    return out


def findings(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    head = re.search(r"CREAKBOARD REPORT: (\d+) change", r.stdout + r.stderr)
    return int(head.group(1)) if head else (0 if "no changes" in (r.stdout + r.stderr).lower() else None), r


def main():
    if not shutil.which("systemd-run") or subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True).returncode > 1 and \
            subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True).returncode != 0:
        print("SKIP: no user systemd session")
        return 77
    # under $HOME, not /tmp: a unit with PrivateTmp would not see a /tmp state dir and fail for the wrong reason
    cache = Path.home() / ".cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    state = tempfile.mkdtemp(prefix="creakboard-visibility-", dir=str(cache))
    try:
        boot = "import sys; sys.path.insert(0, %r); from sentinel_watch.scan import main; sys.exit(main(sys.argv[1:]))" % str(SRC / "src")
        py = [sys.executable, "-I", "-c", boot, "--state", state]
        b = subprocess.run(py + ["--agents", "baseline"], capture_output=True, text=True, timeout=300)
        if b.returncode != 0:
            print("FAIL: could not baseline:", b.stderr[-200:])
            return 1
        plain, _ = findings(py + ["report"])
        pargs = [a for p in unit_props() for a in ("-p", p)]
        limited, r = findings(["systemd-run", "--user", "--wait", "-q", "-P", "--collect", *pargs, *py, "report"])
        print(f"plain run: {plain} change(s)   under the unit's properties ({len(pargs)//2}): {limited} change(s)")
        if plain is None or limited is None:
            print("FAIL: could not read a report header"); print(r.stdout[-300:], r.stderr[-300:]); return 1
        if limited > plain + TOLERANCE:
            print(f"FAIL: the limited run sees {limited - plain} extra change(s); the unit hides something the scanner needs")
            return 1
        print("PASS: the unit's limits do not blind the scan")
        return 0
    finally:
        shutil.rmtree(state, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

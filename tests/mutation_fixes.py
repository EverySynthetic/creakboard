"""Mutation demonstration for creakboard fix. Disable ONE refusal, backup, undo or re-check guard in a temp copy;
tests/test_fixes.py must FAIL. A guard the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
The copy holds every module, advisories.json and the README. An UNMUTATED copy must pass first.
Run: python3 -I tests/mutation_fixes.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_fixes.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "src/sentinel_watch/advisories.json", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f


M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


FX, SCN, RDM = "fixes.py", "scan.py", "README.md"
m("f05_debian_ini_paths_are_prefixes", FX, '        return list((table or {}).get("php_ini") or []) + advisories.php_ini_versioned(root, table or {})', '        return list((table or {}).get("php_ini") or [])')
m("debian_layout_upload_not_written", FX, "    if versions:  # Debian/Ubuntu: a drop-in", "    if False:  # Debian/Ubuntu: a drop-in")
m("upload_drop_in_only_for_arch_php", FX, "    if not versions and not pacman:  # only Arch", "    if False:  # only Arch")

# ------------------------------------------------------------------ confirmation and who may apply
m("yes_requires_only", FX, "if yes and not only:  # --yes only together with --only",
  "if False and not only:  # --yes only together with --only")
m("undo_is_not_combined", FX, "if undo_id and (yes or only):  # --undo is not combined with --yes or --only",
  "if False and (yes or only):  # --undo is not combined with --yes or --only")
m("empty_answer_is_not_yes", FX, 'return str(answer or "").strip().lower() in ("y", "yes")', "return True")
m("not_root_does_not_apply", FX,
  'if offer.get("needs_root") and _euid() != 0:  # not root: do not apply and do not call the runner',
  'if False and _euid() != 0:  # not root: do not apply and do not call the runner')
m("fake_root_does_not_call_the_runner", FX, "if RUNNER is None and not _real_root(root):",
  "if False and not _real_root(root):")
m("refused_command_does_not_call_the_runner", FX,
  'return "command_refused", None, "", ""  # do not call the runner',
  'return None, 0, "", ""  # do not call the runner')
m("runner_has_no_shell", FX, "shell=False, check=False, creationflags=procs.NO_WINDOW)", "shell=True, check=False, creationflags=procs.NO_WINDOW)")
m("runner_gives_no_stdin", FX, "stdin=subprocess.DEVNULL, capture_output=True", "capture_output=True")
m("runner_scrubs_environment", FX, "env=dict(FIX_ENV)", "env=None")
m("runner_has_timeout", FX, "timeout=timeout, env=dict(FIX_ENV)", "timeout=None, env=dict(FIX_ENV)")
m("final_gate_refuses_ollama_curl_and_urls", FX, "return False  # ollama, curl and any url stay refused",
  "return True  # ollama, curl and any url stay refused")
m("package_name_rejects_a_semicolon", FX, r'PKG_FIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,40}\Z")',
  r'PKG_FIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-;]{0,40}\Z")')
m("package_name_rejects_a_trailing_newline", FX, r'PKG_FIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,40}\Z")',
  r'PKG_FIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,40}$")')
m("distro_version_rejects_a_trailing_newline", FX, r'(?:-[A-Za-z0-9.+~_]+){0,8}\Z")', r'(?:-[A-Za-z0-9.+~_]+){0,8}$")')
m("fix_id_rejects_a_trailing_newline", FX, r'ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,80}\Z")', r'ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,80}$")')
m("distro_version_allows_an_el_underscore", FX, r'(?:-[A-Za-z0-9.+~_]+){0,8}\Z")', r'(?:-[A-Za-z0-9.+~]+){0,8}\Z")')
m("distro_version_does_not_backtrack", FX, r'(?:[+~._][A-Za-z0-9.+~_]*)?(?:-[A-Za-z0-9.+~_]+){0,8}\Z")',
  r'(?:[+~._][A-Za-z0-9.+~_]*|-[A-Za-z0-9.+~_]+){0,8}\Z")')
m("package_undo_keeps_the_distro_version", FX, "ver = _recorded_version(row, pkg)", 'ver = _fmt_version(row.get("version"))')
m("unseen_debian_changelog_still_records_the_version", FX,
  'elif prod.get("reason") in UNSEEN_DISTRO_NOTE:',
  'elif False and prod.get("reason") in UNSEEN_DISTRO_NOTE:')
m("changelog_without_the_installed_version_still_offers_the_update", FX,
  '"distro_changelog_version_missing": " The distro changelog found',
  '"distro_changelog_version_mis_sing": " The distro changelog found')
m("distro_version_rejects_a_leading_dash", FX,
  r'r"^(?:\d+:)?\d{1,4}(?:\.\d{1,4}){2}',
  r'r"^-?(?:\d+:)?\d{1,4}(?:\.\d{1,4}){2}')
m("distro_version_rejects_shell_metacharacters", FX,
  r"(?:[+~._][A-Za-z0-9.+~_]*)?(?:-[A-Za-z0-9.+~_]+){0,8}\Z",
  r".{0,40}\Z")
m("distro_version_is_capped", FX,
  "isinstance(ver, str) and len(ver) <= 64 and VER_FIX.match(ver) is not None",
  "isinstance(ver, str) and VER_FIX.match(ver) is not None")
m("rpm_nevra_keeps_the_revision", FX,
  'if pkg and body.startswith(pkg + "-"):',
  'if False and body.startswith(pkg + "-"):')

# ------------------------------------------------------------------ what is allowed to act
m("end_of_life_does_not_act", FX, "acts=False,  # end of life: do not upgrade the branch",
  "acts=True,  # end of life: do not upgrade the branch")
m("manual_steps_do_not_act", FX, "acts=False,  # not package-managed: print the steps, do not act",
  "acts=True,  # not package-managed: print the steps, do not act")
m("undo_record_before_the_package_command", FX, [
    ("    if not _save_record(state, record):  # backup and undo record before the package command\n"
     "        return _result(offer, False, reason=\"undo_not_written\")\n"
     "    ok, why = _run_actions(root, offer[\"actions\"])",
     "    ok, why = _run_actions(root, offer[\"actions\"])\n"
     "    if not _save_record(state, record):  # backup and undo record before the package command\n"
     "        return _result(offer, False, reason=\"undo_not_written\")"),
], None)
m("symlink_is_not_quarantined", FX, 'if fact.get("sha_status") == "link":  # symlink: not followed and not quarantined',
  'if fact.get("sha_status") == "never":  # symlink: not followed and not quarantined')
m("plan_leaves_an_oversize_file", FX,
  "if isinstance(size, int) and size > QUARANTINE_MAX:  # too large: leave the original in place",
  "if isinstance(size, int) and size < QUARANTINE_MAX:  # too large: leave the original in place")
m("apply_leaves_an_oversize_file", FX,
  "if info[1].st_size > QUARANTINE_MAX:  # leave the original in place; do not delete and do not truncate",
  "if info[1].st_size < QUARANTINE_MAX:  # leave the original in place; do not delete and do not truncate")
m("hostile_path_is_outside_the_prefix", FX, "return True  # outside a configured prefix",
  "return False  # outside a configured prefix")
m("changed_files_are_not_quarantined", FX, 'if change.get("status") != "new":  # changed files are not quarantined',
  "if False:  # changed files are not quarantined")
m("no_baseline_does_not_quarantine", FX, "changes = []  # no baseline: do not quarantine existing files",
  'changes = advisories.compare(old.get("advisory_files") or [], files)  # no baseline: do not quarantine existing files')
m("bind_only_when_exposure_is_true", FX,
  'if product == "ollama" and prod.get("exposure") is True:  # bind only when exposure was checked and it is exposed',
  'if product == "ollama" and prod.get("exposure") is not False:  # bind only when exposure was checked and it is exposed')
m("upload_progress_already_off_is_not_offered", FX,
  'mitigation in ("on", "absent", advisories.NV):  # not when upload progress is already off, and not for end of life',
  'mitigation in ("on", "absent", advisories.NV, "off"):  # not when upload progress is already off, and not for end of life')

# ------------------------------------------------------------------ a re-check is not a pass we cannot make
m("open_listener_is_still_vulnerable", FX, "passed = exposed is False  # drop-in text alone is not a pass",
  "passed = True  # drop-in text alone is not a pass")
m("not_visible_is_still_vulnerable", FX, 'return STILL, "not_visible"  # a pass would be a claim we cannot make',
  'return PASSES, ""  # a pass would be a claim we cannot make')
m("dnf_undo_downgrades", FX, 'return ["dnf", "downgrade", "-y", f"{pkg}-{ver}"]',
  'return ["dnf", "upgrade", "-y", f"{pkg}-{ver}"]')
m("apt_undo_is_not_only_upgrade", FX, 'return ["apt-get", "install", "-y", f"{pkg}={ver}"]',
  'return ["apt-get", "install", "-y", "--only-upgrade", f"{pkg}={ver}"]')
m("user_unit_does_not_need_root", FX, "needs_root = False  # a user unit drop-in does not need root",
  "needs_root = True  # a user unit drop-in does not need root")
m("quarantine_directory_is_0700", FX, "os.chmod(path, 0o700)  # quarantine directory is mode 0700",
  "os.chmod(path, 0o755)  # quarantine directory is mode 0700")
m("fix_log_is_0600", FX, "os.chmod(path, 0o600)  # fix.log is mode 0600",
  "os.chmod(path, 0o644)  # fix.log is mode 0600")
m("web_quarantine_does_not_restart", FX, "False,  # web quarantine does not restart the web server",
  "True,  # web quarantine does not restart the web server")
m("undo_does_not_overwrite", FX,
  'if _present(root, rel):\n            return False, "undo_refused_target_exists"  # do not overwrite',
  'if False and _present(root, rel):\n            return False, "undo_refused_target_exists"  # do not overwrite')
m("unlink_failure_keeps_both_copies", FX,
  'return _result(offer, False, recheck=STILL, reason="unlink_failed")  # both copies remain',
  'return _result(offer, True, recheck=PASSES, reason="")  # both copies remain')
m("fix_uses_the_root_guard", SCN, 'if a.cmd in ("baseline", "run", "fix", "watch") or (a.cmd == "keys"',
  'if a.cmd in ("baseline", "run", "watch") or (a.cmd == "keys"')
m("readme_confirms_one_remedy", RDM, "`creakboard fix` confirms one remedy at a time",
  "`creakboard fix` applies every remedy")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=120).returncode


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    with tempfile.TemporaryDirectory() as d:
        write_tree(d, base)
        assert run(d) == 0, "the unmutated copy must pass"
    print("=== BASELINE: passes (source and an unmutated copy) ===")
    names = [x[0] for x in M]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    bad = 0
    only = set(sys.argv[1:])
    for name, f, pairs in M:
        if only and name not in only:
            continue
        text = base[f]
        ok = True
        for find, repl in pairs:
            if text.count(find) != 1:
                print(f"GUARD {name}: PATTERN {'NOT FOUND' if text.count(find) == 0 else 'AMBIGUOUS'} (fix the mutation)")
                ok = False
                break
            text = text.replace(find, repl)
        if not ok:
            bad += 1
            continue
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, base, f, text)
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    shown = len(M) if not only else sum(1 for n, _, _ in M if n in only)
    print(f"\n{shown - bad}/{shown} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

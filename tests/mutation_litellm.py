"""Mutation demonstration for the three exact LiteLLM releases. Disable ONE guard in a temp copy; tests/test_litellm.py must
FAIL. A guard the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero. An UNMUTATED copy must pass first.
Run: python3 -I tests/mutation_litellm.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_litellm.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "src/sentinel_watch/advisories.json", "pyproject.toml", "packaging/creakboard.service", "packaging/creakboard.timer", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f


M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


AD, FX, SC, RP, UI, RDM, JS = ("advisories.py", "fixes.py", "scan.py", "report.py", "ui_text.py", "README.md",
                               "src/sentinel_watch/advisories.json")

# The table is the source of the names. A hardcoded copy in the test must disagree when the table changes.
# 11-02: say "nothing to check" when there was nothing to look in; name image metadata only when a store was read
m("litellm_none_phrase", AD, '    elif not prefixes and not site_blocked and image_state == "none":', '    elif False:')
m("image_none_state", AD, '    if all(x == "absent" for x in seen):\n        return hits, nvs, "none"', '    if False:\n        return hits, nvs, "none"')
m("json_dist_info", JS, '"litellm-1.82.7.dist-info"', '"litellm-1.0.0.dist-info"')
m("json_advisory", JS, '"advisory": "GHSA-92x9-889m-jgmw"', '"advisory": "GHSA-0000-0000-0000"')
m("older_named_releases_ignored", AD, 'if entry in named and kind in ("dir", "link"):',
  'if entry == "litellm-1.107.0.dist-info" and kind in ("dir", "link"):')
m("json_digest", JS, '"image_digest": "sha256:1bbcb1443bc962e45f5aad53fe3d2c30600e0379715fb6c664cdd3ac126c339e"',
  '"image_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"')
m("json_pin", JS, '"pin": "litellm==1.106.2"', '"pin": "litellm==9.9.9"')
m("bad_row_is_not_visible", AD, "    spec = _litellm_spec(table)\n    if spec is None:\n",
  "    spec = _litellm_spec(table)\n    if False and spec is None:\n")

# Release, cook.pth, sitecustomize.py.
m("other_version_recorded_as_the_release", AD,
  'info["others"].append(entry[len("litellm-"):-len(".dist-info")])',
  'info["poison"].append({"path": path, "kind": kind, "size": int(got.st_size)})')
m("cook_dropped", AD, 'elif entry == spec["cook"] and kind in ("file", "link"):',
  'elif False and entry == spec["cook"] and kind in ("file", "link"):')
m("sitecustomize_always_counts", AD, "        if beside:\n", "        if True:\n")
m("sitecustomize_never_counts", AD, "        if beside:\n", "        if False:\n")
m("cook_scored_as_a_gone_footprint", AD,
  'hits.append({"rule": RULE_COOK, "path": row["path"], "phrase": PHRASE_LITELLM_COOK})',
  'hits.append({"rule": "advisory_footprint_gone", "path": row["path"], "phrase": PHRASE_LITELLM_COOK})')

# Images: full digest, unreadable is not a miss, a large file is not read in part.
m("digest_prefix_matches", AD, "    if digest in text.lower():\n", "    if digest[:12] in text.lower():\n")
m("digest_case_must_not_matter", AD, "    if digest in text.lower():\n", "    if digest in text:\n")
m("unreadable_docker_blob_is_a_miss", AD,
  '''    if st == "absent":
        return "miss"
    nvs.append(_nv("litellm_image", blob, "symlink" if why == "symlink" else "image_metadata_unreadable"))
    return "blocked"
''',
  '''    if st == "absent":
        return "miss"
    return "miss"
''')
m("large_image_list_is_read", AD, "    if stt.st_size > IMAGE_BYTES:\n", "    if False and stt.st_size > IMAGE_BYTES:\n")
m("image_clear_suffix_dropped", AD, "        return phrase + IMAGE_CLEAR_SUFFIX\n", "        return phrase\n")

# Where it looks, and what an unreadable path is allowed to say.
m("dir_cap_slices_names", AD,
  '''    if len(names) > LITELLM_DIR_CAP:
        nvs.append(_nv("litellm_site", rel, "item_cap"))
    info = {"poison": [], "others": [], "cook": [], "site_custom": []}
''',
  '''    if len(names) > LITELLM_DIR_CAP:
        nvs.append(_nv("litellm_site", rel, "item_cap"))
    names = names[:LITELLM_DIR_CAP]
    info = {"poison": [], "others": [], "cook": [], "site_custom": []}
''')
m("symlink_site_is_silent", AD,
  '''                    if st == NV:
                        nvs.append(_nv("litellm_site", rel, why or "unreadable"))
                    continue
''',
  '''                    if st == NV and why != "symlink":
                        nvs.append(_nv("litellm_site", rel, why or "unreadable"))
                    continue
''')
m("dist_packages_not_searched", AD, 'for leaf in ("site-packages", "dist-packages"):', 'for leaf in ("site-packages",):')
m("dotvenv_not_searched", AD, 'CHEAP_VENV_NAMES = (".venv", "venv")', 'CHEAP_VENV_NAMES = ("venv",)')
m("user_site_not_searched", AD, '        add_lib(f"{home}/.local/lib")\n', "")
m("absent_says_the_release_was_found", AD,
  'phrase, verdict, version = PHRASE_LITELLM_ABSENT, "absent", ""',
  'phrase, verdict, version = PHRASE_LITELLM_POISON, "absent", ""')
m("unreadable_sites_say_absent", AD, "    elif site_blocked and not prefixes:\n", "    elif False and site_blocked and not prefixes:\n")
m("litellm_home_gaps_are_not_absent", AD,
  '    return apply_home_gaps({"product": product, "not_visible": nvs, "hits": hits, "cook": cooks,',
  '    return {"product": product, "not_visible": nvs, "hits": hits, "cook": cooks,')
m("collect_runs_docker", AD,
  '''    """Current-state LiteLLM facts. A found footprint is a hit. Absence is a phrase plus any path that could not be read."""
    table = table if table is not None else load_table()
''',
  '''    """Current-state LiteLLM facts. A found footprint is a hit. Absence is a phrase plus any path that could not be read."""
    subprocess.run(["docker", "images"], shell=True)
    table = table if table is not None else load_table()
''')

# Report words, the page sentence, and the score written in the README.
m("cook_phrase_dropped", RP, '"cook.pth found in site-packages",\n', "")
m("not_a_service_collapsed", AD, 'if value in ("exposed", "not_exposed", "not_a_service", NV):',
  'if value in ("exposed", "not_exposed", NV):')
m("page_reason_deleted", UI, '    "site_packages_unreadable": "a Python site-packages folder could not be read",\n', "")
m("family_ignores_litellm", UI, '        if t.startswith("litellm"):\n            return "litellm"\n',
  '        if False and t.startswith("litellm"):\n            return "litellm"\n')
m("advice_pin_changed", UI, "The vendor pin is litellm==1.106.2.", "The vendor pin is litellm==9.9.9.")
m("readme_cook_row_lowered", RDM, "| `advisory_litellm_cook` | high | 75 |", "| `advisory_litellm_cook` | low | 25 |")
m("json_proxy_starts_at_1_91_0", JS, '"from": "1.91.0"', '"from": "1.87.0"')
m("json_proxy_rc1_range", JS, '"from": "1.104.0rc1", "before": "1.104.0rc2"', '"from": "1.104.0rc2", "before": "1.104.0"')
m("proxy_rc_of_from_is_in_range", AD,
  "        if start[3] == 1 and start[4] == 0:\n            start = (start[0], start[1], start[2], 0, 0)",
  "        if False:\n            start = (start[0], start[1], start[2], 0, 0)")
m("missing_proxy_is_table_missing", AD,
  '    spec["proxy"] = _proxy_spec(table.get("litellm") if isinstance(table, dict) else None)\n    if spec["proxy"] is None:\n        return _litellm_empty("table_missing")',
  '    spec["proxy"] = _proxy_spec(table.get("litellm") if isinstance(table, dict) else None)')
m("proxy_range_is_not_scanned", AD,
  '            if fixed:\n                info["proxy"].append({"path": path, "version": other_ver, "fixed": fixed})',
  '            if False:\n                info["proxy"].append({"path": path, "version": other_ver, "fixed": fixed})')
m("proxy_ranks_as_other_version", AD,
  '        phrase, verdict, version = PHRASE_LITELLM_PROXY, "vulnerable", ", ".join(row["version"] for row in proxy_rows)',
  '        phrase, verdict, version = PHRASE_LITELLM_OTHER, "other_version", ", ".join(row["version"] for row in proxy_rows)')
m("readme_proxy_row_lowered", RDM, "| `advisory_litellm_proxy` | high | 75 |", "| `advisory_litellm_proxy` | low | 25 |")

# Quarantine stays on cook.pth, inside the searched sites, and the pin is not a pip command.
m("basename_not_checked", FX, 'if rel is None or os.path.basename(rel) != "cook.pth":', "if rel is None:")
m("prefixes_are_etc", FX, '    if remedy == "litellm_cook_quarantine":\n        return advisories.site_package_dirs(root)\n',
  '    if remedy == "litellm_cook_quarantine":\n        return ["etc"]\n')
m("note_runs_pip", AD, '"Removing the package is your decision. Creakboard does not run pip. Source: "',
  '"Removing the package is your decision. Creakboard does not run pip. pip install litellm==1.106.2. Source: "')
m("pin_offer_acts", FX, '    if remedy == "litellm_pin":\n        return _result(offer, False, reason="does_not_act")\n',
  '    if False and remedy == "litellm_pin":\n        return _result(offer, False, reason="does_not_act")\n')

# Current state: a hit is a finding once a baseline exists, and not a finding before that.
m("scan_omits_litellm_findings", SC,
  '''        for f in advisories.litellm_findings(litellm):
            f["severity"] = scoring.score(f)
            adv_findings.append(f)
''', "")
m("no_baseline_emits_the_finding", SC, "    if warning is not None:\n        findings = []\n",
  "    if warning is not None:\n        findings = advisories.litellm_findings(litellm)\n")
m("cook_move_is_not_a_pass_while_the_release_stays", "fixes.py", '        if got.get("recheck") == PASSES and _litellm_release_left(root):', "        if False:")
m("release_left_sees_the_release", "fixes.py", '    if any(isinstance(h, dict) and h.get("rule") == "advisory_litellm_release" for h in got.get("hits") or []):', "    if False:")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=180).returncode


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

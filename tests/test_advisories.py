"""October 2026 PHP and Ollama advisory checks. Versions, exposure, footprints and every not_visible path come from
fixtures and a fake command runner. Nothing here executes ollama, sends a request, or reads this machine's package database.
Run: python3 -I tests/test_advisories.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import contextlib, errno, inspect, io, json, os, stat, subprocess, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import advisories as A  # noqa: E402
from sentinel_watch import common as C  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import scoring as SC  # noqa: E402

TABLE = A.load_table()
BANNED = ("safe", "clean", "protected", "not compromised")


def fact(family, path, sha="a", **kw):
    row = {"kind": "advisory_file", "status": "ok", "family": family, "path": path, "name": path.rsplit("/", 1)[-1],
           "size": 3, "mtime_ns": 1, "sha256": sha, "sha_status": "ok", "upload_like": False,
           "auto_prepend": "", "auto_append": "", "upload_progress": "absent"}
    row.update(kw)
    return row


def nv(family, source, reason):
    return {"kind": "advisory_file", "status": "not_visible", "family": family, "source": source, "reason": reason}


def classified(product, text):
    ver = A.parse_version(text)
    return ver, A.classify_version(product, ver, TABLE, raw=text)


def findings_for(product, text, exposure):
    ver, cl = classified(product, text)
    prod = {"product": product, "verdict": cl["verdict"], "phrase": cl["phrase"], "cves": cl["cves"],
            "exposure": exposure, "version": ver, "source": "test"}
    return cl, A.version_findings({"products": [prod]})


def scored_rule(product, text, exposure):
    cl, found = findings_for(product, text, exposure)
    if not found:
        return cl, None, None
    return cl, found[0]["fact"]["rule"], SC.score(found[0])


def one_change(old, new):
    ch = A.compare(old, new)
    assert len(ch) == 1, ch
    f = A.to_finding(ch[0])
    return ch[0], f, SC.score(f)


def touch(root, rel, data=b"x"):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    p.write_bytes(data)
    return p


class TestVersions(unittest.TestCase):
    def test_table_loads_and_names_the_advisories(self):
        self.assertEqual(TABLE["version"], 1)
        self.assertEqual(TABLE["checked"], "2026-10-30")
        ids = [row["id"] for row in TABLE["ollama"]["advisories"]]
        self.assertEqual(ids, ["CVE-2026-103663", "CVE-2026-108836", "CVE-2026-7482"])
        self.assertEqual(TABLE["php"]["cves"], ["CVE-2026-109618", "CVE-2026-109619"])

    def test_parse_accepts_package_strings_and_rejects_two_components(self):
        self.assertEqual(A.parse_version("2:8.4.26-1"), (8, 4, 26))
        self.assertEqual(A.parse_version("ollama 0.32.14-1"), (0, 32, 14))
        self.assertEqual(A.parse_version("php-8.4.26-1.fc43"), (8, 4, 26))
        self.assertEqual(A.parse_version("26.12.1rc1-1"), (26, 12, 1))
        self.assertFalse(A.is_prerelease("2:8.4.26-1"))
        self.assertFalse(A.is_prerelease("php-8.4.26-1.fc43"))
        self.assertTrue(A.is_prerelease("26.12.1rc1-1"))
        self.assertTrue(A.is_prerelease("26.12.1-rc.1"))
        self.assertTrue(A.is_prerelease("8.4.27~rc1-1"))
        self.assertIsNone(A.parse_version("8.4"))
        self.assertIsNone(A.parse_version(""))
        self.assertIsNone(A.parse_version("no version"))

    def test_php_branch_boundaries(self):
        for text, verdict, phrase in (
            ("8.4.26", "vulnerable", "vulnerable version installed (fixed in 8.4.27)"),
            ("8.4.27", "not_affected", A.PHRASE_OK),
            ("8.5.11", "vulnerable", "vulnerable version installed (fixed in 8.5.12)"),
            ("8.5.12", "not_affected", A.PHRASE_OK),
            ("8.3.35", "vulnerable", "vulnerable version installed (fixed in 8.3.36)"),
            ("8.3.36", "not_affected", A.PHRASE_OK),
            ("8.2.34", "vulnerable", "vulnerable version installed (fixed in 8.2.35)"),
            ("8.2.35", "not_affected", A.PHRASE_OK),
        ):
            _, cl = classified("php", text)
            self.assertEqual((text, cl["verdict"], cl["phrase"]), (text, verdict, phrase), text)
            if verdict == "vulnerable":
                self.assertEqual(cl["cves"], ["CVE-2026-109618", "CVE-2026-109619"])

    def test_php_8_1_is_end_of_life_not_vulnerable_for_certain(self):
        for text in ("8.1.33", "8.1.0", "8.0.30", "7.4.33"):
            _, cl = classified("php", text)
            self.assertEqual(cl["verdict"], "end_of_life", text)
            self.assertEqual(cl["phrase"], "end of life: check your vendor's backport")
            self.assertNotIn("vulnerable", cl["phrase"])

    def test_php_unknown_branch_is_not_visible(self):
        for text in ("8.6.0", "9.0.1"):
            _, cl = classified("php", text)
            self.assertEqual((cl["verdict"], cl["phrase"]), ("not_visible", "version_not_in_table"), text)
            _, found = findings_for("php", text, True)
            self.assertEqual(found, [])

    def test_ollama_boundaries(self):
        expect = {
            "0.34.1": ("vulnerable", "vulnerable version installed (fixed in 0.34.2)", ["CVE-2026-108836"]),
            "0.34.0": ("vulnerable", "vulnerable version installed (fixed in 0.34.2)", ["CVE-2026-108836"]),
            "0.34.2": ("vulnerable", "vulnerable version installed (fixed in 0.35.0)", ["CVE-2026-103663"]),
            "0.34.99": ("vulnerable", "vulnerable version installed (fixed in 0.35.0)", ["CVE-2026-103663"]),
            "0.35.0": ("not_affected", A.PHRASE_OK, []),
            "0.32.14": ("reported", "reported affected (fixed in 0.34.2); range below 0.34.0 is unclear", ["CVE-2026-108836"]),
            "0.33.99": ("reported", "reported affected (fixed in 0.34.2); range below 0.34.0 is unclear", ["CVE-2026-108836"]),
            "0.17.1": ("reported", "reported affected (fixed in 0.34.2); range below 0.34.0 is unclear", ["CVE-2026-108836"]),
        }
        for text, (verdict, phrase, cves) in expect.items():
            _, cl = classified("ollama", text)
            self.assertEqual((text, cl["verdict"], cl["phrase"], cl["cves"]), (text, verdict, phrase, cves))

    def test_0_17_0_is_vulnerable_and_also_reported(self):
        _, cl = classified("ollama", "0.17.0")
        self.assertEqual(cl["verdict"], "vulnerable")
        self.assertTrue(cl["phrase"].startswith("vulnerable version installed (fixed in 0.17.1)"))
        self.assertIn("; also reported affected (fixed in 0.34.2); range below 0.34.0 is unclear", cl["phrase"])
        self.assertEqual(cl["cves"], ["CVE-2026-108836", "CVE-2026-7482"])

    def test_not_affected_and_not_visible_are_not_findings(self):
        for product, text, exposure in (("ollama", "0.35.0", True), ("php", "8.4.27", False), ("php", "8.6.0", None)):
            _, found = findings_for(product, text, exposure)
            self.assertEqual(found, [], (product, text))

    def test_missing_table_is_not_visible(self):
        self.assertIsNone(A.load_table(str(Path(SRC) / "no-such-advisories.json")))
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "advisories.json"
            bad.write_text("{")
            self.assertIsNone(A.load_table(bad))
            bad.write_text('{"version": 2, "php": {}, "ollama": {}}')
            self.assertIsNone(A.load_table(bad))

    def test_worst_picks_the_worse_version_and_does_not_invent_a_conflict(self):
        rows = [
            {"verdict": "not_affected", "phrase": A.PHRASE_OK, "cves": [], "version": (8, 4, 27)},
            {"verdict": "vulnerable", "phrase": "vulnerable version installed (fixed in 8.4.27)", "cves": ["CVE-2026-109618"], "version": (8, 4, 26)},
        ]
        self.assertEqual(A.worst(rows)["version"], (8, 4, 26))
        self.assertEqual(A.worst(rows)["verdict"], "vulnerable")


class TestExposure(unittest.TestCase):
    def test_loopback_and_unspecified_addresses(self):
        self.assertTrue(A._loopback("127.0.0.1"))
        self.assertTrue(A._loopback("::1"))
        self.assertTrue(A._loopback("::ffff:127.0.0.1"))
        self.assertFalse(A._loopback("0.0.0.0"))
        self.assertFalse(A._loopback("::"))
        self.assertIsNone(A._loopback("unparsable"))
        self.assertIsNone(A._loopback(""))

    def test_ollama_host_values(self):
        self.assertEqual(A.parse_ollama_host(""), (None, None))
        self.assertEqual(A.parse_ollama_host('Environment="OLLAMA_HOST=127.0.0.1:11434"'), (False, 11434))
        self.assertEqual(A.parse_ollama_host("OLLAMA_HOST=0.0.0.0:11434"), (True, 11434))
        self.assertEqual(A.parse_ollama_host("OLLAMA_HOST=[::]:11434"), (True, 11434))
        self.assertEqual(A.parse_ollama_host("OLLAMA_HOST=127.0.0.1"), (False, 11434))
        exposed, port = A.parse_ollama_host("OLLAMA_HOST=not-a-host")
        self.assertIsNone(exposed)  # a hostname is not resolved and is not called exposed
        self.assertEqual(port, 11434)
        self.assertEqual(A.parse_ollama_host("OLLAMA_HOST=localhost")[0], None)
        self.assertIs(A.parse_ollama_host("OLLAMA_HOST=192.168.1.5:11434")[0], True)
        self.assertEqual(A.parse_ollama_host("OLLAMA_HOST=127.0.0.1:nope"), (None, None))

    def test_non_loopback_11434_is_exposed_even_when_the_process_is_not_visible(self):
        listeners = [{"address": "::", "port": 11434, "process": "not_visible"}]
        self.assertIs(A.exposure_ollama(listeners, ""), True)
        self.assertIs(A.exposure_ollama([{"address": "127.0.0.1", "port": 11434, "process": "ollama"}], ""), False)
        self.assertIs(A.exposure_ollama([{"address": "0.0.0.0", "port": 9, "process": "ollama"}], ""), True)

    def test_empty_listeners_were_checked_and_a_missing_list_was_not(self):
        self.assertIs(A.exposure_ollama([], ""), False)
        self.assertIsNone(A.exposure_ollama(None, ""))
        self.assertIsNone(A.exposure_ollama([{"status": "not_visible", "source": "proc/net/tcp"}], ""))

    def test_unit_exposed_wins_over_a_loopback_listener(self):
        listeners = [{"address": "127.0.0.1", "port": 11434, "process": "ollama"}]
        self.assertIs(A.exposure_ollama(listeners, 'Environment="OLLAMA_HOST=0.0.0.0:11434"'), True)

    def test_port_9000_python_is_not_php_and_php_fpm_is(self):
        py = [{"address": "0.0.0.0", "port": 9000, "process": "python3"}]
        self.assertIs(A.exposure_php(py, False), False)
        fpm = [{"address": "127.0.0.1", "port": 9000, "process": "php-fpm"}]
        self.assertIs(A.exposure_php(fpm, False), True)
        cgi = [{"address": "::1", "port": 80, "process": "php-cgi8.4"}]
        self.assertIs(A.exposure_php(cgi, False), True)

    def test_apache_needs_mod_php_and_an_unreadable_config_is_not_visible(self):
        apache = [{"address": "0.0.0.0", "port": 80, "process": "httpd"}]
        self.assertIs(A.exposure_php(apache, True), True)
        self.assertIs(A.exposure_php(apache, False), False)
        self.assertIsNone(A.exposure_php(apache, None))
        self.assertIs(A.exposure_php([{"address": "::", "port": 80, "process": "nginx"}], False), False)

    def test_version_rules_ignore_exposure_for_end_of_life_and_skip_the_rest(self):
        self.assertEqual(A.version_rule("end_of_life", True), "advisory_end_of_life")
        self.assertEqual(A.version_rule("end_of_life", False), "advisory_end_of_life")
        self.assertIsNone(A.version_rule("not_affected", True))
        self.assertIsNone(A.version_rule("not_visible", True))
        self.assertEqual(A.version_rule("vulnerable", None), "advisory_vulnerable_exposure_not_visible")
        self.assertEqual(A.version_rule("reported", False), "advisory_reported_unexposed")


class TestScores(unittest.TestCase):
    def test_each_version_rule_scores_its_level(self):
        cases = (
            ("php", "8.4.26", True, "advisory_vulnerable_exposed", 75),
            ("php", "8.4.26", False, "advisory_vulnerable_unexposed", 50),
            ("php", "8.4.26", None, "advisory_vulnerable_exposure_not_visible", 75),
            ("ollama", "0.32.14", True, "advisory_reported_exposed", 75),
            ("ollama", "0.32.14", False, "advisory_reported_unexposed", 50),
            ("ollama", "0.32.14", None, "advisory_reported_exposure_not_visible", 75),
            ("php", "8.1.33", True, "advisory_end_of_life", 50),
            ("php", "8.1.33", False, "advisory_end_of_life", 50),
            ("node", "26.12.0", True, "advisory_node_vulnerable", 75),
            ("node", "20.19.0", False, "advisory_end_of_life", 50),
        )
        for product, text, exposure, rule, pts in cases:
            _, got, score = scored_rule(product, text, exposure)
            self.assertEqual((product, text, exposure, got, score), (product, text, exposure, rule, pts))

    def test_version_finding_says_the_phrase_and_not_a_banned_word(self):
        cl, found = findings_for("ollama", "0.32.14", True)
        f = found[0]
        self.assertEqual(f["status"], "current")
        self.assertIn(cl["phrase"], f["title"])
        self.assertIn("0.32.14", f["title"])
        blob = (f["title"] + f["detail"]).lower()
        for word in BANNED:
            self.assertNotIn(word, blob)

    def test_each_footprint_rule_scores_its_level(self):
        web = fact("php_web", "var/www/a.php")
        upload = fact("php_web", "var/www/uploads/a.php", upload_like=True)
        lib = fact("ollama_lib", "usr/local/lib/ollama/lib.so")
        model = fact("ollama_model", "home/x/.ollama/models/evil.bin")
        ini = fact("php_ini", "etc/php.ini", upload_progress="off")
        planted = fact("php_ini", "etc/php.ini", auto_prepend="/tmp/a.php")
        cases = (
            ([], [web], "advisory_php_web_new", 50),
            ([web], [fact("php_web", "var/www/a.php", sha="b")], "advisory_php_web_changed", 50),
            ([], [upload], "advisory_php_web_upload", 75),
            ([upload], [fact("php_web", "var/www/uploads/a.php", sha="b", upload_like=True)], "advisory_php_web_changed", 50),
            ([], [lib], "advisory_ollama_lib", 75),
            ([lib], [fact("ollama_lib", "usr/local/lib/ollama/lib.so", sha="b")], "advisory_ollama_lib", 75),
            ([], [model], "advisory_ollama_model_layout", 75),
            ([], [ini], "advisory_php_ini_changed", 50),
            ([ini], [fact("php_ini", "etc/php.ini", sha="b", upload_progress="off")], "advisory_php_ini_changed", 50),
            ([], [planted], "advisory_php_auto_prepend", 75),
            ([ini], [planted], "advisory_php_auto_prepend", 75),
            ([web], [], "advisory_footprint_gone", 10),
        )
        for old, new, rule, pts in cases:
            ch, f, score = one_change(old, new)
            self.assertEqual((ch["rule"], score), (rule, pts), rule)
            self.assertIn("changed since your baseline", f["title"])
            for word in BANNED:
                self.assertNotIn(word, f["title"].lower())

    def test_a_gone_file_under_an_unreadable_prefix_is_not_a_finding(self):
        old = [fact("php_web", "var/www/a.php"), fact("ollama_lib", "usr/local/lib/ollama/b.so")]
        blocked = [nv("php_web", "var/www", "unreadable")]
        ch = A.compare(old, blocked)
        self.assertEqual([c["path"] for c in ch], ["usr/local/lib/ollama/b.so"])
        self.assertEqual(A.compare([fact("php_web", "var/www/a.php")], [nv("php_web", "var/www", "table_missing")]), 
                         A.compare([fact("php_web", "var/www/a.php")], []))

    def test_other_kinds_keep_their_scores(self):
        self.assertEqual(SC.score({"kind": "ssh_key", "status": "new", "fact": {"kind": "ssh_key"}}), 70)
        self.assertEqual(SC.score({"kind": "ssh_key", "status": "gone", "fact": {"kind": "ssh_key"}}), 50)
        listener = {"kind": "listener", "status": "changed", "fact": {"kind": "listener", "address": "0.0.0.0", "process": "nginx"}}
        self.assertEqual(SC.score(listener), 60)

    def test_advisory_gone_keeps_the_info_score(self):
        _, f, score = one_change([fact("ollama_lib", "usr/lib/ollama/a.so")], [])
        self.assertEqual(score, 10)
        parts = SC.score_parts(f)
        self.assertEqual(parts["novelty"], 0)
        self.assertEqual(parts["base"], 0)


class TestCommands(unittest.TestCase):
    def test_allow_list_is_package_queries_and_php_n_v_only(self):
        self.assertTrue(A._argv_ok(["pacman", "-Q", "php"]))
        self.assertTrue(A._argv_ok(["dpkg-query", "-W", A.DPKG_FMT, "php-fpm"]))
        self.assertFalse(A._argv_ok(["dpkg-query", "-W", "php-fpm"]))                      # the status must come with the version
        self.assertFalse(A._argv_ok(["dpkg-query", "-W", "-f=${Version}\n", "php-fpm"]))  # only the one format
        self.assertFalse(A._argv_ok(["dpkg-query", "-W", A.DPKG_FMT, "php-fpm", "php"]))
        self.assertFalse(A._argv_ok(["pacman", "-Q", A.DPKG_FMT, "php"]))
        self.assertTrue(A._argv_ok(["rpm", "-q", "php-cgi"]))
        self.assertTrue(A._argv_ok(["/usr/bin/php", "-n", "-v"]))
        self.assertTrue(A._argv_ok(["/usr/sbin/php-fpm8.4", "-n", "-v"]))
        self.assertTrue(A._argv_ok(["frankenphp", "-n", "-v"]))
        self.assertFalse(A._argv_ok(["/usr/bin/php", "-v"]))
        self.assertFalse(A._argv_ok(["ollama", "-v"]))
        self.assertFalse(A._argv_ok(["ollama", "-n", "-v"]))
        self.assertFalse(A._argv_ok(["node", "-v"]))
        self.assertFalse(A._argv_ok(["/usr/bin/node", "-v"]))
        self.assertFalse(A._argv_ok(["/usr/bin/node", "-n", "-v"]))
        self.assertFalse(A._argv_ok(["node", "-e", "1"]))
        self.assertFalse(A._argv_ok(["pacman", "-Sy", "php"]))
        self.assertFalse(A._argv_ok(["pacman", "-Q"]))
        self.assertFalse(A._argv_ok(["php", "-n", "-r", "echo 1;"]))

    def test_a_refused_command_does_not_call_the_runner(self):
        called = []

        def run(argv, timeout):
            called.append(argv)
            return 0, "", ""

        reason, rc, out, err = A._exec("/", run, ["ollama", "-v"])
        self.assertEqual((reason, rc, called), ("command_refused", None, []))
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    def test_a_fake_root_does_not_call_this_machines_package_database(self):
        with unittest.mock.patch("sentinel_watch.advisories.subprocess.run") as run:
            reason, rc, _, _ = A._exec("/tmp/not-this-machine", None, ["pacman", "-Q", "php"])
            got = A.assess("/tmp/not-this-machine", {"listeners": []}, runner=None)
        run.assert_not_called()
        self.assertEqual(reason, "not_this_machine")
        self.assertIsNone(rc)
        self.assertTrue(all(p["verdict"] == "not_visible" and p["reason"] == "not_this_machine" for p in got["products"]))

    def test_timeout_exec_error_and_a_bool_return_code_are_not_visible(self):
        def boom(exc):
            def run(argv, timeout):
                raise exc
            return run

        reason, _, out, err = A._exec("/", boom(subprocess.TimeoutExpired("pacman", 4)), ["pacman", "-Q", "php"])
        self.assertEqual(reason, "timeout")
        reason, _, out, err = A._exec("/", boom(PermissionError("secret /home/don")), ["pacman", "-Q", "ollama"])
        self.assertEqual(reason, "exec_error")
        self.assertNotIn("secret", out + err)
        reason, _, _, _ = A._exec("/", lambda argv, timeout: (True, "8.4.26", ""), ["pacman", "-Q", "php"])
        self.assertEqual(reason, "exec_error")

    def test_output_is_capped(self):
        big = "v" * (A.ACAPS["out_bytes"] + 40)

        def run(argv, timeout):
            return 0, big, big

        reason, rc, out, err = A._exec("/", run, ["pacman", "-Q", "php"])
        self.assertIsNone(reason)
        self.assertEqual(rc, 0)
        self.assertEqual(len(out), A.ACAPS["out_bytes"])
        self.assertEqual(len(err), A.ACAPS["out_bytes"])

    def test_the_runner_source_has_no_shell_no_stdin_and_a_scrubbed_environment(self):
        import inspect
        src = inspect.getsource(A.default_runner)
        self.assertIn("shell=False, check=False", src)
        self.assertIn("stdin=subprocess.DEVNULL", src)
        self.assertIn("env=dict(CMD_ENV)", src)
        self.assertIn("timeout=timeout, env=dict(CMD_ENV)", src)
        self.assertIn('p.stdout[: ACAPS["out_bytes"]]', src)
        self.assertNotIn("shell=True", src)

    def test_package_timeout_stops_and_a_missing_manager_does_not(self):
        calls = []

        def run(argv, timeout):
            calls.append(tuple(argv))
            raise subprocess.TimeoutExpired(argv, timeout)

        got = A._collect_product("/tmp/not-this-machine", run, TABLE, "php")
        self.assertEqual(got["verdict"], "not_visible")
        self.assertEqual(got["reason"], "timeout")
        self.assertEqual(calls[0][0], "pacman")

    def test_php_is_asked_with_n_v_only_after_the_package_manager_has_no_version(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/bin/php", b"#!/bin/sh\n")
            os.chmod(Path(d) / "usr/bin/php", 0o755)
            calls = []

            def answer(argv, timeout):
                calls.append(tuple(argv))
                if argv[0] == "pacman":
                    return 1, "", "package was not found"
                if list(argv[-2:]) == ["-n", "-v"]:
                    return 0, "PHP 8.4.26 (cli)\n", ""
                raise FileNotFoundError(argv[0])

            got = A._collect_product(d, answer, TABLE, "php")
            self.assertEqual(got["verdict"], "vulnerable")
            self.assertIn(("/" + "usr/bin/php", "-n", "-v"), [tuple(c) for c in calls])
            self.assertTrue(all(c[0] != "ollama" for c in calls))


import gzip as _gzip  # noqa: E402


def deb_box(d, installed, docs=None, links=None):
    """A fake Debian/Ubuntu: installed = {pkg: 'status version'}; docs = {doc dir: changelog text}; links = {pkg: sibling}."""
    for dirname, text in (docs or {}).items():
        os.makedirs(os.path.join(d, "usr/share/doc", dirname), exist_ok=True)
        with open(os.path.join(d, "usr/share/doc", dirname, "changelog.Debian.gz"), "wb") as fh:
            fh.write(_gzip.compress(text.encode()))
    for pkg, target in (links or {}).items():
        os.makedirs(os.path.join(d, "usr/share/doc"), exist_ok=True)
        os.symlink(target, os.path.join(d, "usr/share/doc", pkg))
    calls = []

    def run(argv, timeout):
        calls.append(list(argv))
        if argv[0] in ("pacman", "rpm"):
            raise FileNotFoundError(argv[0])
        if argv[0] == "dpkg-query":
            assert argv[1:3] == ["-W", A.DPKG_FMT], argv
            pkg = argv[3]
            if pkg in installed:
                return 0, installed[pkg] + "\n", ""
            return 1, "", f"dpkg-query: no packages found matching {pkg}"
        raise FileNotFoundError(argv[0])
    return run, calls


UBUNTU = "8.3.6-0ubuntu0.24.04.13"
CL_FIXED = "php8.3 (8.3.6-0ubuntu0.24.04.13) noble-security; urgency=medium\n\n  * SECURITY UPDATE: PHP2Shell\n    - CVE-2026-109618\n    - CVE-2026-109619\n"
CL_ONE = "php8.3 (8.3.6-0ubuntu0.24.04.13) noble-security; urgency=medium\n\n  * SECURITY UPDATE\n    - CVE-2026-109618\n"
CL_NONE = "php8.3 (8.3.6-0ubuntu0.24.04.13) noble-security; urgency=medium\n\n  * SECURITY UPDATE\n    - CVE-2025-1219\n"


class TestDebianIniLayout(unittest.TestCase):
    def test_versioned_php_ini_conf_d_and_pool_files_are_read(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/php/8.3/fpm/php.ini", "auto_prepend_file = /tmp/x.php\n;session.upload_progress.enabled = On\n")
            touch(d, "etc/php/8.3/fpm/conf.d/99-local.ini", "session.upload_progress.enabled = Off\n")
            touch(d, "etc/php/8.3/fpm/pool.d/www.conf", "php_admin_value[auto_append_file] /tmp/y.php\n")
            touch(d, "etc/php/8.3/apache2/php.ini", "\n")
            touch(d, "etc/php/mods-available/opcache.ini", "zend_extension=opcache.so\n")   # not a branch folder
            os.makedirs(os.path.join(d, "etc/php/9.9-not"), exist_ok=True)
            self.assertEqual(A.php_versions_dirs(d), ["8.3"])
            files = {f["path"] if "path" in f else f.get("source"): f for f in A.collect_files(d, TABLE)
                     if f.get("family") == "php_ini"}
            got = {k for k in files}
            for rel in ("etc/php/8.3/fpm/php.ini", "etc/php/8.3/fpm/conf.d/99-local.ini", "etc/php/8.3/fpm/pool.d/www.conf",
                        "etc/php/8.3/apache2/php.ini"):
                self.assertTrue(any(str(k).endswith(rel) for k in got), (rel, got))
            self.assertFalse(any("mods-available" in str(k) for k in got))

    def test_a_branch_folder_that_is_a_symlink_is_not_a_branch(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "etc/php/8.2"), exist_ok=True)
            os.symlink("8.2", os.path.join(d, "etc/php/8.3"))
            self.assertEqual(A.php_versions_dirs(d), ["8.2"])


class TestArgonAuditAdvisories(unittest.TestCase):
    """Argon's audit, 2026-10-22: F-01, F-02, F-03, F-04, F-06, F-11 (reproductions adapted from test_audit_argon.py)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def doc(self, pkg, text):
        touch(self.root, f"usr/share/doc/{pkg}/changelog.Debian.gz", __import__("gzip").compress(text.encode()))

    def row(self, raw, pkg="php8.3-fpm", ver=(8, 3, 6)):
        return {"source": f"dpkg-query:{pkg}", "version": ver, "raw": raw, **A.classify_version("php", ver, TABLE)}

    def test_f01_not_visible_outranks_not_affected(self):
        rows = [{"verdict": "not_affected", "phrase": A.PHRASE_OK, "version": (8, 3, 28)},
                {"verdict": "not_visible", "phrase": "distro_changelog_missing", "reason": "distro_changelog_missing", "version": (8, 2, 10)}]
        self.assertEqual(A.worst(rows)["verdict"], "not_visible")
        self.assertEqual(A.worst(rows + [{"verdict": "vulnerable", "phrase": "v", "version": (8, 2, 1)}])["verdict"], "vulnerable")

    def test_f01_one_patched_php_never_hides_an_unchecked_one(self):
        self.doc("php8.3-cli", "php8.3 (8.3.6-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n  * SECURITY UPDATE\n    - CVE-2026-109618\n    - CVE-2026-109619\n")

        def run(argv, timeout):
            if argv[0] != "dpkg-query":
                raise FileNotFoundError(argv[0])
            return {"php8.3-cli": (0, "installed 8.3.6-0ubuntu0.24.04.2\n", ""),
                    "php8.2-fpm": (0, "installed 8.2.10-1ubuntu1\n", "")}.get(argv[-1], (1, "", "no"))
        got = A._collect_product(self.root, run, TABLE, "php")
        self.assertEqual((got["verdict"], got["reason"]), ("not_visible", "distro_changelog_missing"))

    def test_f02_a_newer_common_changelog_does_not_patch_an_older_fpm(self):
        self.doc("php8.3-common", "php8.3 (8.3.6-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n  * SECURITY UPDATE\n"
                 "    - CVE-2026-109618\n    - CVE-2026-109619\n\n -- U <u@example.invalid>  Mon, 19 Oct 2026 12:00:00 +0000\n\n"
                 "php8.3 (8.3.6-0ubuntu0.24.04.1) noble; urgency=medium\n\n  * Initial build.\n\n -- U <u@example.invalid>  Mon, 01 Apr 2024 12:00:00 +0000\n")
        os.makedirs(os.path.join(self.root, "usr/share/doc"), exist_ok=True)
        os.symlink("php8.3-common", os.path.join(self.root, "usr/share/doc/php8.3-fpm"))
        got = A.distro_php(self.root, self.row("8.3.6-0ubuntu0.24.04.1"), TABLE)
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertIn("does not list CVE-2026-109618, CVE-2026-109619", got["phrase"])
        self.assertEqual(A.distro_php(self.root, self.row("8.3.6-0ubuntu0.24.04.2"), TABLE)["verdict"], "not_affected")
        self.assertEqual(A.distro_php(self.root, self.row("8.3.6-0ubuntu0.24.04.9"), TABLE)["reason"], "distro_changelog_version_missing")
        self.assertEqual(A.distro_php(self.root, self.row("8.3.6-0ubuntu0.24.04.2+b1"), TABLE)["verdict"], "not_affected")   # binNMU

    def test_f03_an_entry_that_says_not_fixed_or_partial_does_not_count(self):
        head = "php8.3 (8.3.6-1+deb12u1) bookworm; urgency=high\n\n"
        for body in ("  * Partial mitigation for CVE-2026-109619; note that CVE-2026-109618\n    is NOT fixed in this upload and remains vulnerable.\n",
                     "  * Revert the fix for CVE-2026-109618 and CVE-2026-109619 (regression).\n",
                     "  * CVE-2026-109618, CVE-2026-109619: incomplete fix, more to come.\n"):
            self.doc("php8.3-fpm", head + body)
            self.assertNotEqual(A.distro_php(self.root, self.row("8.3.6-1+deb12u1"), TABLE)["verdict"], "not_affected", body)
        # a file name in a patch list is not a negation (Ubuntu's real entry lists incomplete_class_raw_payload_markers.phpt)
        self.doc("php8.3-fpm", head + "  * SECURITY UPDATE: Remote RCE\n    - debian/patches/CVE-2026-109618_109619.patch: fix in\n"
                 "      ext/standard/tests/serialize/incomplete_class_raw_payload_markers.phpt, Zend/zend.c.\n"
                 "    - CVE-2026-109618\n    - CVE-2026-109619\n")
        self.assertEqual(A.distro_php(self.root, self.row("8.3.6-1+deb12u1"), TABLE)["verdict"], "not_affected")
        # a CVE named only in a different, unrelated entry still counts when that entry fixes it
        self.doc("php8.3-fpm", head + "  * Revert \"Disable xxHash vectorization on ppc64el\"\n  * SECURITY UPDATE\n    - CVE-2026-109618\n    - CVE-2026-109619\n")
        self.assertEqual(A.distro_php(self.root, self.row("8.3.6-1+deb12u1"), TABLE)["verdict"], "not_affected")

    def test_f04_multiarch_dpkg_lines_are_all_read(self):
        def run(argv, timeout):
            return 0, "config-files 8.3.6-1\ninstalled 8.3.6-1\n", ""
        self.assertEqual(A._pkg_query(self.root, run, "dpkg-query", "-W", "php8.3-fpm"), ("ok", (8, 3, 6), "8.3.6-1"))
        self.assertEqual(A._pkg_query(self.root, lambda a, t: (0, "config-files 8.3.6-1\ndeinstall 8.3.6-1\n", ""),
                                      "dpkg-query", "-W", "php8.3-fpm")[0], "not_installed")

    def test_f06_a_table_cannot_point_paths_outside_their_folders(self):
        for key, bad in (("php_ini", ["etc"]), ("ollama_lib_dirs", ["etc"]), ("web_roots", ["etc"]), ("web_roots", ["var/www/../../etc"]),
                         ("web_roots", ["/var/www"]), ("php_ini", ["etc/phpmyadmin"]), ("ollama_lib_dirs", ["home/a"]),
                         ("php_ini_versioned", ["etc/{v}"]), ("apache_conf", ["etc"]), ("web_roots", "var/www")):
            t = json.loads(json.dumps(TABLE))
            t[key] = bad
            self.assertIsNone(A.check_table(t), (key, bad))
        self.assertIsNotNone(A.check_table(json.loads(json.dumps(TABLE))))

    def test_f11_a_separate_copy_is_checked_beside_a_package(self):
        touch(self.root, "usr/local/bin/ollama", b"\x000.32.14\x00release\x00")
        touch(self.root, "usr/bin/ollama", b"\x000.40.7\x00\x00$a\xcdc\x01")

        def run(argv, timeout):
            if argv[0] == "pacman" and argv[-1] == "ollama":
                return 0, "ollama 0.40.7-1\n", ""
            return 1, "", ""
        got = A._collect_product(self.root, run, TABLE, "ollama")
        self.assertIn(got["verdict"], ("vulnerable", "reported"))
        self.assertEqual(got["source"], "usr/local/bin/ollama")
        self.assertNotIn("usr/bin/ollama", [v["source"] for v in got["versions"]])      # the package's own binary is the package

    def test_f11_an_unreadable_copy_is_not_dropped(self):
        touch(self.root, "usr/bin/ollama", b"\x00ollama/version.Version=0.40.7\x00")
        touch(self.root, "usr/local/bin/ollama", b"\x7fELF-stripped-unknown-build")

        def run(argv, timeout):
            raise FileNotFoundError(argv[0])
        got = A._collect_product(self.root, run, TABLE, "ollama")
        self.assertEqual(got["verdict"], "not_visible")


class TestDistroPhp(unittest.TestCase):
    def collect(self, installed, docs=None, links=None):
        with tempfile.TemporaryDirectory() as d:
            run, calls = deb_box(d, installed, docs, links)
            return A._collect_product(d, run, TABLE, "php"), calls

    def test_ubuntu_build_with_both_cves_in_its_changelog_is_patched_by_the_distribution(self):
        got, _ = self.collect({"php": "installed 2:8.3+93ubuntu2", "php8.3-cli": "installed " + UBUNTU}, {"php8.3-cli": CL_FIXED})
        self.assertEqual(got["verdict"], "not_affected")
        self.assertEqual(got["version"], (8, 3, 6))
        self.assertIn("patched by your distribution", got["phrase"])
        self.assertIn("CVE-2026-109618, CVE-2026-109619", got["phrase"])
        self.assertEqual(A.version_findings({"products": [dict(got, exposure=True)]}), [])          # not a finding

    def test_a_changelog_without_the_cves_stays_vulnerable_and_says_what_is_missing(self):
        got, _ = self.collect({"php8.3-cli": "installed " + UBUNTU}, {"php8.3-cli": CL_ONE})
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertTrue(got["phrase"].startswith("vulnerable version installed (fixed in 8.3.36)"))
        self.assertIn("does not list CVE-2026-109619", got["phrase"])
        self.assertNotIn("CVE-2026-109618", got["phrase"].split("does not list")[1])
        got, _ = self.collect({"php8.3-cli": "installed " + UBUNTU}, {"php8.3-cli": CL_NONE})
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertIn("does not list CVE-2026-109618, CVE-2026-109619", got["phrase"])

    def test_no_changelog_is_not_visible_never_a_guess(self):
        got, _ = self.collect({"php8.3-cli": "installed " + UBUNTU})
        self.assertEqual((got["verdict"], got["reason"]), ("not_visible", "distro_changelog_missing"))
        self.assertEqual(got["version"], (8, 3, 6))
        self.assertEqual(A.version_findings({"products": [dict(got, exposure=True)]}), [])

    def test_a_linked_doc_folder_and_the_common_package_are_read(self):
        got, _ = self.collect({"php8.3-fpm": "installed " + UBUNTU}, {"php8.3-cli": CL_FIXED}, {"php8.3-fpm": "php8.3-cli"})
        self.assertEqual(got["verdict"], "not_affected")                                           # the link, by name
        got, _ = self.collect({"php8.3-fpm": "installed " + UBUNTU}, {"php8.3-cli": CL_FIXED}, {"php8.3-fpm": "../../../etc"})
        self.assertEqual(got["reason"], "distro_changelog_missing")                               # a path is not a name
        got, _ = self.collect({"php8.3-fpm": "installed " + UBUNTU}, {"php8.3-common": CL_FIXED})
        self.assertEqual(got["verdict"], "not_affected")

    def test_a_longer_cve_number_does_not_count(self):
        cl = "php8.3 (" + UBUNTU + ") noble-security; urgency=medium\n\n  * fixes\n    - CVE-2026-1096180\n    - CVE-2026-1096191\n"
        got, _ = self.collect({"php8.3-cli": "installed " + UBUNTU}, {"php8.3-cli": cl})
        self.assertEqual(got["verdict"], "vulnerable")

    def test_upstream_fixed_versions_need_no_changelog(self):
        got, _ = self.collect({"php8.2-cli": "installed 8.2.35-1~deb12u1"})
        self.assertEqual((got["verdict"], got["phrase"]), ("not_affected", A.PHRASE_OK))

    def test_removed_packages_with_config_files_left_are_not_installed(self):
        got, _ = self.collect({"php8.1-cli": "deinstall 8.1.2-1ubuntu2.20", "php8.3-cli": "installed 8.3.36-1"})
        self.assertEqual(got["verdict"], "not_affected")
        self.assertEqual([v["source"] for v in got["versions"]], ["dpkg-query:php8.3-cli"])
        got, _ = self.collect({"php8.1-cli": "config-files 8.1.2-1ubuntu2.20"})
        self.assertEqual(got["reason"], "not_installed")

    def test_only_a_metapackage_is_unparsable_not_a_version(self):
        got, calls = self.collect({"php": "installed 2:8.2+93"})
        self.assertEqual((got["verdict"], got["reason"]), ("not_visible", "unparsable_output"))
        self.assertTrue(any(c[-1] == "php8.2-cli" for c in calls))                                 # it kept looking

    def test_end_of_life_on_a_distribution_that_lists_the_cves_is_patched(self):
        cl = "php8.1 (8.1.2-1ubuntu2.21) jammy-security; urgency=medium\n\n  * SECURITY UPDATE\n    - CVE-2026-109618\n    - CVE-2026-109619\n"
        got, _ = self.collect({"php8.1-cli": "installed 8.1.2-1ubuntu2.21"}, {"php8.1-cli": cl})
        self.assertEqual(got["verdict"], "not_affected")
        got, _ = self.collect({"php8.1-cli": "installed 8.1.2-1ubuntu2.21"}, {"php8.1-cli": CL_NONE})
        self.assertEqual((got["verdict"], got["phrase"]), ("end_of_life", A.PHRASE_EOL))

    def test_rpm_builds_are_not_visible_and_pacman_builds_compare_directly(self):
        def rpm_run(argv, timeout):
            if argv[0] == "rpm" and argv[-1] == "php-cli":
                return 0, "php-cli-8.2.13-1.el9_4.x86_64\n", ""
            if argv[0] == "rpm":
                return 1, "", "package not installed"
            raise FileNotFoundError(argv[0])
        TABLE_RPM = json.loads(json.dumps(TABLE))
        TABLE_RPM["php"]["packages"] = ["php-cli"]
        with tempfile.TemporaryDirectory() as d:
            got = A._collect_product(d, rpm_run, TABLE_RPM, "php")
        self.assertEqual((got["verdict"], got["reason"]), ("not_visible", "distro_build_unchecked"))

        def pac_run(argv, timeout):
            if argv[:2] == ["pacman", "-Q"] and argv[2] == "php":
                return 0, "php 8.4.26-1\n", ""
            if argv[0] == "pacman":
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])
        with tempfile.TemporaryDirectory() as d:
            got = A._collect_product(d, pac_run, TABLE, "php")
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertNotIn("changelog", got["phrase"])

    def test_every_phrase_the_check_can_say_reaches_the_report(self):
        from sentinel_watch import report as R
        for prefix in A.ALLOWED_PHRASES:
            self.assertIn(prefix.strip(), " ".join(R.ADV_PHRASES), prefix)
        got, _ = self.collect({"php8.3-cli": "installed " + UBUNTU}, {"php8.3-cli": CL_FIXED})
        block = R._advisories({"status": "compared", "products": [dict(got, exposure="exposed")], "mitigation": {}})
        self.assertTrue(block["products"][0]["phrase"].startswith("patched by your distribution"))
        self.assertEqual(block["products"][0]["version"], "8.3.6")
        kept = R._advisories({"status": "compared", "products": [
            {"product": "litellm", "verdict": "absent", "phrase": A.PHRASE_LITELLM_ABSENT, "exposure": "not_a_service",
             "version": "", "reason": "", "cves": []}], "mitigation": {}})
        self.assertTrue(kept["products"][0]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertEqual(kept["products"][0]["exposure"], "not_a_service")

    def test_fedora_rpm_compares_upstream_and_rhel_family_stays_not_visible(self):
        def runner(answer):
            def run(argv, timeout):
                if argv[0] == "rpm" and argv[-1] == "php-cli":
                    return 0, answer + "\n", ""
                if argv[0] == "rpm":
                    return 1, "", "package not installed"
                raise FileNotFoundError(argv[0])
            return run
        table = json.loads(json.dumps(TABLE))
        table["php"]["packages"] = ["php-cli"]
        with tempfile.TemporaryDirectory() as d:
            fed = A._collect_product(d, runner("php-cli-8.4.21-1.fc42.x86_64"), table, "php")
            fed_fixed = A._collect_product(d, runner("php-cli-8.4.27-1.fc42.x86_64"), table, "php")
            alma = A._collect_product(d, runner("php-cli-8.3.33-1.el10_2.alma.1.x86_64"), table, "php")
        self.assertEqual((fed["verdict"], fed["version"]), ("vulnerable", (8, 4, 21)))
        self.assertEqual(fed_fixed["verdict"], "not_affected")
        self.assertEqual((alma["verdict"], alma["reason"]), ("not_visible", "distro_build_unchecked"))

    def test_the_page_says_a_sentence_for_every_not_visible_reason(self):
        from sentinel_watch import ui
        for reason in ("not_installed", "version_not_in_binary", "distro_changelog_missing", "distro_build_unchecked", "unparsable_output",
                       "site_packages_unreadable", "image_metadata_unreadable", "image_metadata_too_large", "binary_too_large",
                       "scan_budget", "sparse", "homes_not_listed"):
            view = ui._advisories_view({"products": [{"product": "php", "verdict": "not_visible", "phrase": reason, "reason": reason}]})
            text = view["products"][0]["text"]
            self.assertNotIn("_", text, reason)
            self.assertTrue(text.endswith("."), text)


class TestCollect(unittest.TestCase):
    def test_marker_is_read_and_the_binary_is_not_executed_and_devel_buildinfo_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            blob = b"github.com/ollama/ollama\t(devel)\x00" + b"\x00" * 64 + b"0.32.14\x00release\x00go1.26.0"
            touch(d, "usr/local/bin/ollama", blob)
            status, ver = A.version_from_binary(d, "usr/local/bin/ollama")
            self.assertEqual((status, ver), ("ok", (0, 32, 14)))
            touch(d, "usr/local/bin/ollama2", b"github.com/ollama/ollama\t(devel)\x00")
            # find_binaries only matches the name ollama, so call the reader directly
            self.assertEqual(A.version_from_binary(d, "usr/local/bin/nope"), ("unreadable", None))
            touch(d, "usr/bin/ollama", b"no marker")
            self.assertEqual(A.version_from_binary(d, "usr/bin/ollama"), ("version_not_in_binary", None))

    def test_every_known_ollama_layout_is_read(self):
        # Layouts copied from real binaries on 2026-10-22 (Frosty, Home, Walter, therug); the bytes around each are illustrative.
        cases = {
            "ldflags": (b"\x00build\t-ldflags=\"-X=github.com/ollama/ollama/version.Version=0.34.2 -X=github.com/ollama/ollama/server.mode=release\"\x00", (0, 34, 2)),
            "release": (b"\xdc\xbf0.32.15\x00release\x00go1.26.0\x00", (0, 32, 15)),
            "new_tilde": (b"\x00\x80~0.24.0\x00\x00$a\xcdc\x01\x00\x00\x00", (0, 24, 0)),
            "new_underscore": (b"\xff\x00\x00\x00_0.40.7\x00\x00$a\xcdc\x01\x00\x00\x00", (0, 40, 7)),
            "new_six_nuls": (b"\x01\x00\x000.34.2\x00\x00\x00\x00\x00\x00$a\xcdc\x01\x00", (0, 34, 2)),
        }
        with tempfile.TemporaryDirectory() as d:
            for name, (blob, want) in cases.items():
                touch(d, f"usr/local/bin/{name}", b"\x00" * 100 + blob + b"\x00" * 100)
                self.assertEqual(A.version_from_binary(d, f"usr/local/bin/{name}"), ("ok", want), name)

    def test_one_version_in_two_layouts_is_fine_but_two_different_versions_are_not_a_guess(self):
        with tempfile.TemporaryDirectory() as d:
            same = b"ollama/version.Version=0.34.2 \x00" + b"\x00" * 50 + b"0.34.2\x00\x00$a\xcdc\x01"
            touch(d, "usr/bin/ollama", same)
            self.assertEqual(A.version_from_binary(d, "usr/bin/ollama"), ("ok", (0, 34, 2)))
            two = b"0.32.14\x00release\x00" + b"\x00" * 50 + b"0.40.7\x00\x00$a\xcdc\x01"
            touch(d, "usr/local/bin/ollama", two)
            self.assertEqual(A.version_from_binary(d, "usr/local/bin/ollama"), ("version_ambiguous", None))

    def test_a_longer_number_is_not_cut_down_to_a_version(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/bin/ollama", b"\x001.0.40.7\x00\x00$a\xcdc\x01\x00")
            self.assertEqual(A.version_from_binary(d, "usr/bin/ollama"), ("version_not_in_binary", None))
            touch(d, "usr/bin/ollama2", b"\x00ollama/version.Version=0.40.7.1 \x00")
            self.assertEqual(A.version_from_binary(d, "usr/bin/ollama2"), ("version_not_in_binary", None))

    def test_a_mark_across_a_read_boundary_is_found(self):
        with tempfile.TemporaryDirectory() as d:
            mark = b"ollama/version.Version=0.34.2 "
            cut = 1024 * 1024 - 20                      # the reader takes 1 MiB at a time; the mark straddles the first boundary
            touch(d, "usr/bin/ollama", b"\x01" * cut + mark + b"\x01" * 64)
            self.assertEqual(A.version_from_binary(d, "usr/bin/ollama"), ("ok", (0, 34, 2)))

    def test_the_reasons_have_plain_words_on_the_page(self):
        from sentinel_watch import ui_text as UT
        self.assertIn("could not be read", UT.human("version_not_in_binary"))
        self.assertIn("more than one version", UT.human("version_ambiguous"))
        self.assertIn("scan cap", UT.human("binary_too_large"))
        self.assertIn("read budget", UT.human("scan_budget"))
        self.assertIn("mostly empty", UT.human("sparse"))
        self.assertIn("not scanned", UT.human("homes_not_listed"))

    def test_package_version_wins_and_two_packages_keep_the_worse_one(self):
        def run(argv, timeout):
            if argv[:2] == ["pacman", "-Q"] and argv[2] == "php":
                return 0, "php 8.4.27-1\n", ""
            if argv[:2] == ["pacman", "-Q"] and argv[2] == "php-fpm":
                return 0, "php-fpm 8.4.26-1\n", ""
            if argv[0] == "pacman":
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])

        got = A._collect_product("/tmp/not-this-machine", run, TABLE, "php")
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertEqual(got["version"], (8, 4, 26))
        self.assertIn("fixed in 8.4.27", got["phrase"])

    def test_ollama_version_comes_from_the_marker_when_no_package_owns_it(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/local/bin/ollama", b"\x00" * 32 + b"0.32.14\x00release\x00")
            calls = []

            def run(argv, timeout):
                calls.append(tuple(argv))
                if argv[0] == "pacman":
                    return 1, "", "package was not found"
                raise FileNotFoundError(argv[0])

            got = A._collect_product(d, run, TABLE, "ollama")
            self.assertEqual(got["verdict"], "reported")
            self.assertEqual(got["version"], (0, 32, 14))
            self.assertTrue(all(c[0] != "ollama" for c in calls))

    def test_web_ini_lib_symlink_model_layout_and_hash_cap(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "var/www/index.php", b"<?php echo 1;\n")
            touch(d, "var/www/uploads/shell.php", b"<?php system(1);\n")
            touch(d, "var/www/readme.txt", b"no")
            touch(d, "usr/local/lib/ollama/libggml.so", b"lib")
            link = Path(d) / "usr/local/lib/ollama/libcuda.so"
            link.symlink_to("/etc/passwd")
            big = touch(d, "usr/local/lib/ollama/huge.so", b"")
            big.write_bytes(b"\x00" * (A.ACAPS["hash_bytes"] + 1))
            touch(d, "usr/share/ollama/.ollama/models/blobs/sha")
            touch(d, "usr/share/ollama/.ollama/models/manifests/reg")
            touch(d, "usr/share/ollama/.ollama/models/evil.bin", b"nope")
            ini = touch(d, "etc/php.ini",
                        b"; auto_prepend_file = /tmp/evil.php\n# auto_append_file = /tmp/x.php\nsession.upload_progress.enabled = Off\n")
            facts = A.collect_files(d)
            paths = {f.get("path"): f for f in facts if f.get("status") == "ok"}
            self.assertIn("var/www/index.php", paths)
            self.assertTrue(paths["var/www/uploads/shell.php"]["upload_like"])
            self.assertNotIn("var/www/readme.txt", paths)
            self.assertEqual(paths["usr/local/lib/ollama/libcuda.so"]["sha_status"], "link")
            self.assertEqual(paths["usr/local/lib/ollama/libcuda.so"]["link"], "/etc/passwd")
            self.assertEqual(paths["usr/local/lib/ollama/huge.so"]["sha_status"], "not_visible")
            self.assertEqual(paths["usr/local/lib/ollama/huge.so"]["size"], A.ACAPS["hash_bytes"] + 1)
            self.assertIn("usr/share/ollama/.ollama/models/evil.bin", paths)
            self.assertNotIn("usr/share/ollama/.ollama/models/blobs/sha", paths)
            self.assertNotIn("usr/share/ollama/.ollama/models/manifests/reg", paths)
            self.assertEqual(paths["etc/php.ini"]["auto_prepend"], "")
            self.assertEqual(paths["etc/php.ini"]["upload_progress"], "off")
            self.assertEqual(A._mitigation(facts)["status"], "off")
            self.assertIn("not a full fix", A._mitigation(facts)["note"])
            ini.write_bytes(b"auto_prepend_file=/tmp/a.php\n" + b"x" * (A.ACAPS["ini_bytes"] + 1))
            # re-read just that file through the ini helper
            huge = A._ini_fact(d, "etc/php.ini")
            self.assertEqual(huge["ini_status"], "too_large")
            self.assertEqual(huge["upload_progress"], "not_visible")

    def test_commented_loadmodule_is_not_mod_php_and_a_real_one_is(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/httpd/conf/httpd.conf", b"# LoadModule php_module modules/libphp.so\n")
            self.assertIs(A._mod_php(d, TABLE), False)
            touch(d, "etc/httpd/conf/httpd.conf", b"LoadModule php_module modules/libphp.so\n")
            self.assertIs(A._mod_php(d, TABLE), True)

    def test_unreadable_web_root_is_not_visible_and_an_absent_one_is_quiet(self):
        with tempfile.TemporaryDirectory() as d:
            web = Path(d) / "var/www"
            web.mkdir(parents=True)
            web.chmod(0)
            try:
                facts = A.collect_files(d)
            finally:
                web.chmod(0o755)
            self.assertTrue(any(f.get("family") == "php_web" and f.get("status") == "not_visible" for f in facts))
            self.assertFalse(any(f.get("source") == "srv/http" for f in facts))

    def test_item_cap_and_depth_cap_are_said(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(3):
                touch(d, f"var/www/a{i}.php", b"<?php\n")
            old = A.ACAPS["files"]
            A.ACAPS["files"] = 1
            try:
                facts = A.collect_files(d)
            finally:
                A.ACAPS["files"] = old
            self.assertTrue(any(f.get("reason") == "item_cap" for f in facts))
        with tempfile.TemporaryDirectory() as d:
            touch(d, "var/www/a/b/c/d/e/f/g/h.php", b"<?php\n")
            facts = A.collect_files(d)
            self.assertTrue(any(f.get("reason") == "depth_cap" for f in facts))
            self.assertNotIn("var/www/a/b/c/d/e/f/g/h.php", [f.get("path") for f in facts])

    def test_table_missing_fact_when_the_loader_returns_none(self):
        with unittest.mock.patch("sentinel_watch.advisories.load_table", return_value=None):
            facts = A.collect_files("/tmp/not-this-machine")
            got = A.assess("/tmp/not-this-machine", {"listeners": []})
        self.assertEqual(facts, [nv("table", "advisories.json", "table_missing")])
        self.assertTrue(all(p["phrase"] == "table_missing" for p in got["products"]))
        self.assertEqual(A.version_findings(got), [])


class TestCli(unittest.TestCase):
    def setUp(self):
        self._runner = A.RUNNER
        A.RUNNER = None

    def tearDown(self):
        A.RUNNER = self._runner

    def _runner_php(self):
        def run(argv, timeout):
            if tuple(argv[:2]) == ("pacman", "-Q") and argv[-1] == "php":
                return 0, "php 8.4.26-1\n", ""
            if argv[0] == "pacman":
                return 1, "", "package was not found"
            raise FileNotFoundError(argv[0])
        return run

    def test_no_baseline_emits_no_finding_and_a_report_of_a_vulnerable_install_exits_4(self):
        with tempfile.TemporaryDirectory() as d:
            root, state = os.path.join(d, "root"), os.path.join(d, "state")
            os.makedirs(root)
            touch(root, "var/www/index.php", b"<?php\n")
            A.RUNNER = self._runner_php()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = S.main(["--root", root, "--state", state, "--no-posture", "scan"])
            payload = json.loads(buf.getvalue())
            self.assertEqual(code, 3)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["advisories"]["status"], "no_baseline")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(S.main(["--root", root, "--state", state, "--no-posture", "baseline"]), 0)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = S.main(["--root", root, "--state", state, "--no-posture", "scan"])
            payload = json.loads(buf.getvalue())
            rules = [f["fact"]["rule"] for f in payload["findings"]]
            self.assertEqual(rules, ["advisory_vulnerable_exposure_not_visible"])
            self.assertEqual(payload["findings"][0]["severity"], 75)
            self.assertEqual(code, 0)  # scan itself stays 0; report/run raise an alert to exit 4
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = S.main(["--root", root, "--state", state, "--no-posture", "report", "--json"])
            rep = json.loads(buf.getvalue())
            self.assertEqual(code, 4)
            self.assertGreaterEqual(rep["counts"]["alerts"], 1)
            text_buf = io.StringIO()
            with contextlib.redirect_stdout(text_buf):
                S.main(["--root", root, "--state", state, "--no-posture", "report"])
            text = text_buf.getvalue()
            self.assertIn("vulnerable version installed (fixed in 8.4.27)", text)
            self.assertIn("ADVISORIES (October 2026 PHP, Ollama, Node.js and LiteLLM checks; footprints are changed since your baseline):", text)
            adv = text.split("ADVISORIES", 1)[1].split("Could not see", 1)[0]
            for word in BANNED:
                self.assertNotIn(word, adv.lower())

    def test_an_old_baseline_without_advisory_files_is_not_baselined(self):
        from sentinel_watch import baseline as B
        from sentinel_watch import collectors
        with tempfile.TemporaryDirectory() as d:
            root, state = os.path.join(d, "root"), os.path.join(d, "state")
            os.makedirs(root)
            touch(root, "var/www/index.php", b"<?php\n")
            data = collectors.collect(root)
            B.write(data, state)  # no advisory_files key: the footprint must not flood as new
            A.RUNNER = self._runner_php()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                S.main(["--root", root, "--state", state, "--no-posture", "scan"])
            payload = json.loads(buf.getvalue())
            self.assertIn("advisory_files", payload["not_baselined"])
            self.assertTrue(all(f["fact"]["rule"].startswith("advisory_vulnerable") for f in payload["findings"]))
            self.assertNotIn("advisory_php_web_new", [f["fact"]["rule"] for f in payload["findings"]])


class TestReport(unittest.TestCase):
    def test_a_bad_phrase_becomes_not_visible(self):
        block = {"status": "compared", "products": [{"product": "php", "phrase": "safe", "verdict": "vulnerable",
                                                      "exposure": "exposed", "version": "8.4.26"}],
                 "mitigation": {"status": "off", "note": A.MITIGATION_NOTE}}
        out = R._advisories(block)
        self.assertEqual(out["products"][0]["phrase"], "not_visible")
        text = "\n".join(R._advisories_text(out))
        for word in BANNED:
            self.assertNotIn(word, text.lower())

    def test_not_visible_verdict_keeps_the_reason(self):
        block = A.section({"products": [{"product": "php", "verdict": "not_visible", "phrase": "not_installed",
                                          "exposure": None, "reason": "not_installed", "cves": []}],
                           "mitigation": {"status": "not_visible", "reason": "no_ini_read", "note": A.MITIGATION_NOTE}},
                          "compared")
        text = "\n".join(R._advisories_text(R._advisories(block)))
        self.assertIn("PHP: not_visible (not_installed)", text)
        self.assertIn("session.upload_progress.enabled: not_visible (no_ini_read)", text)
        self.assertIn("not a full fix", text)

    def test_section_words(self):
        assessed = {"products": [{"product": "ollama", "verdict": "reported",
                                  "phrase": "reported affected (fixed in 0.34.2); range below 0.34.0 is unclear",
                                  "exposure": True, "version": (0, 32, 14), "reason": None, "cves": ["CVE-2026-108836"]}],
                    "mitigation": {"status": "not_visible", "reason": "no_ini_read", "note": A.MITIGATION_NOTE}}
        sec = A.section(assessed, "compared")
        self.assertEqual(sec["products"][0]["exposure"], "exposed")
        self.assertEqual(sec["products"][0]["version"], "0.32.14")


NODE_MARK = b"node.js/v{ver}\x00https://nodejs.org/download/release/v{ver}/"


class TestNode(unittest.TestCase):
    def test_node_branch_boundaries(self):
        cases = (
            ("26.12.0", "vulnerable", "vulnerable version installed (fixed in 26.12.1)"),
            ("26.12.1", "not_affected", A.PHRASE_OK),
            ("26.12.1rc1-1", "vulnerable", "vulnerable version installed (fixed in 26.12.1)"),
            ("26.12.1-rc.1", "vulnerable", "vulnerable version installed (fixed in 26.12.1)"),
            ("24.22.0", "vulnerable", "vulnerable version installed (fixed in 24.22.1)"),
            ("24.22.1", "not_affected", A.PHRASE_OK),
            ("22.23.3", "vulnerable", "vulnerable version installed (fixed in 22.23.4)"),
            ("22.23.4", "not_affected", A.PHRASE_OK),
        )
        for text, verdict, phrase in cases:
            _, cl = classified("node", text)
            self.assertEqual((text, cl["verdict"], cl["phrase"]), (text, verdict, phrase), text)
            if verdict == "vulnerable":
                if text.startswith("22."):
                    self.assertNotIn("CVE-2026-105483", cl["cves"], text)
                else:
                    self.assertEqual(cl["cves"], TABLE["node"]["cves"], text)

    def test_node_20_and_odd_lines_are_end_of_life(self):
        for text in ("20.19.0", "18.20.8", "21.7.3", "23.11.0", "25.2.1"):
            _, cl = classified("node", text)
            self.assertEqual(cl["verdict"], "end_of_life", text)
            self.assertEqual(cl["phrase"], A.PHRASE_EOL)

    def test_node_unknown_branch_is_not_visible(self):
        _, cl = classified("node", "27.0.0")
        self.assertEqual((cl["verdict"], cl["phrase"]), ("not_visible", "version_not_in_table"))
        _, found = findings_for("node", "27.0.0", True)
        self.assertEqual(found, [])
        _, found = findings_for("node", "26.12.1", True)
        self.assertEqual(found, [])

    def test_node_is_never_executed(self):
        called = []

        def run(argv, timeout):
            called.append(list(argv))
            if argv and os.path.basename(argv[0]) == "node":
                raise AssertionError("node must not be executed")
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/bin/node", NODE_MARK.replace(b"{ver}", b"26.12.0"))
            got = A.collect_node(d, run, TABLE)
        self.assertTrue(all(os.path.basename(a[0]) != "node" for a in called))
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertEqual(got["exposure"], "not_a_service")
        self.assertEqual(got["phrase"], "vulnerable version installed (fixed in 26.12.1)")
        found = A.version_findings({"products": [got]})
        self.assertEqual(found[0]["fact"]["rule"], "advisory_node_vulnerable")
        self.assertEqual(SC.score(found[0]), 75)
        self.assertTrue(found[0]["title"].startswith("Node.js"))

    def test_node_package_wins_over_the_system_binary(self):
        def run(argv, timeout):
            if argv[:2] == ["pacman", "-Q"] and argv[2] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv[0] == "pacman":
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])

        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/bin/node", NODE_MARK.replace(b"{ver}", b"26.12.0"))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_affected")
        self.assertTrue(any(v.get("source") == "pacman:nodejs" for v in got["versions"]))
        self.assertFalse(any(v.get("source") == "usr/bin/node" for v in got["versions"]))

    def test_nvm_volta_fnm_and_pnpm_copies_are_read_from_the_path(self):
        def run(argv, timeout):
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home", "a"))
            touch(d, "home/a/.nvm/versions/node/v26.12.0/bin/node", b"not a mark")
            touch(d, "home/a/.volta/tools/image/node/24.22.0/bin/node", b"not a mark")
            touch(d, "home/a/.fnm/node-versions/v22.23.3/installation/bin/node", b"not a mark")
            touch(d, "home/a/.local/share/fnm/node-versions/v22.23.4/installation/bin/node", b"not a mark")
            touch(d, "home/a/.local/share/pnpm/nodejs/26.12.1/bin/node", b"not a mark")
            touch(d, "usr/local/bin/node", NODE_MARK.replace(b"{ver}", b"26.12.0"))
            got = A.collect_node(d, run, TABLE)
        sources = {v.get("source"): v.get("verdict") for v in got["versions"]}
        # Copies are found by path; a file with no mark is not_visible, never a folder-name all-clear.
        self.assertEqual(sources["home/a/.nvm/versions/node/v26.12.0/bin/node"], "not_visible")
        self.assertEqual(sources["home/a/.volta/tools/image/node/24.22.0/bin/node"], "not_visible")
        self.assertEqual(sources["home/a/.fnm/node-versions/v22.23.3/installation/bin/node"], "not_visible")
        self.assertEqual(sources["home/a/.local/share/fnm/node-versions/v22.23.4/installation/bin/node"], "not_visible")
        self.assertEqual(sources["home/a/.local/share/pnpm/nodejs/26.12.1/bin/node"], "not_visible")
        self.assertEqual(sources["usr/local/bin/node"], "vulnerable")
        self.assertEqual(got["verdict"], "vulnerable")

    def test_versioned_nvm_dirs_are_kept_when_empty_dirs_fill_the_cap(self):
        def run(argv, timeout):
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home", "a"))
            for i in range(A.NODE_DIR_CAP):
                os.makedirs(os.path.join(d, "home", "a", ".nvm", "versions", "node", f"a{i:02d}"))
            touch(d, "home/a/.nvm/versions/node/v22.23.0/bin/node", NODE_MARK.replace(b"{ver}", b"22.23.0"))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "vulnerable")

    def test_node_marks_in_the_file_and_two_versions_are_not_a_guess(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/bin/node", NODE_MARK.replace(b"{ver}", b"24.22.1"))
            self.assertEqual(A.node_version_from_binary(d, "usr/bin/node"), ("ok", (24, 22, 1)))
            touch(d, "usr/bin/only_inspector", b"node.js/v26.12.0\x00")
            self.assertEqual(A.node_version_from_binary(d, "usr/bin/only_inspector"), ("ok", (26, 12, 0)))
            touch(d, "usr/bin/only_url", b"https://nodejs.org/download/release/v24.22.1/")
            self.assertEqual(A.node_version_from_binary(d, "usr/bin/only_url"), ("ok", (24, 22, 1)))
            two = b"node.js/v26.12.0\x00" + b"\x00" * 20 + b"https://nodejs.org/download/release/v24.22.1/"
            touch(d, "usr/local/bin/node", two)
            self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/node"), ("version_ambiguous", None))
            touch(d, "usr/bin/plain", b"OpenSSL 1.1.1 and 3.0.0 and 16.2.1")
            self.assertEqual(A.node_version_from_binary(d, "usr/bin/plain"), ("version_not_in_binary", None))
            cap = 64
            blob = b"node.js/v26.12.1\x00" + (b"\x00" * cap) + b"node.js/v26.12.0\x00"
            touch(d, "usr/local/bin/capped", blob)
            with unittest.mock.patch.dict(A.ACAPS, {"binary_cap": cap}):
                self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/capped"), ("version_ambiguous", None))
            touch(d, "usr/local/bin/huge_empty", b"\x00" * (cap + 8))
            with unittest.mock.patch.dict(A.ACAPS, {"binary_cap": cap}):
                self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/huge_empty"), ("binary_too_large", None))

    def test_a_symlink_node_is_not_followed(self):
        def run(argv, timeout):
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home", "a", ".local", "share", "pnpm"))
            os.symlink("/usr/bin/node", os.path.join(d, "home", "a", ".local", "share", "pnpm", "node"))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_visible")

    def test_a_symlink_node_is_not_hidden_by_a_patched_package(self):
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "usr", "local", "bin"))
            os.symlink("/opt/node/bin/node", os.path.join(d, "usr", "local", "bin", "node"))
            got = A.collect_node(d, run, TABLE)
        self.assertNotEqual(got["verdict"], "not_affected")
        self.assertEqual(got["verdict"], "not_visible")
        self.assertEqual(got["reason"], "symlink")

    def test_ubuntu_nodejs_changelog_naming_the_cve_is_patched(self):
        cl = ("nodejs (18.19.1-1ubuntu0) noble-security; urgency=medium\n\n"
              "  * SECURITY UPDATE: Node.js Brotli decoder out-of-bounds write\n"
              "    - CVE-2026-111497\n\n"
              " -- Node <security@ubuntu.com>  Wed, 21 Oct 2026 00:00:00 +0000\n")

        def run(argv, timeout):
            if argv[0] == "dpkg-query" and argv[-1] == "nodejs":
                return 0, "installed 18.19.1-1ubuntu0\n", ""
            if argv[0] in ("dpkg-query", "pacman", "rpm"):
                if argv[0] == "dpkg-query":
                    return 0, "not-installed \n", ""
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])

        with tempfile.TemporaryDirectory() as d:
            import gzip
            doc = Path(d) / "usr/share/doc/nodejs"
            doc.mkdir(parents=True)
            (doc / "changelog.Debian.gz").write_bytes(gzip.compress(cl.encode()))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_affected")
        self.assertIn("CVE-2026-111497", got["phrase"])

    def test_a_sibling_sub_bullet_negation_does_not_poison_the_distro_cve(self):
        cl = ("nodejs (22.23.0+dfsg-1+deb13u1) trixie-security; urgency=high\n\n"
              "  * Backport October 2026 security fixes:\n"
              "    - CVE-2026-105482: dns.resolve truncates names containing NUL char\n"
              "      (incomplete fix of CVE-2026-48930)\n"
              "    - CVE-2026-111497: Brotli decoder out-of-bounds write\n\n"
              " -- Debian Security <team@security.debian.org>  Wed, 21 Oct 2026 18:00:00 +0000\n")

        def run(argv, timeout):
            if argv[0] == "dpkg-query" and argv[-1] == "nodejs":
                return 0, "installed 22.23.0+dfsg-1+deb13u1\n", ""
            if argv[0] in ("dpkg-query", "pacman", "rpm"):
                if argv[0] == "dpkg-query":
                    return 0, "not-installed \n", ""
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])

        with tempfile.TemporaryDirectory() as d:
            import gzip
            doc = Path(d) / "usr/share/doc/nodejs"
            doc.mkdir(parents=True)
            (doc / "changelog.Debian.gz").write_bytes(gzip.compress(cl.encode()))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_affected")

    def test_ubuntu_nodejs_changelog_without_the_cve_stays_vulnerable(self):
        cl = ("nodejs (22.11.0-1ubuntu1) noble; urgency=medium\n\n"
              "  * New upstream.\n\n"
              " -- Node <security@ubuntu.com>  Wed, 01 Oct 2026 00:00:00 +0000\n")

        def run(argv, timeout):
            if argv[0] == "dpkg-query" and argv[-1] == "nodejs":
                return 0, "installed 22.11.0-1ubuntu1\n", ""
            if argv[0] in ("dpkg-query", "pacman", "rpm"):
                if argv[0] == "dpkg-query":
                    return 0, "not-installed \n", ""
                return 1, "", "not found"
            raise FileNotFoundError(argv[0])

        with tempfile.TemporaryDirectory() as d:
            import gzip
            doc = Path(d) / "usr/share/doc/nodejs"
            doc.mkdir(parents=True)
            (doc / "changelog.Debian.gz").write_bytes(gzip.compress(cl.encode()))
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertIn("CVE-2026-111497", got["phrase"])

    def test_assess_includes_node(self):
        with tempfile.TemporaryDirectory() as d:
            got = A.assess(d, {"advisory_files": []})
        self.assertEqual([p["product"] for p in got["products"]], ["php", "ollama", "node"])
        self.assertEqual(got["products"][-1]["exposure"], "not_a_service")

    def test_binary_cap_is_256_mib(self):
        self.assertEqual(A.ACAPS["binary_cap"], 256 * 1024 * 1024)
        self.assertEqual(A.BINARY_CHUNK, 1024 * 1024)

    def test_sparse_130_mib_node_marks_at_48_and_100_mib(self):
        """Real-world Node is ~120 MiB with marks near 49 and 62 MiB. Sparse stand-in: 130 MiB, marks at 48 and 100."""
        mark = b"node.js/v22.23.3\x00"
        off_a, off_b, size = 48 * 1024 * 1024, 100 * 1024 * 1024, 130 * 1024 * 1024
        with tempfile.TemporaryDirectory() as d:
            _sparse_marks(d, "usr/local/bin/node", size, ((off_a, mark), (off_b, mark)))
            self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/node"), ("ok", (22, 23, 3)))
            _sparse_marks(d, "usr/local/bin/node2", size, ((off_a, b"node.js/v22.23.3\x00"), (off_b, b"node.js/v26.12.0\x00")))
            self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/node2"), ("version_ambiguous", None))

    def test_ollama_mark_in_a_file_larger_than_the_old_64_mib_cap(self):
        """Ollama uses the same reader. A mark inside a 80 MiB sparse file is still ok."""
        mark = b"ollama/version.Version=0.34.2 "
        with tempfile.TemporaryDirectory() as d:
            _sparse_marks(d, "usr/local/bin/ollama", 80 * 1024 * 1024, ((40 * 1024 * 1024, mark),))
            self.assertEqual(A.version_from_binary(d, "usr/local/bin/ollama"), ("ok", (0, 34, 2)))

    def test_truncated_prefix_mark_is_not_ok(self):
        """NL-04: a patched mark inside the cap and a different mark past it must not be trusted as ok."""
        cap = 1024 * 1024
        blob = b"node.js/v26.12.1\x00" + (b"\x00" * cap) + b"node.js/v26.12.0\x00"
        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/local/bin/node", blob)
            with unittest.mock.patch.dict(A.ACAPS, {"binary_cap": cap}):
                st, ver = A.node_version_from_binary(d, "usr/local/bin/node")
        self.assertNotEqual((st, ver), ("ok", (26, 12, 1)))
        self.assertEqual(st, "version_ambiguous")

    def test_unreadable_service_homes_are_a_note_not_not_visible_copies(self):
        """Arch: pacman nodejs is patched; rpcbind/sddm homes are 0700. Those homes are a note, not copies."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/passwd",
                  b"alice:x:1000:1000::/home/alice:/bin/bash\n"
                  b"rpcbind:x:32:32::/var/lib/rpcbind:/usr/bin/nologin\n"
                  b"sddm:x:33:33::/var/lib/sddm:/usr/bin/nologin\n")
            os.makedirs(os.path.join(d, "home", "alice"))
            rpc = Path(d) / "var" / "lib" / "rpcbind"
            sddm = Path(d) / "var" / "lib" / "sddm"
            rpc.mkdir(parents=True)
            sddm.mkdir(parents=True)
            os.chmod(rpc, 0o000)
            os.chmod(sddm, 0o000)
            try:
                got = A.collect_node(d, run, TABLE)
            finally:
                os.chmod(rpc, 0o700)
                os.chmod(sddm, 0o700)
        self.assertEqual(got["verdict"], "not_affected")
        self.assertEqual(got.get("note"), "2 other accounts' home folders could not be read; run as root to include them")
        sources = [v.get("source") for v in got["versions"]]
        self.assertFalse(any("rpcbind" in str(s) or "sddm" in str(s) for s in sources))
        self.assertFalse(any(v.get("reason") == "symlink" for v in got["versions"]))

    def test_exactly_one_unreadable_home_reads_as_singular(self):
        """Grammar: one account says 'account's home folder' and 'include it', never '1 other accounts home folders'."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/passwd",
                  b"alice:x:1000:1000::/home/alice:/bin/bash\n"
                  b"tor:x:43:43::/var/lib/tor:/usr/bin/nologin\n")
            os.makedirs(os.path.join(d, "home", "alice"))
            tor = Path(d) / "var" / "lib" / "tor"
            tor.mkdir(parents=True)
            os.chmod(tor, 0o000)
            try:
                got = A.collect_node(d, run, TABLE)
            finally:
                os.chmod(tor, 0o700)
        self.assertEqual(got["verdict"], "not_affected")
        self.assertEqual(got.get("note"), "1 other account's home folder could not be read; run as root to include it")

    def test_symlink_home_is_not_visible_not_a_note(self):
        """RW-10: a symlinked home is a not_visible copy. The old note hid it behind a green verdict."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "data", "alice"))
            os.makedirs(os.path.join(d, "home"))
            os.symlink(os.path.join(d, "data", "alice"), os.path.join(d, "home", "alice"))
            touch(d, "etc/passwd", b"alice:x:1000:1000::/home/alice:/bin/bash\n")
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_visible")
        self.assertNotIn("run as root", got.get("note") or "")
        self.assertTrue(any("alice" in str(v.get("source") or "") for v in got["versions"]))
        self.assertTrue(any(v.get("reason") == "symlink" for v in got["versions"]))

    def test_unreadable_existing_node_beside_a_patched_package_is_not_visible(self):
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            p = touch(d, "usr/local/bin/node", b"node.js/v22.23.0\x00")
            os.chmod(p, 0o000)
            try:
                got = A.collect_node(d, run, TABLE)
            finally:
                os.chmod(p, 0o755)
        self.assertEqual(got["verdict"], "not_visible")
        self.assertEqual(got["reason"], "unreadable")

    def test_unreadable_pnpm_parent_is_unreadable_not_a_symlink(self):
        """var/lib/<svc>/.local/share/pnpm/node was labeled symlink because _walk NV went to skipped."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/passwd", b"alice:x:1000:1000::/home/alice:/bin/bash\n")
            local = Path(d) / "home" / "alice" / ".local"
            local.mkdir(parents=True)
            os.chmod(local, 0o000)
            try:
                got = A.collect_node(d, run, TABLE)
            finally:
                os.chmod(local, 0o700)
        row = next(v for v in got["versions"] if str(v.get("source") or "").endswith("pnpm/node"))
        self.assertEqual(row["reason"], "unreadable")
        self.assertEqual(got["verdict"], "not_visible")

    def test_unlistable_home_dir_is_not_visible(self):
        """RW-10: when /home itself cannot be listed, that gap is a not_visible copy, never a green note."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            os.makedirs(home)
            os.chmod(home, 0)
            touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
            try:
                got = A.collect_node(d, run, TABLE)
            finally:
                os.chmod(home, 0o755)
        self.assertEqual(got["verdict"], "not_visible")
        self.assertNotIn("run as root", got.get("note") or "")
        self.assertTrue(any(v.get("reason") in ("unreadable", "not_dir") or str(v.get("source") or "").startswith("home")
                            for v in got["versions"]), got)

    def test_home_that_is_a_file_is_not_visible(self):
        """RW-11: a home that is a regular file is a not_visible copy, never a green note."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home"))
            Path(d, "home", "bob").write_bytes(b"not a dir")
            touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
            got = A.collect_node(d, run, TABLE)
        self.assertEqual(got["verdict"], "not_visible")
        self.assertNotIn("run as root", got.get("note") or "")

    def test_homes_past_the_cap_are_homes_not_listed(self):
        """RW-17: a walkable home past CAPS['homes'] is said, never a silent skip."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home"))
            for i in range(C.CAPS["homes"]):
                os.makedirs(os.path.join(d, "home", f"u{i:03d}"))
            os.makedirs(os.path.join(d, "srv", "late"))
            touch(d, "etc/passwd", b"late:x:9:9::/srv/late:/bin/sh\n")
            got = A.collect_node(d, run, TABLE)
        self.assertNotEqual(got["verdict"], "not_affected")
        self.assertTrue(any(v.get("reason") == "homes_not_listed" for v in got["versions"]))

    def test_homes_not_listed_cannot_green_ollama(self):
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "ollama":
                return 0, "ollama 0.35.0-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home"))
            for i in range(C.CAPS["homes"]):
                os.makedirs(os.path.join(d, "home", f"u{i:03d}"))
            os.makedirs(os.path.join(d, "srv", "late"))
            touch(d, "etc/passwd", b"late:x:9:9::/srv/late:/bin/sh\n")
            got = A._collect_product(d, run, TABLE, "ollama")
        self.assertNotEqual(got["verdict"], "not_affected")
        self.assertEqual(got.get("reason"), "homes_not_listed")

    def test_growth_after_lstat_is_truncated(self):
        """RW-07: fstat after open, so a file that grows between lstat and read is not called complete."""
        def run(argv, timeout):
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        cap = 2 * A.BINARY_CHUNK
        with tempfile.TemporaryDirectory() as d:
            p = _sparse_marks(d, "home/bob/.nvm/versions/node/v22.23.4/bin/node", 4096,
                              ((10, b"node.js/v22.23.4\x00"),))
            os.chmod(p, 0o755)
            real_open = os.open

            def grow_open(path, flags, *a, **k):
                if str(path) == p and os.path.getsize(p) == 4096:
                    with open(p, "r+b") as f:
                        f.truncate(cap + 8192)
                        f.seek(cap + 100)
                        f.write(b"node.js/v22.0.0\x00")
                return real_open(path, flags, *a, **k)

            with unittest.mock.patch.dict(A.ACAPS, {"binary_cap": cap}), unittest.mock.patch.object(A.os, "open", grow_open):
                got = A.collect_node(d, run, TABLE)
        self.assertNotEqual(got["verdict"], "not_affected")

    def test_scan_budget_stops_and_says_so(self):
        """RW-20: remaining copies become scan_budget, never silently skipped."""
        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        with tempfile.TemporaryDirectory() as d:
            touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
            blob = b"node.js/v22.23.4\x00" + b"\x00" * (1024 * 1024)
            for i in range(4):
                p = Path(d) / f"home/bob/.nvm/versions/node/v22.{i}.0/bin/node"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(blob)
                os.chmod(p, 0o755)
            with unittest.mock.patch.dict(A.ACAPS, {"scan_bytes": 2 * 1024 * 1024}):
                got = A.collect_node(d, run, TABLE)
        self.assertTrue(any(v.get("reason") == "scan_budget" for v in got["versions"]))
        self.assertEqual(got["verdict"], "not_visible")

    def test_empty_sparse_file_is_sparse_not_ok(self):
        with tempfile.TemporaryDirectory() as d:
            _sparse_marks(d, "usr/local/bin/node", 8 * 1024 * 1024, ())
            self.assertEqual(A.node_version_from_binary(d, "usr/local/bin/node"), ("sparse", None))

    def test_ollama_mark_ending_at_the_chunk_boundary_is_ok(self):
        """RW-02: a match that ends at a window end is retried; every offset near the 1 MiB boundary stays 0.5.12.

        The prefix must be dense. posix_fallocate leaves unwritten extents that SEEK_DATA
        skips, so the reader would jump to the mark and never split it. A window that ends
        after '0.5.1' of '0.5.12' would otherwise become (0,5,1) plus (0,5,12).
        """
        mark = b"ollama/version.Version=0.5.12\x00"
        size = A.BINARY_CHUNK + 64
        cut = mark.index(b"0.5.12") + len(b"0.5.1")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "usr/bin/ollama"
            p.parent.mkdir(parents=True)
            fd = os.open(str(p), os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o755)
            try:
                os.write(fd, b"\x00" * size)
                bad = []
                offsets = list(range(0, len(mark) + 2)) + [cut]
                for back in offsets:
                    off = A.BINARY_CHUNK - back
                    if off < 0:
                        continue
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, b"\x00" * size)
                    os.lseek(fd, off, os.SEEK_SET)
                    os.write(fd, mark)
                    os.fsync(fd)
                    got = A.version_from_binary(d, "usr/bin/ollama")
                    if got != ("ok", (0, 5, 12)):
                        bad.append((back, got))
            finally:
                os.close(fd)
        self.assertEqual(bad, [])

    def test_every_product_collector_home_gaps_are_never_green(self):
        """Find collectors by name, not a hardcoded list. A gap is never not_affected or absent."""
        found = []
        for name, fn in inspect.getmembers(A, inspect.isfunction):
            if name.startswith("collect_") and name != "collect_files":
                found.append(name)
                self.assertIn("apply_home_gaps", inspect.getsource(fn), name)
        self.assertIn("collect_node", found)
        self.assertIn("collect_litellm", found)
        self.assertIn("apply_home_gaps", inspect.getsource(A._collect_product))
        names = [n for n, _ in A.iter_product_collectors()]
        self.assertIn("collect_node", names)
        self.assertIn("collect_litellm", names)
        self.assertIn("_collect_product:php", names)
        self.assertIn("_collect_product:ollama", names)

        def run(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            if argv and argv[0] == "pacman" and argv[-1] == "ollama":
                return 0, "ollama 0.35.0-1\n", ""
            if argv and argv[0] == "pacman" and argv[-1] == "php":
                return 0, "php 8.3.37-1\n", ""
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        old_homes = C.CAPS["homes"]
        C.CAPS["homes"] = 3
        try:
            for reason in ("symlink", "not_dir", "unreadable", "homes_not_listed"):
                with tempfile.TemporaryDirectory() as d:
                    home = os.path.join(d, "home")
                    os.makedirs(home)
                    os.makedirs(os.path.join(d, "usr/lib/python3.12/site-packages"))
                    locked = None
                    if reason == "symlink":
                        os.symlink("/tmp", os.path.join(home, "bob"))
                        touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
                    elif reason == "not_dir":
                        Path(home, "bob").write_bytes(b"file")
                        touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
                    elif reason == "unreadable":
                        os.chmod(home, 0)
                        locked = home
                    else:
                        for i in range(C.CAPS["homes"]):
                            os.makedirs(os.path.join(home, f"u{i:03d}"))
                        os.makedirs(os.path.join(d, "srv", "late"))
                        touch(d, "etc/passwd", b"late:x:9:9::/srv/late:/bin/sh\n")
                    try:
                        for name, fn in A.iter_product_collectors():
                            got = fn(d, run, TABLE)
                            prod = got["product"] if isinstance(got.get("product"), dict) else got
                            self.assertNotIn(
                                prod.get("verdict"),
                                ("not_affected", "absent"),
                                f"{name} reason={reason} verdict={prod.get('verdict')!r}",
                            )
                    finally:
                        if locked is not None:
                            os.chmod(locked, 0o755)
        finally:
            C.CAPS["homes"] = old_homes

    def test_assess_constructs_one_scan_budget(self):
        n = {"n": 0}
        orig = A.ScanBudget.__init__

        def counting(self, *a, **k):
            n["n"] += 1
            return orig(self, *a, **k)

        def run(argv, timeout):
            if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
                return 1, "", "not found"
            raise FileNotFoundError(argv[0] if argv else "empty")

        A.ScanBudget.__init__ = counting
        try:
            with tempfile.TemporaryDirectory() as d:
                os.makedirs(os.path.join(d, "home", "bob"))
                touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
                A.assess(d, runner=run, table=TABLE)
            self.assertEqual(n["n"], 1, f"assess() must construct one ScanBudget, constructed {n['n']}")
        finally:
            A.ScanBudget.__init__ = orig

    def test_seek_data_einval_reads_dense_binary(self):
        dense = b"\x00" * (1024 * 1024) + b"node.js/v22.23.4\x00" + b"\x00" * (1024 * 1024)
        orig_lseek = os.lseek

        def fake_lseek(fd, pos, whence):
            if whence == getattr(os, "SEEK_DATA", 3):
                raise OSError(errno.EINVAL, "Invalid argument")
            return orig_lseek(fd, pos, whence)

        with tempfile.TemporaryDirectory() as d:
            touch(d, "usr/local/bin/node", dense)
            os.lseek = fake_lseek
            try:
                st, ver = A.node_version_from_binary(d, "usr/local/bin/node")
            finally:
                os.lseek = orig_lseek
        self.assertEqual(st, "ok", f"SEEK_DATA EINVAL must read sequentially, got {st!r}")
        self.assertEqual(ver, (22, 23, 4))

    def test_apply_home_gaps_keeps_vulnerable(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "home"))
            os.symlink("/tmp", os.path.join(d, "home", "bob"))
            touch(d, "etc/passwd", b"bob:x:1000:1000::/home/bob:/bin/sh\n")
            result = {"product": "node", "versions": [
                {"source": "pacman:nodejs", "version": (22, 0, 0), "verdict": "vulnerable",
                 "phrase": "vulnerable", "cves": ["CVE-1"]}],
                      "verdict": "vulnerable", "phrase": "vulnerable", "cves": ["CVE-1"]}
            got = A.apply_home_gaps(result, d)
            self.assertEqual(got["verdict"], "vulnerable")
            self.assertTrue(any(v.get("reason") == "symlink" for v in got["versions"]))
            wrapped = {"product": {"product": "litellm", "verdict": "incident", "phrase": "cook",
                                   "reason": "", "versions": []}, "hits": []}
            kept = A.apply_home_gaps(wrapped, d)
            self.assertEqual(kept["product"]["verdict"], "incident")


def _sparse_marks(root, rel, size, marks):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o755)
    try:
        for off, blob in marks:
            os.lseek(fd, off, os.SEEK_SET)
            os.write(fd, blob)
        os.ftruncate(fd, size)
    finally:
        os.close(fd)
    return str(p)


class TestReadme(unittest.TestCase):
    README = Path(SRC, "README.md").read_text()

    def section(self):
        m = __import__("re").search(r"^## Checks for the October 2026 PHP and Ollama advisories.*?(?=^## )", self.README, __import__("re").M | __import__("re").S)
        self.assertIsNotNone(m)
        return m.group(0)

    def test_the_section_says_what_is_checked_and_what_is_not(self):
        s = self.section()
        for needle in ("cannot see an attack in progress", "cannot prove a machine was not compromised",
                       "not a replacement for patching", "advisories.json", "not downloaded",
                       "fixed in 8.5.12, 8.4.27, 8.3.36 and 8.2.35", "fixed in 0.35.0", "fixed in 0.34.2",
                       "fixed in 0.17.1", "end of life: check your vendor's backport", "<php-binary> -n -v",
                       "program is never run", "Also caught by", "authorized_keys", "unix socket",
                       "The report never calls the machine safe, clean, protected, or not compromised.",
                       "changed since your baseline", "partial mitigation for CVE-2026-109619, not a full fix",
                       "the PHP default is On", "node -v", "22.23.4", "24.22.1", "26.12.1", "CVE-2026-111497"):
            self.assertIn(needle, s, needle)

    def test_the_scoring_table_matches_the_code(self):
        s = self.section()
        for rid, level, _ in SC.ADVISORY_RULES:
            row = [ln for ln in s.splitlines() if ln.startswith(f"| `{rid}` |")]
            self.assertEqual(len(row), 1, rid)
            self.assertIn(f"| {level} | {SC.ADVISORY_LEVELS[level]} |", row[0])

    def test_the_old_sentences_are_still_there(self):
        self.assertIn("pacman -Qo", self.README)
        self.assertIn("Rules are in the code.", self.README)
        self.assertIn("mutation_advisories.py", self.README)
        self.assertIn("pacman -Q", self.README)
        self.assertIn("The October 2026 PHP and Ollama table is data in", self.README)


if __name__ == "__main__":
    unittest.main()

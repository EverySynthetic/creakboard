"""Tripwires in the hourly report and on the local page: tripwire.summary() (open hits, marked-OK hits, bait states, the
chain, a silent or stopped watcher), the TRIPWIRES text block, the page view, and the report's exit code. Read-only
checks never open a bait. No network.
Run: python3 -I tests/test_tripwire_report.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import contextlib, io, json, os, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import tripwire as T  # noqa: E402
from sentinel_watch import ui as U  # noqa: E402

NOW = 1_800_000_000
SNAP = {"processes": [], "connections": []}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.home)

    def tearDown(self):
        self.tmp.cleanup()

    def planted(self):
        T.plant(self.state, home=self.home, now=NOW - 100)
        T.append(self.state, "watch_start", {}, now=NOW - 90)
        return T.load(self.state)["baits"]

    def hit(self, bait, now, who=("cat",)):
        snap = dict(SNAP, holding_it=[{"cmd": c} for c in who])
        return T.record_hit(self.state, bait, ["opened", "read"], now=now, snap=snap)


class Summary(Base):
    def test_nothing_planted(self):
        self.assertIsNone(T.summary(self.state, now=NOW))

    def test_quiet(self):
        self.planted()
        s = T.summary(self.state, now=NOW)
        self.assertEqual((s["alarm"], s["attention"], s["watcher"], s["chain"]), (False, False, "running", "ok"))
        self.assertTrue(all(b["state"] == "ok" for b in s["baits"]))

    def test_open_hit_is_an_alarm_newest_first(self):
        baits = self.planted()
        self.hit(baits[0], NOW - 50)
        self.hit(baits[1], NOW - 40, who=("python3", "rsync"))
        s = T.summary(self.state, now=NOW)
        self.assertTrue(s["alarm"])
        self.assertEqual(s["open_hit_count"], 2)
        self.assertEqual(s["open_hits"][0]["bait"], baits[1]["kind"])
        self.assertEqual(s["open_hits"][0]["holding_it"], ["python3", "rsync"])

    def test_marked_ok_hit_is_not_open(self):
        baits = self.planted()
        rec = self.hit(baits[0], NOW - 50)
        T.mark_ok(self.state, rec["seq"], now=NOW - 30)
        s = T.summary(self.state, now=NOW)
        self.assertEqual((s["open_hit_count"], s["alarm"]), (0, False))

    def test_ok_for_another_seq_does_not_hide_this_one(self):
        baits = self.planted()
        first = self.hit(baits[0], NOW - 50)
        self.hit(baits[1], NOW - 45)
        T.mark_ok(self.state, first["seq"], now=NOW - 30)
        self.assertEqual(T.summary(self.state, now=NOW)["open_hit_count"], 1)

    def test_missing_bait_is_an_alarm(self):
        baits = self.planted()
        os.unlink(baits[0]["path"])
        s = T.summary(self.state, now=NOW)
        self.assertTrue(s["alarm"])
        self.assertEqual(s["baits"][0]["state"], "missing")

    def test_broken_chain_is_an_alarm(self):
        self.planted()
        p = os.path.join(self.state, T.LOGBOOK)
        lines = Path(p).read_text().splitlines()
        rec = json.loads(lines[0])
        rec["detail"] = {"edited": True}
        lines[0] = json.dumps(rec, sort_keys=True)
        Path(p).write_text("\n".join(lines) + "\n")
        s = T.summary(self.state, now=NOW)
        self.assertEqual((s["chain"], s["alarm"]), ("broken", True))
        self.assertIn("LOGBOOK CHAIN BROKEN", "\n".join(R.tripwire_text(s)))

    def test_silent_watcher_needs_attention_not_alarm(self):
        self.planted()
        s = T.summary(self.state, now=NOW + T.GAP_AFTER + 10)
        self.assertEqual((s["watcher"], s["attention"], s["alarm"]), ("silent", True, False))

    def test_recent_heartbeat_is_running(self):
        self.planted()
        T.append(self.state, "heartbeat", {}, now=NOW + T.GAP_AFTER)
        self.assertEqual(T.summary(self.state, now=NOW + T.GAP_AFTER + 10)["watcher"], "running")

    def test_stopped_and_never_started(self):
        T.plant(self.state, home=self.home, now=NOW)
        self.assertEqual(T.summary(self.state, now=NOW)["watcher"], "never_started")
        T.append(self.state, "watch_start", {}, now=NOW + 1)
        T.append(self.state, "watch_stop", {}, now=NOW + 2)
        self.assertEqual(T.summary(self.state, now=NOW + 3)["watcher"], "stopped")

    def test_gap_needs_attention(self):
        self.planted()
        T.append(self.state, "heartbeat", {}, now=NOW + T.GAP_AFTER + 500)
        s = T.summary(self.state, now=NOW + T.GAP_AFTER + 501)
        self.assertEqual((s["gaps"], s["attention"]), (1, True))

    def test_summary_never_opens_a_bait(self):
        baits = self.planted()
        real_open = open

        def guard(path, *a, **k):
            if os.path.abspath(str(path)) in {b["path"] for b in baits}:
                raise AssertionError("summary opened a bait")
            return real_open(path, *a, **k)
        with unittest.mock.patch("builtins.open", guard):
            T.summary(self.state, now=NOW)

    def test_summary_writes_nothing(self):
        self.planted()
        before = Path(self.state, T.LOGBOOK).read_bytes()
        T.summary(self.state, now=NOW)
        self.assertEqual(Path(self.state, T.LOGBOOK).read_bytes(), before)


class Words(Base):
    def test_hit_text(self):
        baits = self.planted()
        rec = self.hit(baits[0], NOW - 50, who=("evil",))
        t = "\n".join(R.tripwire_text(T.summary(self.state, now=NOW)))
        self.assertIn("1 touch(es) not marked OK", t)
        self.assertIn(f"#{rec['seq']}", t)
        self.assertIn("held open by evil", t)
        self.assertIn("creakboard logbook export", t)

    def test_problem_lines(self):
        baits = self.planted()
        os.unlink(baits[0]["path"])
        t = "\n".join(R.tripwire_text(T.summary(self.state, now=NOW + T.GAP_AFTER + 10)))
        self.assertIn("MISSING", t)
        self.assertIn("SILENT", t)

    def test_report_puts_tripwires_before_findings(self):
        baits = self.planted()
        self.hit(baits[0], NOW - 50)
        rep = {"status": "no_changes_observed", "counts": {"findings": 0, "alerts": 0, "not_visible": 0}, "alert_threshold": 70,
               "findings": [], "omitted": 0, "scope": "watch", "not_baselined": [], "limits": "limits",
               "tripwires": T.summary(self.state, now=NOW)}
        text = R.render_text(rep)
        self.assertLess(text.index("TRIPWIRES:"), text.index("limits"))
        self.assertEqual(text.splitlines()[2], "TRIPWIRES: 1 touch(es) not marked OK")

    def test_report_quiet_line(self):
        self.planted()
        rep = {"status": "no_changes_observed", "counts": {"findings": 0, "alerts": 0, "not_visible": 0}, "alert_threshold": 70,
               "findings": [], "omitted": 0, "scope": "watch", "not_baselined": [], "limits": "limits",
               "tripwires": T.summary(self.state, now=NOW)}
        text = R.render_text(rep)
        self.assertIn("Tripwires: 3 bait(s) in place", text)
        self.assertNotIn("TRIPWIRES:", text)

    def test_page_view(self):
        baits = self.planted()
        self.assertEqual(U._tripwires_view(None)["show"], False)
        self.assertFalse(U._tripwires_view(T.summary(self.state, now=NOW))["alarm"])
        self.hit(baits[0], NOW - 50)
        v = U._tripwires_view(T.summary(self.state, now=NOW))
        self.assertTrue(v["alarm"])
        self.assertTrue(v["lines"][0].startswith("TRIPWIRES:"))
        self.assertIn("tripwires", U.build_view({"tripwires": T.summary(self.state, now=NOW)}))


class ExitCode(Base):
    def test_report_exit_4_on_an_open_hit(self):
        baits = self.planted()
        self.hit(baits[0], NOW - 50)
        root = os.path.join(self.tmp.name, "root")
        os.makedirs(root)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            S.main(["--state", self.state, "--root", root, "baseline"])
            rc = S.main(["--state", self.state, "--root", root, "report"])
        self.assertEqual(rc, 4)
        self.assertIn("TRIPWIRES:", out.getvalue())

    def test_report_exit_0_when_quiet(self):
        self.planted()
        root = os.path.join(self.tmp.name, "root")
        os.makedirs(root)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            S.main(["--state", self.state, "--root", root, "baseline"])
            with unittest.mock.patch.object(T.time, "time", return_value=NOW):
                rc = S.main(["--state", self.state, "--root", root, "report"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()

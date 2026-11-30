"""`creakboard service install | remove | status` (service.py): the shipped unit templates match packaging/, the command path
is checked before anything is written, the owner's own unit files are never overwritten or deleted, the tripwire watcher
starts only when something is planted, and systemctl is called in the right order. systemctl itself is never run: every
call goes to an injected fake.
Run: python3 -I tests/test_service.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import contextlib, io, os, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import service as V  # noqa: E402
from sentinel_watch import tripwire as T  # noqa: E402

BIN = "/home/someone/.local/bin/creakboard"
REAL = Path(__file__).resolve().parent.parent      # the real tree, for the packaging/ copies


class Fake:
    def __init__(self, fail=()):
        self.calls, self.fail = [], set(fail)

    def __call__(self, *args):
        self.calls.append(args)
        return (1, "boom") if args[0] in self.fail else (0, "")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.d = V.unit_dir(self.home)

    def tearDown(self):
        self.tmp.cleanup()


class Templates(Base):
    def test_shipped_units_match_packaging(self):
        for n in (*V.BASIC, V.TRIP):
            self.assertEqual((V.UNITS_DIR / n).read_text(), (REAL / "packaging" / n).read_text(), n)

    def test_render(self):
        t = V.render("creakboard.service", BIN)
        self.assertTrue(t.startswith(V.MARK))
        self.assertIn(f"ExecStart={BIN} run", t)
        self.assertNotIn("@CREAKBOARD_BIN@", t)
        self.assertIn(f"ExecStart={BIN} tripwire watch", V.render(V.TRIP, BIN))

    def test_unsafe_paths_refused(self):
        for bad in ("creakboard", "relative/creakboard", "/a b/creakboard", "/a%h/creakboard", "/a\n/creakboard",
                    "/a/../etc/creakboard", "/a'b", '/a"b', "/a;rm", "", None, "/" + "a" * 500):
            with self.assertRaises(ValueError, msg=repr(bad)):
                V.render("creakboard.service", bad)

    def test_unsafe_path_writes_nothing(self):
        with self.assertRaises(ValueError):
            V.install("/bad path", home=self.home, run=Fake())
        self.assertFalse(self.d.exists() and any(self.d.iterdir()))


class Install(Base):
    def test_basic(self):
        f = Fake()
        got = V.install(BIN, home=self.home, run=f)
        self.assertEqual(sorted(got["written"]), sorted(V.BASIC))
        self.assertEqual(got["enabled"], ["creakboard.timer"])
        self.assertEqual(f.calls, [("daemon-reload",), ("enable", "--now", "creakboard.timer")])
        self.assertFalse((self.d / V.TRIP).exists())

    def test_tripwires_when_planted(self):
        f = Fake()
        got = V.install(BIN, tripwires=True, home=self.home, run=f, planted=True)
        self.assertIn(V.TRIP, got["written"])
        self.assertIn(("enable", "--now", V.TRIP), f.calls)
        self.assertEqual(got["enabled"], ["creakboard.timer", V.TRIP])

    def test_tripwires_not_started_when_nothing_planted(self):
        f = Fake()
        got = V.install(BIN, tripwires=True, home=self.home, run=f, planted=False)
        self.assertNotIn(("enable", "--now", V.TRIP), f.calls)
        self.assertTrue(any("nothing is planted" in e for e in got["errors"]))

    def test_owner_unit_never_overwritten(self):
        self.d.mkdir(parents=True)
        mine = "[Service]\nExecStart=/my/own/thing\n"
        (self.d / "creakboard.timer").write_text(mine)
        f = Fake()
        got = V.install(BIN, home=self.home, run=f)
        self.assertEqual((self.d / "creakboard.timer").read_text(), mine)
        self.assertIn("creakboard.timer", got["refused"])
        self.assertNotIn(("enable", "--now", "creakboard.timer"), f.calls)

    def test_symlink_refused(self):
        self.d.mkdir(parents=True)
        target = Path(self.home, "elsewhere")
        target.write_text(V.MARK + "old\n")
        os.symlink(target, self.d / "creakboard.service")
        got = V.install(BIN, home=self.home, run=Fake())
        self.assertIn("creakboard.service", got["refused"])
        self.assertEqual(target.read_text(), V.MARK + "old\n")

    def test_same_text_kept(self):
        V.install(BIN, home=self.home, run=Fake())
        got = V.install(BIN, home=self.home, run=Fake())
        self.assertEqual(sorted(got["kept"]), sorted(V.BASIC))
        self.assertEqual(got["written"], [])

    def test_our_old_version_is_updated(self):
        V.install("/old/path/creakboard", home=self.home, run=Fake())
        got = V.install(BIN, home=self.home, run=Fake())
        self.assertIn("creakboard.service", got["written"])
        self.assertIn(BIN, (self.d / "creakboard.service").read_text())

    def test_reload_failure_enables_nothing(self):
        f = Fake(fail={"daemon-reload"})
        got = V.install(BIN, home=self.home, run=f)
        self.assertEqual(f.calls, [("daemon-reload",)])
        self.assertEqual(got["enabled"], [])
        self.assertTrue(got["errors"])

    def test_enable_failure_reported(self):
        got = V.install(BIN, home=self.home, run=Fake(fail={"enable"}))
        self.assertEqual(got["enabled"], [])
        self.assertTrue(any("creakboard.timer" in e for e in got["errors"]))


class Remove(Base):
    def test_removes_only_ours(self):
        V.install(BIN, tripwires=True, home=self.home, run=Fake())
        (self.d / "creakboard.service").write_text("[Service]\nmine\n")
        f = Fake()
        got = V.remove(home=self.home, run=f)
        self.assertEqual(sorted(got["removed"]), sorted(["creakboard.timer", V.TRIP]))
        self.assertEqual(got["left"], ["creakboard.service"])
        self.assertTrue((self.d / "creakboard.service").exists())
        self.assertFalse((self.d / "creakboard.timer").exists())
        self.assertIn(("disable", "--now", "creakboard.timer"), f.calls)
        self.assertEqual(f.calls[-1], ("daemon-reload",))

    def test_nothing_installed(self):
        self.assertEqual(V.remove(home=self.home, run=Fake())["removed"], [])

    def test_status(self):
        self.assertEqual(V.status(home=self.home, run=Fake())["creakboard.timer"], "not installed")
        V.install(BIN, home=self.home, run=Fake())
        self.assertNotIn("not installed", V.status(home=self.home, run=lambda *a: (0, "enabled"))["creakboard.timer"])


class Cli(Base):
    def setUp(self):
        super().setUp()
        self.env = unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.home, ".config")})
        self.env.start()
        self.fake = Fake()
        self.patch = unittest.mock.patch.object(V, "_systemctl", self.fake)
        self.patch.start()
        self.state = os.path.join(self.home, "state")

    def tearDown(self):
        self.patch.stop()
        self.env.stop()
        super().tearDown()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = S.main(["--state", self.state, *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_install_and_remove(self):
        rc, out, _ = self.run_cli("service", "install", "--bin", BIN)
        self.assertEqual(rc, 0)
        self.assertIn("enabled and started creakboard.timer", out)
        self.assertIn("enable-linger", out)
        rc, out, _ = self.run_cli("service", "remove")
        self.assertEqual(rc, 0)
        self.assertIn("stopped and removed creakboard.timer", out)

    def test_tripwires_need_planting(self):
        rc, _, err = self.run_cli("service", "install", "--tripwires", "--bin", BIN)
        self.assertEqual(rc, 1)
        self.assertIn("nothing is planted", err)
        T.plant(self.state, home=os.path.join(self.home, "h"))
        rc, out, _ = self.run_cli("service", "install", "--tripwires", "--bin", BIN)
        self.assertEqual(rc, 0)
        self.assertIn(f"enabled and started {V.TRIP}", out)

    def test_bad_bin(self):
        rc, _, err = self.run_cli("service", "install", "--bin", "/has space/creakboard")
        self.assertEqual(rc, 2)
        self.assertIn("refusing", err)
        self.assertEqual(self.fake.calls, [])


if __name__ == "__main__":
    unittest.main()

"""Creakboard tripwires (tripwire.py): planting never overwrites, the logbook chain catches a cut or an edit, a real read of
a bait through real inotify becomes exactly one hit and one push, our own status check and our own scan never trip a bait,
and the evidence export holds what it says. No network: the push sender is injected.
Run: python3 -I tests/test_tripwire.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import json, os, stat, sys, tempfile, threading, time, unittest, zipfile
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import tripwire as T  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402

SNAP = {"processes": [], "connections": []}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.home)

    def tearDown(self):
        self.tmp.cleanup()

    def run_watch(self, action, settle=0.3, after=T.COALESCE + 1.2, sender=None, notify_config=None):
        """Real inotify, real files: start the watcher, do `action`, wait for the coalesce window, stop it."""
        done = threading.Event()
        out = {}
        th = threading.Thread(target=lambda: out.setdefault("hits", T.watch(
            self.state, notify_config=notify_config, stop=done.is_set, snap=SNAP, sender=sender)))
        th.start()
        time.sleep(settle)
        action()
        time.sleep(after)
        done.set()
        th.join(10)
        self.assertFalse(th.is_alive())
        return out["hits"]


class Plant(Base):
    def test_plants_three_private_baits(self):
        res = T.plant(self.state, home=self.home)
        self.assertEqual(len(res["planted"]), 3)
        for b in res["planted"]:
            st = os.lstat(b["path"])
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            with open(b["path"], "rb") as f:
                self.assertIn(b["token"].encode(), f.read())
        self.assertEqual(T.load(self.state)["format"], T.FORMAT)

    def test_never_overwrites_a_real_file(self):
        real = os.path.join(self.home, ".ssh", "id_ed25519_backup")
        os.makedirs(os.path.dirname(real))
        with open(real, "w") as f:
            f.write("MY REAL KEY")
        res = T.plant(self.state, home=self.home)
        with open(real) as f:
            self.assertEqual(f.read(), "MY REAL KEY")
        self.assertIn({"kind": "ssh_key", "path": real, "why": "exists_not_ours"}, res["skipped"])
        self.assertEqual(len(res["planted"]), 2)

    def test_second_plant_adds_nothing(self):
        T.plant(self.state, home=self.home)
        res = T.plant(self.state, home=self.home)
        self.assertEqual(res["planted"], [])
        self.assertEqual({x["why"] for x in res["skipped"]}, {"already_planted"})
        self.assertEqual(len(T.load(self.state)["baits"]), 3)

    def test_bait_state_sees_a_swap(self):
        b = T.plant(self.state, home=self.home)["planted"][0]
        self.assertEqual(T.bait_state(b), "ok")
        os.unlink(b["path"])
        self.assertEqual(T.bait_state(b), "missing")


class Logbook(Base):
    def fill(self, n=5):
        for i in range(n):
            T.append(self.state, "heartbeat", {"i": i}, now=1000 + i)

    def lines(self):
        with open(os.path.join(self.state, T.LOGBOOK)) as f:
            return f.read().splitlines()

    def put(self, lines):
        with open(os.path.join(self.state, T.LOGBOOK), "w") as f:
            f.write("\n".join(lines) + "\n")

    def test_two_writers_at_once_get_different_seq(self):
        import fcntl
        self.fill(1)
        fd = os.open(os.path.join(self.state, T.LOGBOOK), os.O_WRONLY | os.O_APPEND)
        fcntl.flock(fd, fcntl.LOCK_EX)                                    # another writer is mid-way
        th = threading.Thread(target=T.append, args=(self.state, "ok", {}), kwargs={"now": 2000})
        th.start()
        time.sleep(0.2)
        rec = {"seq": 2, "time": 1500, "kind": "hit", "detail": {}, "prev": json.loads(self.lines()[-1])["hash"]}
        rec["hash"] = T._digest(rec)
        os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
        os.close(fd)                                                      # releases the lock
        th.join(5)
        self.assertEqual([json.loads(x)["seq"] for x in self.lines()], [1, 2, 3])
        self.assertEqual(T.verify(self.state)["status"], "ok")

    def test_clean_chain_verifies(self):
        self.fill()
        res = T.verify(self.state)
        self.assertEqual((res["status"], res["lines"]), ("ok", 5))

    def test_edit_is_caught(self):
        self.fill()
        ls = self.lines()
        rec = json.loads(ls[2])
        rec["detail"] = {"i": 99}
        ls[2] = json.dumps(rec, sort_keys=True)
        self.put(ls)
        self.assertEqual(T.verify(self.state)["status"], "broken")

    def test_cut_is_caught(self):
        self.fill()
        ls = self.lines()
        del ls[2]
        self.put(ls)
        self.assertEqual(T.verify(self.state)["status"], "broken")

    def test_cut_and_renumber_is_caught(self):
        self.fill()
        ls = [json.loads(x) for x in self.lines()]
        del ls[2]
        for i, r in enumerate(ls, 1):
            r["seq"] = i
        self.put([json.dumps(r, sort_keys=True) for r in ls])
        self.assertEqual(T.verify(self.state)["status"], "broken")

    def rewrite(self, recs):
        """What a careful intruder does: re-hash every line after the change so the hashes look right."""
        out = []
        for r in recs:
            r = dict(r)
            r["hash"] = T._digest(r)
            out.append(json.dumps(r, sort_keys=True))
        self.put(out)

    def test_cut_with_rehash_but_no_renumber_is_caught(self):
        self.fill()
        recs = [json.loads(x) for x in self.lines()]
        del recs[2]
        recs[2]["prev"] = recs[1]["hash"]
        for i in range(3, len(recs)):
            recs[i]["prev"] = T._digest(dict(recs[i - 1]))
        self.rewrite(recs)
        self.assertIn("seq", T.verify(self.state)["problem"])

    def test_a_line_from_another_chain_is_caught(self):
        self.fill()
        recs = [json.loads(x) for x in self.lines()]
        recs[2]["prev"] = "f" * 64
        self.rewrite(recs[:3] + [])
        self.assertIn("chain", T.verify(self.state)["problem"])

    def test_gap_in_heartbeats_is_reported(self):
        T.append(self.state, "watch_start", {}, now=1000)
        T.append(self.state, "heartbeat", {}, now=1000 + 3600)
        T.append(self.state, "heartbeat", {}, now=1000 + 3600 + T.GAP_AFTER + 1)
        res = T.verify(self.state)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(res["gaps"]), 1)

    def test_restart_is_not_a_gap(self):
        T.append(self.state, "watch_start", {}, now=1000)
        T.append(self.state, "watch_stop", {}, now=1100)
        T.append(self.state, "watch_start", {}, now=1000 + 10 * T.GAP_AFTER)
        self.assertEqual(T.verify(self.state)["gaps"], [])

    def test_mark_ok_appends_never_edits(self):
        T.plant(self.state, home=self.home)
        b = T.load(self.state)["baits"][0]
        hit = T.record_hit(self.state, b, ["opened"], snap=SNAP)
        before = self.lines()
        self.assertIsNotNone(T.mark_ok(self.state, hit["seq"]))
        after = self.lines()
        self.assertEqual(after[: len(before)], before)
        self.assertEqual(json.loads(after[-1])["kind"], "marked_ok")
        self.assertIsNone(T.mark_ok(self.state, 9999))


class Watch(Base):
    def test_a_real_read_is_one_hit_and_one_push(self):
        T.plant(self.state, home=self.home)
        bait = T.load(self.state)["baits"][1]["path"]
        sent = []
        cfg = os.path.join(self.tmp.name, "notify.json")
        with open(cfg, "w") as f:
            json.dump({"url": "http://127.0.0.1:9/topic"}, f)
        os.chmod(cfg, 0o600)

        def read_it():
            with open(bait, "rb") as f:
                f.read()
        hits = self.run_watch(read_it, sender=lambda c, msg, tok: sent.append(msg) or True, notify_config=cfg)
        self.assertEqual(hits, 1)
        recs = T.records(self.state, "hit")
        self.assertEqual(len(recs), 1)
        self.assertIn("opened", recs[0]["detail"]["events"])
        self.assertEqual(len(sent), 1)
        self.assertIn(f"#{recs[0]['seq']}", sent[0])
        self.assertTrue(os.path.isfile(os.path.join(self.state, T.SNAPSHOTS, recs[0]["detail"]["snapshot"] + ".json")))
        self.assertEqual(T.verify(self.state)["status"], "ok")

    def test_a_reader_still_holding_it_is_named(self):
        import subprocess
        T.plant(self.state, home=self.home)
        bait = T.load(self.state)["baits"][2]["path"]
        procs = []

        def hold():
            procs.append(subprocess.Popen(["python3", "-I", "-c", f"f=open({bait!r},'rb');import time;time.sleep(4)"]))
        self.run_watch(hold, after=T.COALESCE + 1.5)
        procs[0].wait(10)
        rec = T.records(self.state, "hit")[0]
        self.assertTrue(any("time.sleep(4)" in c for c in rec["detail"]["holding_it"]), rec["detail"])

    def test_a_burst_is_one_hit(self):
        T.plant(self.state, home=self.home)
        bait = T.load(self.state)["baits"][0]["path"]

        def burst():
            for _ in range(3):              # spread over 1.2 s, inside the 2 s window: without coalescing this is 3 hits
                with open(bait, "rb") as f:
                    f.read()
                time.sleep(0.6)
        self.assertEqual(self.run_watch(burst), 1)

    def test_our_own_status_never_trips(self):
        T.plant(self.state, home=self.home)

        def look():
            for b in T.load(self.state)["baits"]:
                T.bait_state(b)
            T.verify(self.state)
        self.assertEqual(self.run_watch(look), 0)
        self.assertEqual(T.records(self.state, "hit"), [])

    def test_our_own_scan_never_trips(self):
        root = os.path.join(self.tmp.name, "root")
        home = os.path.join(root, "home", "u")
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(home)
        with open(os.path.join(root, "etc", "passwd"), "w") as f:
            f.write(f"u:x:{os.getuid()}:{os.getgid()}::/home/u:/bin/bash\n")
        T.plant(self.state, home=home)
        scan_state = os.path.join(self.tmp.name, "scan_state")

        def scan():
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                S.main(["--root", root, "--state", scan_state, "--no-posture", "report"])
        self.assertEqual(self.run_watch(scan, after=T.COALESCE + 2), 0)

    def test_nothing_planted_is_minus_one(self):
        self.assertEqual(T.watch(self.state, stop=lambda: True, snap=SNAP), -1)

    def test_a_broken_snapshot_still_writes_the_line(self):
        import unittest.mock
        from sentinel_watch import connections
        T.plant(self.state, home=self.home)
        b = T.load(self.state)["baits"][0]
        with unittest.mock.patch.object(connections, "collect", side_effect=RuntimeError("boom")):
            snap = T.snapshot()
        self.assertEqual(snap["connections"][0]["status"], "not_visible")
        rec = T.record_hit(self.state, b, ["opened"], snap=snap)
        self.assertEqual(rec["kind"], "hit")

    def test_an_empty_plant_list_is_minus_one(self):
        os.makedirs(self.state)
        with open(os.path.join(self.state, T.TRIPWIRES), "w") as f:
            json.dump({"format": T.FORMAT, "baits": []}, f)
        self.assertEqual(T.watch(self.state, stop=lambda: True, snap=SNAP), -1)


class Export(Base):
    def test_zip_holds_the_evidence(self):
        T.plant(self.state, home=self.home)
        b = T.load(self.state)["baits"][0]
        hit = T.record_hit(self.state, b, ["opened"], snap=SNAP)
        out = os.path.join(self.tmp.name, "ev.zip")
        res = T.export(self.state, out)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        with zipfile.ZipFile(out) as z:
            names = set(z.namelist())
            self.assertIn("WHAT_TO_DO.txt", names)
            self.assertIn(T.LOGBOOK, names)
            self.assertIn(f"{T.SNAPSHOTS}/{hit['detail']['snapshot']}.json", names)
            self.assertIn("ic3.gov", z.read("WHAT_TO_DO.txt").decode())


class Cli(Base):
    def test_plant_status_verify(self):
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(S.main(["--state", self.state, "tripwire", "plant", "--home", self.home]), 0)
            self.assertEqual(S.main(["--state", self.state, "tripwire", "status", "--json"]), 0)
            self.assertEqual(S.main(["--state", self.state, "logbook", "verify"]), 0)
        self.assertIn("planted ssh_key", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

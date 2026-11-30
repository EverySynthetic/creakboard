"""U-MIG4: the first `run` after an update, against a baseline Creakboard 0.6.7 wrote, must not alert or push for what only
the new readers show (exact duplicate lines, alias and mask links, enabled user units, linked autostart entries), and a key
that is really new must still alert and push. Everything runs on a fake tree in a temp folder."""
import contextlib, io, json, os, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from sentinel_watch import baseline as B  # noqa: E402
from sentinel_watch import collectors as K  # noqa: E402
from sentinel_watch import legacy as L  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402

K1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq6CDXF4vOJdfGgDm1nsNCcIPwB1WBlYtLLljVyHsXn owner@laptop"
K2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOmXmQ8Kdg1fJk0dcrN3y7d2iT8y2tKXbS8mZPjUpEqA phone"
K3 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUm stranger"


class FirstRunAfterUpdate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root, self.state = Path(self.tmp.name) / "root", Path(self.tmp.name) / "state"
        self.notify = Path(self.tmp.name) / "notify.json"
        self.notify.write_text(json.dumps({"url": "https://ntfy.sh/topic"}))
        os.chmod(self.notify, 0o600)
        w, ln = self.w, self.ln
        w("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:A:/home/alice:/bin/zsh\n"
                        "alice:x:1000:1000:A:/home/alice:/bin/zsh\n")
        w("etc/group", "root:x:0:\nwheel:x:998:alice\nwheel:x:998:alice\n")
        # the same keys twice, word for word or with another comment (0.6.7 kept the last line, this version the first)
        w("home/alice/.ssh/authorized_keys", f"{K1}\n{K2}\n{K1.rsplit(' ', 1)[0]} owner@old-laptop\n{K2}\n")
        for n in ("sddm.service", "systemd-networkd.service", "getty@.service", "sshd.service"):
            w(f"usr/lib/systemd/system/{n}", f"[Service]\nExecStart=/usr/bin/{n.split('.')[0]}\n")
        ln("etc/systemd/system/display-manager.service", "/usr/lib/systemd/system/sddm.service")
        ln("etc/systemd/system/dbus-org.freedesktop.network1.service", "/usr/lib/systemd/system/systemd-networkd.service")
        ln("etc/systemd/system/autovt@.service", "/usr/lib/systemd/system/getty@.service")
        ln("etc/systemd/system/multi-user.target.wants/sshd.service", "/usr/lib/systemd/system/sshd.service")
        ln("etc/systemd/system/systemd-rfkill.service", "/dev/null")
        for n in ("wireplumber.service", "syncthing.service"):
            w(f"usr/lib/systemd/user/{n}", f"[Service]\nExecStart=/usr/bin/{n.split('.')[0]}\n")
        ln("etc/systemd/user/pipewire-session-manager.service", "/usr/lib/systemd/user/wireplumber.service")
        w("home/alice/.config/systemd/user/backup.service", "[Service]\nExecStart=/usr/bin/restic backup\n")
        w("home/alice/.config/systemd/user/backup.timer", "[Timer]\nOnCalendar=daily\n")
        ln("home/alice/.config/systemd/user/timers.target.wants/backup.timer", "/home/alice/.config/systemd/user/backup.timer")
        ln("home/alice/.config/systemd/user/default.target.wants/syncthing.service", "/usr/lib/systemd/user/syncthing.service")
        ln("home/alice/.config/systemd/user/syncthing-alias.service", "/usr/lib/systemd/user/syncthing.service")
        ln("home/alice/.config/systemd/user/tracker-miner.service", "/dev/null")
        ln("home/alice/.config/autostart/kdeconnect.desktop", "/usr/share/applications/org.kde.kdeconnect.daemon.desktop")
        self.write_old_baseline()

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def ln(self, rel, target):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, p)

    def cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = S.main(["--root", str(self.root), "--state", str(self.state), "--no-posture", *args])
        return rc, buf.getvalue()

    def write_old_baseline(self):
        """A baseline as 0.6.7 wrote it: its readers (legacy.py is a copy) for the machine, and no version in the file."""
        self.assertEqual(self.cli("--agents", "baseline")[0], 0)
        data = json.loads((self.state / "baseline.json").read_text())
        data.pop(B.VERSION_KEY)
        data.update({k: L.READERS[k](str(self.root)) for k in L.SOURCES})
        (self.state / "baseline.json").write_text(json.dumps(data))

    def run_once(self):
        sent = []
        with unittest.mock.patch("sentinel_watch.notify._post", lambda cfg, msg, tok: sent.append(msg) or True):
            rc, out = self.cli("run", "--json", "--notify-config", str(self.notify))
        return rc, json.loads(out), sent

    def test_nothing_changed_means_no_alert_no_push_and_the_extra_shows_once(self):
        rc, rep, sent = self.run_once()
        self.assertEqual((rc, rep["counts"]["alerts"], rep["alert_ids"], sent), (0, 0, [], []), rep["findings"])
        self.assertEqual(rep["findings"], [])
        self.assertGreater(rep["newly_visible"]["count"], 0)
        self.assertTrue(rep["newly_visible"]["saved"])
        self.assertEqual(json.loads((self.state / "baseline.json").read_text())[B.VERSION_KEY], [S.__version__])
        rc, rep, sent = self.run_once()
        self.assertEqual((rc, rep["findings"], sent), (0, [], []))
        self.assertNotIn("newly_visible", rep)                          # folded into the baseline: never shown again

    def test_a_really_new_key_added_at_the_same_time_still_alerts_and_pushes(self):
        with open(self.root / "home/alice/.ssh/authorized_keys", "a") as f:
            f.write(K3 + "\n")
        rc, rep, sent = self.run_once()
        self.assertEqual(rc, 4)
        alerts = [f for f in rep["findings"] if f["severity"] >= rep["alert_threshold"]]
        fp = K._parse_key_line(K3)["fingerprint"]
        self.assertEqual([(f["status"], f["kind"], fp in f["title"]) for f in alerts], [("new", "ssh_key", True)])
        self.assertEqual(len(sent), 1)
        self.assertEqual(rep["alert_ids"], [alerts[0]["id"]])
        self.assertNotIn(alerts[0]["id"], [f["id"] for f in rep["newly_visible"]["findings"]])
        rc, rep, sent = self.run_once()                                 # not folded away: it stays until a new baseline
        self.assertEqual([f["kind"] for f in rep["findings"] if f["severity"] >= rep["alert_threshold"]], ["ssh_key"])

    def test_a_forced_command_put_on_a_known_key_at_the_same_time_still_alerts(self):
        ak = self.root / "home/alice/.ssh/authorized_keys"
        ak.write_text(ak.read_text().replace(K2 + "\n", 'command="/tmp/.x/p" ' + K2 + "\n", 1))
        rc, rep, sent = self.run_once()
        alerts = [(f["status"], f["kind"]) for f in rep["findings"] if f["severity"] >= rep["alert_threshold"]]
        self.assertIn(("changed", "ssh_key"), alerts)
        self.assertEqual((rc, len(sent)), (4, 1))


if __name__ == "__main__":
    unittest.main()

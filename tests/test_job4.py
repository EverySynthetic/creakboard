"""Connections, neighbour devices, watch, and opt-in explanations. Fixtures only: nothing here reads this machine."""
import contextlib, io, json, os, socket, stat, struct, sys, threading, unittest, unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import baseline, connections as C, explain as E, neighbors as N, posture, report as R, scan as S, scoring as SC  # noqa: E402

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def iphex(addr):
    return f"{struct.unpack('<I', socket.inet_aton(addr))[0]:08X}"


def sock(local, lport, remote, rport, state, inode, uid=1000):
    return (f"   0: {iphex(local)}:{lport:04X} {iphex(remote)}:{rport:04X} {state} "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1 0000000000000000 100 0 0 10 0\n")


def tables(root, lines, proto="tcp"):
    for name in ("tcp", "tcp6", "udp", "udp6"):
        path = Path(root) / "proc" / "net" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(HDR + (lines if name == proto else ""))


def proc(root, pid, inode, exe, comm, on_disk=True):
    base = Path(root) / "proc" / str(pid)
    (base / "fd").mkdir(parents=True, exist_ok=True)
    os.symlink(f"socket:[{inode}]", base / "fd" / "3")
    os.symlink(exe, base / "exe")
    (base / "comm").write_text(comm + "\n")
    if on_disk and exe.startswith("/") and not exe.endswith(" (deleted)"):
        dest = Path(root) / exe.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"x")
        return dest
    return None


def program(ident, ports, name="curl", exe="/usr/bin/curl", deleted=False, risky=False, why=None, addrs=None):
    addrs = addrs or ["1.2.3.4"]
    return {"kind": "connection", "status": "ok", "identity": ident, "name": name, "exe": exe, "deleted": deleted,
            "risky_dir": risky, "risky_why": why or [], "ports": list(ports), "address_count": len(addrs), "addresses": addrs}


def dev(ip, mac, iface="eth0", state="REACHABLE"):
    return {"kind": "neighbor", "status": "ok", "dev": iface, "ip": ip, "mac": mac, "state": state}


def rules(changes):
    return [c["rule"] for c in changes]


def scored(change, kind):
    if kind == "connection":
        f = C.to_finding(change)
    else:
        f = N.to_finding(change)
    f["severity"] = SC.score(f)
    return f


def cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = S.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Connections(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.environ.get("TMPDIR", "/tmp")) / f"creakboard-job4-{os.getpid()}-{id(self)}"
        self.root = self.tmp / "root"
        self.root.mkdir(parents=True)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in sorted(self.tmp.rglob("*"), reverse=True):
            try:
                if p.is_dir():
                    os.chmod(p, 0o700)
            except OSError:
                pass
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_established_tcp_is_attributed_and_loopback_listen_and_unconnected_udp_are_not(self):
        lines = sock("10.0.0.8", 40000, "1.2.3.4", 443, "01", 111) + sock("10.0.0.8", 40001, "127.0.0.1", 80, "01", 222)
        lines += sock("0.0.0.0", 9000, "0.0.0.0", 0, "0A", 333)
        tables(self.root, lines)
        udp = Path(self.root) / "proc" / "net" / "udp"
        udp.write_text(HDR + sock("10.0.0.8", 40002, "0.0.0.0", 0, "07", 444))
        proc(self.root, 10, 111, "/usr/bin/curl", "curl")
        proc(self.root, 11, 222, "/usr/bin/curl", "curl")
        facts = [f for f in C.collect(str(self.root)) if f.get("status") == "ok"]
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["name"], "curl")
        self.assertEqual(facts[0]["ports"], [443])
        self.assertEqual(facts[0]["address_count"], 1)
        self.assertEqual(facts[0]["addresses"], ["1.2.3.4"])
        self.assertFalse(facts[0]["risky_dir"])
        self.assertFalse(facts[0]["deleted"])
        self.assertNotIn("none", json.dumps(facts).lower())

    def test_unreadable_processes_are_counted_and_not_reported_as_none(self):
        tables(self.root, sock("10.0.0.8", 40000, "1.2.3.4", 443, "01", 111))
        proc(self.root, 10, 111, "/usr/bin/curl", "curl")
        hidden = Path(self.root) / "proc" / "99"
        hidden.mkdir()
        (hidden / "comm").write_text("other\n")
        os.chmod(hidden, 0)
        facts = C.collect(str(self.root))
        marker = [f for f in facts if f.get("reason") == "unreadable_processes"]
        self.assertEqual(len(marker), 1)
        self.assertGreaterEqual(marker[0]["count"], 1)
        self.assertEqual(marker[0]["status"], "not_visible")
        names = [f.get("name") for f in facts if f.get("status") == "ok"]
        self.assertEqual(names, ["curl"])
        self.assertNotIn("none", json.dumps(marker).lower())

    def test_deleted_tmp_hidden_download_and_world_writable_executables_are_marked(self):
        tables(self.root, "".join(sock("10.0.0.8", 40000 + i, "1.2.3.4", 443, "01", 100 + i) for i in range(4)))
        proc(self.root, 1, 100, "/tmp/gone", "gone", on_disk=False)
        proc(self.root, 2, 101, "/opt/.secret/tool", "tool")
        proc(self.root, 3, 102, "/home/u/Downloads/drop", "drop")
        dest = proc(self.root, 4, 103, "/home/u/bin/wide", "wide")
        os.chmod(dest.parent, 0o777)
        by = {f["name"]: f for f in C.collect(str(self.root)) if f.get("status") == "ok"}
        self.assertTrue(by["gone"]["deleted"])
        self.assertIn("hidden", by["tool"]["risky_why"])
        self.assertIn("download", by["drop"]["risky_why"])
        self.assertIn("world_writable", by["wide"]["risky_why"])
        self.assertIn("tmp", by["gone"]["risky_why"])

    def test_rules_and_scores(self):
        curl = program("/usr/bin/curl", [443])
        curl22 = program("/usr/bin/curl", [443, 22])
        ssh = program("/usr/bin/ssh", [22], name="ssh", exe="/usr/bin/ssh")
        py = program("/usr/bin/python", [22, 9050], name="python", exe="/usr/bin/python")
        risky = program("/tmp/x", [443], name="x", exe="/tmp/x", deleted=True, risky=True, why=["tmp"])
        self.assertEqual(rules(C.compare([curl], [curl])), [])
        new = C.compare([], [curl])
        self.assertEqual(rules(new), ["connection_new_program"])
        self.assertEqual(scored(new[0], "connection")["severity"], 50)
        ports = C.compare([curl], [curl22])
        self.assertEqual(rules(ports), ["connection_new_port", "connection_relay_port"])
        self.assertEqual(scored(ports[0], "connection")["severity"], 25)
        self.assertEqual(scored(ports[1], "connection")["severity"], 50)
        both = C.compare([], [risky])
        self.assertEqual(rules(both), ["connection_new_program", "connection_risky_exe"])
        self.assertEqual(scored(both[1], "connection")["severity"], 75)
        self.assertEqual(rules(C.compare([curl], [dict(curl, deleted=True)])), ["connection_risky_exe"])
        self.assertNotIn("connection_relay_port", rules(C.compare([], [ssh])))
        relay = [c for c in C.compare([], [py]) if c["rule"] == "connection_relay_port"]
        self.assertEqual(relay[0]["ports"], [22, 9050])
        self.assertEqual(scored(relay[0], "connection")["severity"], 50)
        self.assertIn("SSH remote shell", C.to_finding(relay[0])["detail"])
        self.assertIn("Tor SOCKS proxy", C.to_finding(relay[0])["detail"])

    def test_a_table_that_cannot_be_read_does_not_become_no_connections(self):
        blocked = [{"kind": "connection", "status": "not_visible", "source": "proc/net/tcp", "reason": "absent"}]
        seen = [program("/usr/bin/curl", [443])]
        self.assertEqual(C.compare(blocked, seen), [])
        self.assertEqual(C.compare(seen, blocked), [])
        self.assertEqual(C.compare(None, seen), [])

    def test_missing_baseline_key_is_not_every_program_being_new(self):
        tables(self.root, sock("10.0.0.8", 40000, "1.2.3.4", 443, "01", 111))
        proc(self.root, 10, 111, "/usr/bin/curl", "curl")
        state = self.tmp / "state"
        from sentinel_watch import advisories, collectors
        data = collectors.collect(str(self.root))
        data["advisory_files"] = advisories.collect_files(str(self.root))
        data["neighbors"] = N.collect(str(self.root))
        baseline.write(data, state)
        saved = json.loads((state / "baseline.json").read_text())
        self.assertNotIn("connections", saved)
        code, out, err = cli(["--root", str(self.root), "--state", str(state), "--no-posture", "scan", "--json"])
        self.assertEqual(code, 0, err)
        body = json.loads(out)
        self.assertIn("connections", body["not_baselined"])
        self.assertFalse(any(f.get("kind") == "connection" for f in body["findings"]))


class Neighbors(unittest.TestCase):
    def test_fingerprint_matches_posture_and_vendor_is_absent(self):
        mac = "AA:BB:CC:DD:EE:FF"
        self.assertEqual(N.fingerprint(mac), posture.fingerprint(mac))
        self.assertEqual(len(N.fingerprint(mac)), 8)
        row = dev("192.168.1.9", mac.lower())
        self.assertNotIn("vendor", row)

    def test_new_mac_is_low_and_the_raw_mac_is_not_in_the_finding(self):
        old = [dev("192.168.1.10", "aa:bb:cc:dd:ee:01")]
        new = old + [dev("192.168.1.11", "aa:bb:cc:dd:ee:02")]
        changes = N.compare(old, new)
        self.assertEqual(rules(changes), ["neighbor_new_mac"])
        finding = scored(changes[0], "neighbor")
        self.assertEqual(finding["severity"], 25)
        blob = json.dumps(finding)
        self.assertNotIn("aa:bb:cc:dd:ee:02", blob)
        self.assertEqual(finding["fact"]["fingerprint"], N.fingerprint("aa:bb:cc:dd:ee:02"))
        self.assertNotIn("vendor", finding["fact"])

    def test_churn_is_one_info_finding(self):
        old = [dev(f"192.168.1.{i}", f"aa:bb:cc:dd:ee:{i:02x}") for i in range(2)]
        new = old + [dev(f"192.168.2.{i}", f"bb:bb:cc:dd:ee:{i:02x}") for i in range(4)]
        changes = N.compare(old, new)
        self.assertEqual(rules(changes), ["neighbor_churn"])
        self.assertEqual(scored(changes[0], "neighbor")["severity"], 10)
        self.assertIn("not a single new device", N.to_finding(changes[0])["detail"])

    def test_same_ip_different_mac_is_medium_and_a_gateway_is_not_counted_again(self):
        old = [dev("192.168.1.1", "aa:bb:cc:dd:ee:01"), dev("192.168.1.50", "aa:bb:cc:dd:ee:10")]
        new = [dev("192.168.1.1", "aa:bb:cc:dd:ee:02"), dev("192.168.1.50", "aa:bb:cc:dd:ee:11")]
        both = N.compare(old, new)
        self.assertEqual(rules(both), ["neighbor_ip_mac_changed", "neighbor_ip_mac_changed"])
        self.assertEqual(scored(both[0], "neighbor")["severity"], 50)
        skipped = N.compare(old, new, gateways={"192.168.1.1"})
        self.assertEqual([c["ip"] for c in skipped], ["192.168.1.50"])
        self.assertNotIn("neighbor_new_mac", rules(skipped))

    def test_a_missing_mac_is_not_a_new_device(self):
        old = [dev("192.168.1.10", "aa:bb:cc:dd:ee:01")]
        new = old + [{"kind": "neighbor", "status": "ok", "dev": "eth0", "ip": "192.168.1.12", "mac": "", "state": "FAILED"}]
        self.assertEqual(N.compare(old, new), [])

    def test_a_fake_root_does_not_run_ip(self):
        def boom(argv, timeout):
            raise AssertionError(argv)
        with unittest.mock.patch("sentinel_watch.neighbors.subprocess.run", boom):
            facts = N.collect("/tmp/not-this-machine")
        self.assertEqual(facts[0]["reason"], "not_this_machine")
        seen = []
        facts = N.collect("/tmp/not-this-machine", runner=lambda argv, timeout: seen.append(tuple(argv)) or (0, "[]", ""))
        self.assertEqual(seen, [("ip", "-j", "neigh", "show")])
        self.assertEqual(facts, [])

    def test_bad_json_is_not_an_empty_network(self):
        facts = N.collect("/", runner=lambda argv, timeout: (0, "not-json", ""))
        self.assertEqual(facts[0]["status"], "not_visible")
        self.assertEqual(N.compare(facts, [dev("192.168.1.1", "aa:bb:cc:dd:ee:01")]), [])


class Explain(unittest.TestCase):
    def tearDown(self):
        E.POSTER = None

    def test_non_loopback_urls_are_refused_and_localhost_names_are_not_resolved(self):
        self.assertIsNone(E.loopback_error("http://127.0.0.1:11434"))
        self.assertIsNone(E.loopback_error("http://127.1.2.3:11434"))
        self.assertIsNone(E.loopback_error("http://[::1]:11434"))
        self.assertIsNone(E.loopback_error("http://localhost:11434"))
        for bad in ("http://example.com", "http://8.8.8.8", "http://localhost.example.com", "http://user:pw@127.0.0.1",
                    "ftp://127.0.0.1", "http://10.0.0.1"):
            self.assertIsNotNone(E.loopback_error(bad), bad)

    def test_cli_refuses_a_non_loopback_url_before_any_call(self):
        tmp = Path(os.environ.get("TMPDIR", "/tmp")) / f"creakboard-explain-{os.getpid()}"
        tmp.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        root, state = tmp / "root", tmp / "state"
        root.mkdir()
        cfg = state / "config.json"
        state.mkdir()
        cfg.write_text(json.dumps({"explain": {"url": "http://example.com:11434", "model": "gemma3:1b"}}))
        os.chmod(cfg, 0o600)
        calls = []
        E.POSTER = lambda *a: calls.append(a)
        code, out, err = cli(["--root", str(root), "--state", str(state), "report", "--explain"])
        self.assertEqual(code, 2)
        self.assertIn("refused", err)
        self.assertEqual(calls, [])
        self.assertNotIn("CREAKBOARD REPORT", out)

    def _rep(self, n=1, low=0):
        findings = []
        for i in range(n):
            findings.append({"kind": "connection", "status": "new", "severity": 75, "title": f"program {i:02d}",
                             "detail": "remote port 443", "id": f"{i:016x}", "fact": {"kind": "connection", "rule": "connection_risky_exe"}})
        for i in range(low):
            findings.append({"kind": "connection", "status": "changed", "severity": 25, "title": f"low {i:02d}",
                             "detail": "port", "id": f"{(100 + i):016x}", "fact": {"kind": "connection", "rule": "connection_new_port"}})
        return R.build({"findings": findings, "not_visible": []})

    def test_forbidden_words_are_dropped_and_unsafe_is_kept(self):
        def poster(url, payload, timeout):
            word = "This is safe to ignore." if payload["prompt"].endswith("program 00") or "program 00" in payload["prompt"] else "This looks unsafe."
            # one finding in this test
            return 200, json.dumps({"response": "This is safe to ignore."})
        out = E.attach(self._rep(), {"url": "http://127.0.0.1:9", "model": "gemma3:1b"}, poster=poster)
        self.assertNotIn("explanation", out["findings"][0])
        self.assertEqual(out["explain_note"], "no explanation")
        kept = E.attach(self._rep(), {"url": "http://127.0.0.1:9", "model": "gemma3:1b"},
                        poster=lambda *a: (200, json.dumps({"response": "This looks unsafe. Look at the program next."})))
        self.assertIn("unsafe", kept["findings"][0]["explanation"])
        self.assertEqual(kept["explain_note"], "")
        phrase = E.attach(self._rep(), {"url": "http://127.0.0.1:9", "model": "gemma3:1b"},
                          poster=lambda *a: (200, json.dumps({"response": "The machine is not compromised."})))
        self.assertNotIn("explanation", phrase["findings"][0])

    def test_timeout_does_not_hide_the_report(self):
        def poster(url, payload, timeout):
            self.assertEqual(timeout, 20)
            raise TimeoutError("slow")
        rep = self._rep()
        out = E.attach(rep, {"url": "http://127.0.0.1:9", "model": "gemma3:1b"}, poster=poster)
        self.assertEqual(out["findings"][0]["title"], "program 00")
        self.assertEqual(out["explain_note"], "no explanation")
        self.assertEqual(E.TIMEOUT, 20)

    def test_scores_stay_the_same_when_explanations_are_on(self):
        before = self._rep(3, low=2)
        snap = [(f["id"], f["severity"], f["severity_label"]) for f in before["findings"]]
        out = E.attach(before, {"url": "http://127.0.0.1:9", "model": "gemma3:1b"},
                       poster=lambda url, payload, timeout: (200, json.dumps({"response": "Look at the program that changed."})))
        self.assertEqual(snap, [(f["id"], f["severity"], f["severity_label"]) for f in out["findings"]])
        explained = [f for f in out["findings"] if f.get("explanation")]
        self.assertEqual(len(explained), 3)
        self.assertTrue(all(f["severity"] >= 50 for f in explained))

    def test_at_most_ten_findings_are_explained(self):
        calls = []
        def poster(url, payload, timeout):
            calls.append(payload["prompt"])
            return 200, json.dumps({"response": "Look at what changed and which program did it."})
        out = E.attach(self._rep(15), {"url": "http://127.0.0.1:9", "model": "gemma3:1b"}, poster=poster)
        self.assertEqual(len(calls), 10)
        self.assertEqual(sum(1 for f in out["findings"] if f.get("explanation")), 10)
        self.assertGreater(len(out["findings"]), 10)

    def test_a_missing_model_is_said_once_and_stream_is_off(self):
        calls = []
        def poster(url, payload, timeout):
            calls.append(payload)
            return 404, json.dumps({"error": "model 'gemma3:1b' not found"})
        out = E.attach(self._rep(3), {"url": "http://127.0.0.1:11434", "model": "gemma3:1b"}, poster=poster)
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0]["stream"])
        self.assertEqual(calls[0]["options"]["temperature"], 0)
        self.assertIn(E.INSTRUCTION, calls[0]["prompt"])
        self.assertEqual(out["explain_note"], "model missing")
        self.assertTrue(out["findings"])

    def test_a_redirect_is_not_followed(self):
        hits = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://example.com/stolen")
                self.end_headers()
            def log_message(self, *a):
                pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        out = E.attach(self._rep(), {"url": url, "model": "gemma3:1b"})
        self.assertEqual(hits, ["/api/generate"])
        self.assertEqual(out["explain_note"], "no explanation")
        self.assertNotIn("explanation", out["findings"][0])


class WatchAndReadme(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.environ.get("TMPDIR", "/tmp")) / f"creakboard-{os.getpid()}-{id(self)}"
        self.root = self.tmp / "root"
        self.state = self.tmp / "state"
        self.root.mkdir(parents=True)
        tables(self.root, "")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.sleep, self.now = C.SLEEP, C.NOW

    def tearDown(self):
        C.SLEEP, C.NOW = self.sleep, self.now
        E.POSTER = None

    def test_watch_max_minutes_partial_and_read_only(self):
        code, out, err = cli(["--root", str(self.root), "--state", str(self.state), "baseline"])
        self.assertEqual(code, 0, err)
        before = (self.state / "baseline.json").read_bytes()
        code, out, err = cli(["--root", str(self.root), "watch"])
        self.assertEqual(code, 2)
        self.assertIn("--state", err)
        code, out, err = cli(["--root", str(self.root), "--state", str(self.state), "watch", "--minutes", "121"])
        self.assertEqual(code, 2)
        self.assertIn("minutes", err)
        code, out, err = cli(["--root", str(self.root), "--state", str(self.state), "watch", "--minutes", "0"])
        self.assertEqual(code, 2)
        clock = {"t": 0}
        slept = []
        def now():
            return clock["t"]
        def sleep(n):
            slept.append(n)
            clock["t"] += n
        C.NOW, C.SLEEP = now, sleep
        code, out, err = cli(["--root", str(self.root), "--state", str(self.state), "--no-posture", "watch", "--minutes", "1", "--json"])
        self.assertEqual(code, 0, err)
        self.assertTrue(slept)
        self.assertTrue(all(n <= C.INTERVAL for n in slept))
        self.assertIs(json.loads(out)["partial"], False)
        self.assertFalse((self.state / "last_report.json").exists())
        self.assertEqual((self.state / "baseline.json").read_bytes(), before)
        def stop(n):
            raise KeyboardInterrupt
        C.SLEEP = stop
        code, out, err = cli(["--root", str(self.root), "--state", str(self.state), "--no-posture", "watch", "--minutes", "10"])
        self.assertEqual(code, 0, err)
        self.assertIn("partial: stopped early", out)
        self.assertEqual((self.state / "baseline.json").read_bytes(), before)

    def test_readme_principle_inventory_and_the_only_new_network_access(self):
        text = Path(SRC, "README.md").read_text()
        self.assertIn("Creakboard looks at this computer's own records. It never captures or reads network traffic contents, "
                      "never probes or scans other devices, and never connects to anything except what the user configures.", text)
        self.assertIn("The only new network access is the opt-in loopback call that asks a local model to explain a finding.", text)
        self.assertIn("It is not a full inventory of the network: it only knows devices this computer has recently talked to or heard from.", text)
        self.assertIn("The IEEE OUI database's licence does not clearly allow bundling it", text)
        for rid, level, _ in SC.CONNECTION_RULES + SC.NEIGHBOR_RULES:
            row = [ln for ln in text.splitlines() if ln.startswith(f"| `{rid}` |")]
            self.assertEqual(len(row), 1, rid)
            self.assertIn(f"| {level} | {SC.POSTURE_LEVELS[level]} |", row[0])


if __name__ == "__main__":
    unittest.main()

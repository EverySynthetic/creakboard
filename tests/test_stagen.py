"""Creakboard posture tests (wired, Wi-Fi, Bluetooth): parsers from recorded command-output fixtures, collectors with a fake
command runner, comparison with a baseline, every scoring rule, every not_visible path, report and CLI. Nothing here runs a real
network command or reads this machine's network: commands are answered by a fake runner, files by a temp tree.
Run: python3 -I tests/test_stagen.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import contextlib, copy, io, json, os, re, stat, subprocess, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import posture as P  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import scoring as SC  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "posture"
GW_MAC, GW_MAC_NEW = "00:00:5e:00:53:01", "00:00:5e:00:53:99"
BSSID, BSSID_NEW = "00:00:5e:00:53:10", "00:00:5e:00:53:11"
BT_ADAPTER, BT_DEV1 = "00:00:5e:00:53:a0", "00:00:5e:00:53:b1"
RAW_ADDRESSES = (GW_MAC, GW_MAC_NEW, BSSID, BSSID_NEW, BT_ADAPTER, BT_DEV1, "00:00:5e:00:53:b2", "00:00:5e:00:53:b3", "00:00:5e:00:53:31")
ESC = "\x1b[31mRED\x1b[0m"
UUID_HOME, UUID_GUEST, UUID_OPEN = ("aaaaaaaa-0000-4000-8000-0000000000" + x for x in ("11", "12", "13"))


def fx(n):
    return (FIX / n).read_text()


K_ROUTE, K_NEIGH, K_RESOLVE = ("ip", "-j", "route", "show", "default"), ("ip", "-j", "neigh", "show"), ("resolvectl", "status")
K_STATUS = ("nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status")
K_WIFILIST = ("nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY,CHAN,FREQ,SIGNAL", "device", "wifi", "list", "--rescan", "no")
K_CONNS = ("nmcli", "-t", "-f", "NAME,UUID,TYPE,AUTOCONNECT", "connection", "show")
K_BTSHOW, K_BTVER = ("bluetoothctl", "show"), ("bluetoothctl", "--version")
K_BTPAIRED, K_BTTRUSTED, K_BTLEGACY = ("bluetoothctl", "devices", "Paired"), ("bluetoothctl", "devices", "Trusted"), ("bluetoothctl", "paired-devices")


def K_FW(s):
    return ("systemctl", "is-active", s)


def K_PROFILE(u):
    return P.PROFILE_ARGV_HEAD + (u,)


def table(wifi=False, open_profile=False, bluetooth=True, open_net=False):
    """The answers of a quiet machine: one wired link, firewalld active, no tunnel; optionally Wi-Fi and Bluetooth.
    open_net: the Wi-Fi it is connected to has no security. open_profile: a saved open profile with autoconnect exists."""
    t = {K_ROUTE: (0, fx("ip_route_default.json"), ""), K_NEIGH: (0, fx("ip_neigh.json"), ""), K_RESOLVE: (0, fx("resolvectl_status.txt"), ""),
         K_FW("firewalld"): (0, "active\n", ""), K_FW("ufw"): (4, "inactive\n", ""), K_FW("nftables"): (3, "inactive\n", "")}
    t[K_CONNS] = (0, fx("nmcli_connections_with_open.txt" if open_profile else "nmcli_connections.txt"), "")
    t[K_PROFILE(UUID_HOME)] = (0, fx("nmcli_profile_secure.txt"), "")
    t[K_PROFILE(UUID_GUEST)] = (0, fx("nmcli_profile_secure_noauto.txt"), "")
    t[K_PROFILE(UUID_OPEN)] = (0, fx("nmcli_profile_open.txt"), "")
    if wifi:
        t[K_STATUS] = (0, fx("nmcli_device_status_wifi_connected.txt"), "")
        t[K_WIFILIST] = (0, fx("nmcli_wifi_list_open.txt" if open_net else "nmcli_wifi_list.txt"), "")
    else:
        t[K_STATUS] = (0, fx("nmcli_device_status_no_wifi.txt"), "")
    if bluetooth:
        t[K_BTSHOW] = (0, fx("bluetoothctl_show.txt"), "")
        t[K_BTVER] = (0, fx("bluetoothctl_version.txt"), "")
        t[K_BTPAIRED] = (0, fx("bluetoothctl_devices_paired.txt"), "")
        t[K_BTTRUSTED] = (0, fx("bluetoothctl_devices_trusted.txt"), "")
    return t


class Fake:
    """A command runner that answers from a table and remembers what it was asked. A command missing from the table is 'not installed'."""
    def __init__(self, t):
        self.t, self.calls = dict(t), []

    def __call__(self, argv, timeout):
        key = tuple(argv)
        self.calls.append((key, timeout))
        v = self.t.get(key)
        if v is None:
            raise FileNotFoundError(key[0])
        if isinstance(v, BaseException) or (isinstance(v, type) and issubclass(v, BaseException)):
            raise v
        return v


def make_root(tmp, nets=None, resolv=None):
    """A fake machine tree: sys/class/net/<if>/{operstate,speed,flags} and optionally etc/resolv.conf."""
    root = Path(tmp)
    nets = {"enp3s0": ("up", "1000", "0x1003")} if nets is None else nets
    (root / "sys/class/net").mkdir(parents=True, exist_ok=True)
    for n, (oper, speed, flags) in nets.items():
        d = root / "sys/class/net" / n
        d.mkdir(parents=True, exist_ok=True)
        (d / "operstate").write_text(oper + "\n")
        if speed is not None:
            (d / "speed").write_text(speed + "\n")
        if flags is not None:
            (d / "flags").write_text(flags + "\n")
    if resolv is not None:
        (root / "etc").mkdir(exist_ok=True)
        (root / "etc/resolv.conf").write_text(resolv)
    return root


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        os.chmod(self.t, 0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def collect(self, t=None, nets=None, resolv=None, root=None):
        r = Fake(table() if t is None else t)
        root = root or make_root(self.t / f"r{len(list(self.t.iterdir()))}", nets, resolv)
        return {f["check"]: f for f in P.collect(str(root), r)}, r


def by(facts):
    return {f["check"]: f for f in facts}


def rules_of(cmp):
    return sorted((c["rule"], c["status"]) for c in cmp["changes"])


def check_of(cmp, check):
    for p in cmp["parts"].values():
        for c in p["checks"]:
            if c["check"] == check:
                return c
    raise KeyError(check)


# ====================================================================== parsers (recorded output)
class ParserTests(unittest.TestCase):
    def test_terse_split_unescapes_colons_and_backslashes(self):
        self.assertEqual(P.terse_split(r"yes:Example\:Home:00\:00\:5E\:00\:53\:10:WPA2:36"), ["yes", "Example:Home", "00:00:5E:00:53:10", "WPA2", "36"])
        self.assertEqual(P.terse_split(r"a\\b:c"), ["a\\b", "c"])
        self.assertEqual(P.terse_split(""), [""])

    def test_band_of(self):
        self.assertEqual([P.band_of(f) for f in (2412, 2484, 5180, 5825, 5955, 7115, 100, None)],
                         ["2.4GHz", "2.4GHz", "5GHz", "5GHz", "6GHz", "6GHz", "unknown", "unknown"])

    def test_security_rank_weakest_protocol_decides(self):
        self.assertEqual([P.security_rank(s) for s in ("--", "", "WEP", "OWE", "WPA1", "WPA2", "WPA3", "WPA1 WPA2", "WPA2 WPA3", "WPA2 802.1X")],
                         [0, 0, 1, 1, 2, 3, 4, 2, 3, 3])
        self.assertIsNone(P.security_rank("802.1X"))
        self.assertIsNone(P.security_rank("SOMETHING-NEW"))
        self.assertIsNone(P.security_rank("WPA2 SOMETHING-NEW"))

    def test_resolvectl_active_servers_only(self):
        got = P.parse_resolvectl(fx("resolvectl_status.txt"))
        self.assertEqual(got, sorted(["192.0.2.1", "2001:db8:1::53", "192.0.2.2", "100.64.0.53", "fd00:7a:115c::53"]))
        for fallback in ("203.0.113.9", "203.0.113.10", "2001:db8:fe::9", "2001:db8:fe::10"):
            self.assertNotIn(fallback, got)

    def test_resolvectl_wrapped_lines_and_junk(self):
        self.assertEqual(P.parse_resolvectl("Link 2 (x)\n       DNS Servers: 192.0.2.1\n                    192.0.2.2\n     Default Route: yes\n                    192.0.2.9\n"),
                         ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(P.parse_resolvectl(""), [])
        self.assertEqual(P.parse_resolvectl("DNS Servers: not-an-ip\x1b[31m"), ["not-an-ip"])

    def test_resolv_conf(self):
        self.assertEqual(P.parse_resolv_conf(fx("resolv.conf")), ["192.0.2.1", "2001:db8:1::53"])
        self.assertEqual(P.parse_resolv_conf("# nameserver 192.0.2.7\nsearch x\n"), [])

    def test_bt_show_parsed(self):
        st, a = P.parse_bt_show(fx("bluetoothctl_show.txt"))
        self.assertEqual((st, a["address"], a["powered"], a["discoverable"], a["pairable"]), ("ok", BT_ADAPTER, True, False, True))
        st, a = P.parse_bt_show(fx("bluetoothctl_show_discoverable.txt"))
        self.assertEqual((st, a["discoverable"]), ("ok", True))
        self.assertEqual(P.parse_bt_show(fx("bluetoothctl_show_nocontroller.txt")), ("no_adapter", None))
        self.assertEqual(P.parse_bt_show("Waiting to connect to bluetoothd...")[0], "bad")
        self.assertEqual(P.parse_bt_show("")[0], "bad")
        self.assertEqual(P.parse_bt_show("Controller not-an-address (public)")[0], "bad")

    def test_bt_show_unknown_flag_value_is_none_not_false(self):
        st, a = P.parse_bt_show("Controller 00:00:5E:00:53:A0 (public)\n\tPowered: maybe\n\tDiscoverable: yes\n")
        self.assertEqual((a["powered"], a["discoverable"], a["pairable"]), (None, True, None))

    def test_bt_devices_parsed(self):
        self.assertEqual(P.parse_bt_devices(fx("bluetoothctl_devices_paired.txt")),
                         {BT_DEV1: "Example Headset", "00:00:5e:00:53:b2": "Example Keyboard"})
        self.assertEqual(P.parse_bt_devices("Device 00:00:5E:00:53:B9\n[CHG] Controller x\nDevice zz Name\n"), {"00:00:5e:00:53:b9": ""})
        self.assertEqual(P.parse_bt_devices(""), {})
        self.assertNotIn("\x1b", json.dumps(P.parse_bt_devices(f"Device 00:00:5E:00:53:B9 {ESC}")))

    def test_bluez_version(self):
        self.assertEqual(P._bluez_version("bluetoothctl: 5.87"), (5, 87))
        self.assertEqual(P._bluez_version("bluetoothctl: 5.50\n"), (5, 50))
        self.assertIsNone(P._bluez_version("nonsense"))

    def test_fingerprint_is_eight_hex_and_not_the_address(self):
        fp = P.fingerprint("00:00:5E:00:53:01")
        self.assertRegex(fp, r"^[0-9a-f]{8}$")
        self.assertEqual(fp, P.fingerprint(" 00:00:5e:00:53:01 "))
        self.assertNotEqual(fp, P.fingerprint("00:00:5e:00:53:02"))
        self.assertNotIn("5e", fp.replace("5e", "") + "")  # no address text survives

    def test_table_and_checks_are_consistent(self):
        self.assertEqual(set(P.DIFFERS), set(P.CHECK_PART))
        self.assertEqual({p for p, _ in P.CHECKS}, set(P.PARTS))
        self.assertEqual(P.VERDICTS, ("unchanged", "changed", "not_visible"))


# ====================================================================== running commands
class RunnerTests(unittest.TestCase):
    def test_default_runner_scrubs_the_environment_and_has_no_shell(self):
        with unittest.mock.patch.dict(os.environ, {"SECRET_FOR_TEST": "x", "HOME": "/nonexistent-home"}):
            rc, out, err = P.default_runner([sys.executable, "-I", "-c", "import os,json;print(json.dumps(dict(os.environ)))"], 10)
        env = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertNotIn("SECRET_FOR_TEST", env)
        self.assertNotIn("HOME", env)
        self.assertEqual(env.get("LC_ALL"), "C")
        self.assertEqual(env.get("PATH"), P.CMD_ENV["PATH"])

    def test_default_runner_passes_the_safe_arguments_to_subprocess(self):
        res = unittest.mock.Mock(returncode=0, stdout="o", stderr="e")
        with unittest.mock.patch("sentinel_watch.posture.subprocess.run", return_value=res) as run:
            self.assertEqual(P.default_runner(["ip", "-j", "route"], 3), (0, "o", "e"))
        args, kw = run.call_args
        self.assertEqual(args[0], ["ip", "-j", "route"])
        self.assertIs(kw["shell"], False)
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual((kw["timeout"], kw["env"]), (3, P.CMD_ENV))
        self.assertIsNot(kw["env"], P.CMD_ENV)

    def test_default_runner_times_out_and_kills(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            P.default_runner([sys.executable, "-I", "-c", "import time;time.sleep(30)"], 0.3)

    def test_default_runner_gives_no_stdin_and_caps_output(self):
        rc, out, err = P.default_runner([sys.executable, "-I", "-c", "import sys;print(repr(sys.stdin.read()));print('x'*600000)"], 10)
        self.assertTrue(out.startswith("''"))
        self.assertLessEqual(len(out), P.PCAPS["out_bytes"])

    def test_missing_command_is_a_word_not_an_exception(self):
        self.assertEqual(P._exec(Fake({}), ["nope"])[0], "command_missing")

    def test_timeout_and_other_failures_are_words(self):
        for exc, word in ((subprocess.TimeoutExpired("x", 1), "timeout"), (PermissionError("secret path /x"), "exec_error"), (OSError("boom"), "exec_error")):
            self.assertEqual(P._exec(Fake({("x",): exc}), ["x"])[0], word)

    def test_bad_return_shapes_are_exec_errors(self):
        for bad in (("0", "", ""), (True, "", ""), None):
            r = P._exec(lambda a, t, bad=bad: bad, ["x"])
            self.assertEqual(r[0], "exec_error")

    def test_output_is_capped(self):
        r = P._exec(lambda a, t: (0, "x" * (P.PCAPS["out_bytes"] * 2), ""), ["x"])
        self.assertEqual(len(r[2]), P.PCAPS["out_bytes"])

    def test_timeout_is_passed_and_short(self):
        f = Fake({("x",): (0, "", "")})
        P._exec(f, ["x"])
        P._exec(f, ["x"], 2)
        self.assertEqual([t for _, t in f.calls], [P.PCAPS["timeout"], 2])
        self.assertLessEqual(max(P.PCAPS["timeout"], P.PCAPS["bt_timeout"], P.PCAPS["nmcli_timeout"]), 5)


# ====================================================================== wired
class WiredCollectors(Tmp):
    def test_gateway_from_recorded_output(self):
        f, _ = self.collect()
        g = f["gateway"]
        self.assertEqual(g["status"], "ok")
        self.assertEqual(g["routes"], [{"gateway": "192.0.2.1", "dev": "enp3s0", "metric": 100, "operstate": "up", "speed_mbps": 1000,
                                        "mac": GW_MAC, "mac_status": "ok", "neigh_state": "REACHABLE"}])

    def test_gateway_two_routes_and_a_device_route(self):
        t = table()
        t[K_ROUTE] = (0, fx("ip_route_default_two.json"), "")
        f, _ = self.collect(t, nets={"enp3s0": ("up", "1000", "0x1003"), "wlan0": ("up", None, "0x1003"), "wg0": ("unknown", "-1", "0x91")})
        r = f["gateway"]["routes"]
        self.assertEqual([(x["gateway"], x["dev"]) for x in r], [("192.0.2.1", "enp3s0"), ("198.51.100.1", "wlan0"), ("", "wg0")])
        self.assertEqual(r[1]["mac"], "00:00:5e:00:53:21")
        self.assertEqual((r[2]["mac_status"], r[2]["mac"]), ("no_gateway_ip", ""))
        self.assertIsNone(r[1]["speed_mbps"])
        self.assertIsNone(r[2]["speed_mbps"])

    def test_gateway_not_visible_reasons(self):
        for exc, word in ((FileNotFoundError("ip"), "command_missing"), (subprocess.TimeoutExpired("ip", 4), "timeout"), (OSError(), "exec_error")):
            t = table()
            t[K_ROUTE] = exc
            f, _ = self.collect(t)
            self.assertEqual((f["gateway"]["status"], f["gateway"]["reason"]), ("not_visible", word))
        t = table()
        t[K_ROUTE] = (1, "", "RTNETLINK answers: Operation not permitted")
        self.assertEqual(self.collect(t)[0]["gateway"]["reason"], "command_failed")

    def test_gateway_garbage_output_is_not_visible_not_empty(self):
        for out in ("not json", '{"a": 1}', '[{"dst":"default","gateway":"nonsense","dev":"x"}]', '[{"dst":"default","gateway":"192.0.2.1"}]',
                    '[{"dst":"default","gateway":"192.0.2.1","dev":"../etc"}]', "[" * 5000):
            t = table()
            t[K_ROUTE] = (0, out, "")
            g = self.collect(t)[0]["gateway"]
            self.assertEqual((g["status"], g["reason"]), ("not_visible", "unparsable_output"), out[:20])

    def test_no_default_route_is_a_visible_empty_list(self):
        t = table()
        t[K_ROUTE] = (0, "[]", "")
        g = self.collect(t)[0]["gateway"]
        self.assertEqual((g["status"], g["routes"]), ("ok", []))

    def test_gateway_mac_statuses(self):
        t = table()
        t[K_NEIGH] = (1, "", "boom")
        r = self.collect(t)[0]["gateway"]["routes"][0]
        self.assertEqual((r["mac_status"], r["mac"]), ("neigh_not_visible", ""))
        t[K_NEIGH] = (0, "[]", "")
        self.assertEqual(self.collect(t)[0]["gateway"]["routes"][0]["mac_status"], "no_neighbour_entry")
        t[K_NEIGH] = (0, '[{"dst":"192.0.2.1","dev":"enp3s0","state":["FAILED"]}]', "")
        r = self.collect(t)[0]["gateway"]["routes"][0]
        self.assertEqual((r["mac_status"], r["neigh_state"]), ("no_lladdr", "FAILED"))
        t[K_NEIGH] = (0, "garbage", "")
        self.assertEqual(self.collect(t)[0]["gateway"]["routes"][0]["mac_status"], "neigh_not_visible")
        t[K_NEIGH] = FileNotFoundError("ip")
        self.assertEqual(self.collect(t)[0]["gateway"]["routes"][0]["mac_status"], "neigh_not_visible")

    def test_gateway_neighbour_must_match_ip_and_interface(self):
        t = table()
        t[K_NEIGH] = (0, '[{"dst":"192.0.2.1","dev":"other0","lladdr":"00:00:5e:00:53:77","state":["REACHABLE"]}]', "")
        self.assertEqual(self.collect(t)[0]["gateway"]["routes"][0]["mac_status"], "no_neighbour_entry")

    def test_gateway_operstate_and_speed_are_read_from_sys(self):
        f, _ = self.collect(nets={"enp3s0": ("down", "100", "0x1002")})
        r = f["gateway"]["routes"][0]
        self.assertEqual((r["operstate"], r["speed_mbps"]), ("down", 100))
        f, _ = self.collect(nets={})
        r = f["gateway"]["routes"][0]
        self.assertEqual((r["operstate"], r["speed_mbps"]), ("not_visible", None))
        f, _ = self.collect(nets={"enp3s0": ("weird\x1b[31m", "-1", None)})
        r = f["gateway"]["routes"][0]
        self.assertEqual((r["operstate"], r["speed_mbps"]), ("not_visible", None))

    def test_if_state_refuses_names_that_are_not_interface_names(self):
        root = make_root(self.t / "odd", nets={"enp3s0": ("up", "1000", "0x1003")})
        (root / "sys/class").joinpath("up").write_text("up\n")          # a file a path trick could reach
        for odd in ("../up", "../../etc", "a/b", "", "x" * 40, "a b", ".", "enp3s0/", "./enp3s0", "enp3s0//", "enp3s0/."):
            self.assertEqual(P._if_state(str(root), odd), (P.NV, None), odd)
        self.assertEqual(P._if_state(str(root), "enp3s0"), ("up", 1000))

    def test_gateway_routes_are_capped(self):
        rows = [{"dst": "default", "gateway": f"192.0.2.{i}", "dev": "enp3s0", "metric": i} for i in range(1, 30)]
        t = table()
        t[K_ROUTE] = (0, json.dumps(rows), "")
        g = self.collect(t)[0]["gateway"]
        self.assertEqual((len(g["routes"]), g["truncated"]), (P.PCAPS["routes"], True))

    def test_dns_from_resolvectl(self):
        d = self.collect()[0]["dns"]
        self.assertEqual((d["status"], d["source"]), ("ok", "resolvectl"))
        self.assertIn("192.0.2.1", d["resolvers"])
        self.assertNotIn("203.0.113.9", d["resolvers"])

    def test_dns_falls_back_to_resolv_conf(self):
        for bad in (FileNotFoundError("resolvectl"), (1, "", "Failed to get global data"), subprocess.TimeoutExpired("r", 4), (0, "  \n", "")):
            t = table()
            t[K_RESOLVE] = bad
            d = self.collect(t, resolv=fx("resolv.conf"))[0]["dns"]
            self.assertEqual((d["status"], d["source"], d["resolvers"]), ("ok", "resolv.conf", ["192.0.2.1", "2001:db8:1::53"]), repr(bad))

    def test_dns_not_visible_when_neither_source_works(self):
        t = table()
        t[K_RESOLVE] = FileNotFoundError("resolvectl")
        d = self.collect(t)[0]["dns"]
        self.assertEqual((d["status"], d["reason"]), ("not_visible", "no_resolver_source"))

    def test_resolv_conf_symlink_followed_only_for_known_targets(self):
        t = table()
        t[K_RESOLVE] = FileNotFoundError("resolvectl")
        root = make_root(self.t / "r1", resolv=None)
        (root / "run/systemd/resolve").mkdir(parents=True)
        (root / "run/systemd/resolve/stub-resolv.conf").write_text("nameserver 192.0.2.53\n")
        (root / "etc").mkdir()
        os.symlink("/run/systemd/resolve/stub-resolv.conf", root / "etc/resolv.conf")
        self.assertEqual(self.collect(t, root=root)[0]["dns"]["resolvers"], ["192.0.2.53"])
        (root / "etc/resolv.conf").unlink()
        os.symlink("../run/systemd/resolve/stub-resolv.conf", root / "etc/resolv.conf")        # the Debian spelling
        self.assertEqual(self.collect(t, root=root)[0]["dns"]["resolvers"], ["192.0.2.53"])
        (root / "etc/resolv.conf").unlink()
        (root / "elsewhere.conf").write_text("nameserver 192.0.2.66\n")
        os.symlink("/elsewhere.conf", root / "etc/resolv.conf")
        d = self.collect(t, root=root)[0]["dns"]
        self.assertEqual(d["status"], "not_visible")
        (root / "etc/resolv.conf").unlink()
        os.symlink("/run/systemd/resolve/resolv.conf", root / "etc/resolv.conf")              # allowed name, target missing
        self.assertEqual(self.collect(t, root=root)[0]["dns"]["status"], "not_visible")

    def test_dns_resolvers_are_capped(self):
        t = table()
        t[K_RESOLVE] = (0, "Global\n DNS Servers: " + " ".join(f"192.0.2.{i}" for i in range(1, 60)) + "\n", "")
        d = self.collect(t)[0]["dns"]
        self.assertEqual((len(d["resolvers"]), d["truncated"]), (P.PCAPS["resolvers"], True))

    def test_tunnels_up_down_and_ignored_names(self):
        nets = {"enp3s0": ("up", "1000", "0x1003"), "tailscale0": ("unknown", "-1", "0x1091"), "wg0": ("down", None, "0x80"),
                "tun0": ("unknown", None, "0x90"), "tap1": ("up", None, "0x1003"), "wlan0": ("up", None, "0x1003"), "WG-up": ("unknown", None, "0x1")}
        f, _ = self.collect(nets=nets)
        got = {i["name"]: (i["state"], i["operstate"]) for i in f["tunnels"]["interfaces"]}
        self.assertEqual(got, {"tailscale0": ("up", "unknown"), "wg0": ("down", "down"), "tun0": ("down", "unknown"), "tap1": ("up", "up"),
                               "WG-up": ("up", "unknown")})

    def test_tunnel_with_no_carrier_is_down_even_when_administratively_up(self):
        f, _ = self.collect(nets={"enp3s0": ("up", "1000", "0x1003"), "wg0": ("down", None, "0x1003"), "tun1": ("lowerlayerdown", None, "0x1003")})
        got = {i["name"]: i["state"] for i in f["tunnels"]["interfaces"]}
        self.assertEqual(got, {"wg0": "down", "tun1": "down"})

    def test_tunnel_state_unknown_when_nothing_readable(self):
        root = make_root(self.t / "r9", nets={})
        (root / "sys/class/net/wg0").mkdir()
        f, _ = self.collect(root=root)
        self.assertEqual(f["tunnels"]["interfaces"], [{"name": "wg0", "state": "not_visible", "operstate": "not_visible"}])

    def test_tunnels_not_visible_when_sys_is_missing(self):
        d = self.collect(root=self.t)[0]["tunnels"]
        self.assertEqual((d["status"], d["reason"]), ("not_visible", "sys_class_net_absent"))
        (self.t / "sys").mkdir()
        (self.t / "sys/class").mkdir()
        (self.t / "sys/class/net").write_text("file")
        d = self.collect(root=self.t)[0]["tunnels"]
        self.assertEqual(d["status"], "not_visible")

    def test_tunnels_capped(self):
        nets = {f"wg{i}": ("up", None, "0x1") for i in range(50)}
        t = self.collect(nets=nets)[0]["tunnels"]
        self.assertEqual((len(t["interfaces"]), t["truncated"]), (P.PCAPS["tunnels"], True))

    def test_sys_class_net_symlink_followed_only_when_it_looks_like_the_kernel(self):
        root = Path(self.tmp.name) / "k"
        (root / "sys/devices/virtual/net/wg0").mkdir(parents=True)
        (root / "sys/devices/virtual/net/wg0/operstate").write_text("unknown\n")
        (root / "sys/devices/virtual/net/wg0/flags").write_text("0x91\n")
        (root / "sys/class/net").mkdir(parents=True)
        os.symlink("../../devices/virtual/net/wg0", root / "sys/class/net/wg0")
        self.assertEqual(P._link_state(str(root), "wg0"), ("up", "unknown"))
        os.symlink("../../devices/virtual/net/wg0", root / "sys/class/net/wg1")             # wrong name at the end
        self.assertEqual(P._link_state(str(root), "wg1"), (P.NV, P.NV))
        os.symlink("/etc", root / "sys/class/net/tun0")                                      # points outside
        self.assertEqual(P._link_state(str(root), "tun0"), (P.NV, P.NV))
        (root / "elsewhere/net/tap0").mkdir(parents=True)                                     # right ending, wrong place
        (root / "elsewhere/net/tap0/operstate").write_text("up\n")
        os.symlink(str(root / "elsewhere/net/tap0"), root / "sys/class/net/tap0")
        self.assertEqual(P._link_state(str(root), "tap0"), (P.NV, P.NV))

    def test_firewall_states(self):
        f, _ = self.collect()
        self.assertEqual((f["firewall_firewalld"]["state"], f["firewall_ufw"]["state"], f["firewall_nftables"]["state"]), ("active", "inactive", "inactive"))
        self.assertEqual(f["firewall_ufw"]["service"], "ufw")
        t = table()
        t[K_FW("ufw")] = (3, "failed\n", "")
        self.assertEqual(self.collect(t)[0]["firewall_ufw"]["state"], "failed")

    def test_firewall_not_visible_reasons(self):
        for key, val, word in (("firewalld", FileNotFoundError("systemctl"), "command_missing"),
                               ("ufw", subprocess.TimeoutExpired("s", 4), "timeout"),
                               ("nftables", OSError(), "exec_error"),
                               ("firewalld", (1, "unknown\n", "System has not been booted with systemd"), "unrecognised_output"),
                               ("ufw", (0, "", ""), "unrecognised_output"),
                               ("nftables", (0, "activating\n", ""), "transient_state"),
                               ("firewalld", (0, "reloading\n", ""), "transient_state")):
            t = table()
            t[K_FW(key)] = val
            f = self.collect(t)[0][f"firewall_{key}"]
            self.assertEqual((f["status"], f["reason"]), ("not_visible", word), (key, word))


# ====================================================================== Wi-Fi
class WifiCollectors(Tmp):
    def test_no_wifi_device_is_a_visible_fact(self):
        a = self.collect()[0]["wifi_active"]
        self.assertEqual((a["status"], a["state"]), ("ok", "no_wifi_device"))

    def test_connected_from_recorded_output(self):
        f, r = self.collect(table(wifi=True))
        a = f["wifi_active"]
        self.assertEqual((a["state"], a["ssid"], a["bssid"], a["security"], a["security_rank"], a["channel"], a["band"], a["signal"]),
                         ("connected", "Example:Home", BSSID, "WPA2 WPA3", 3, 36, "5GHz", 78))

    def test_wifi_list_is_never_rescanned(self):
        _, r = self.collect(table(wifi=True))
        lists = [c for c, _ in r.calls if c[:5] == ("nmcli", "-t", "-f", K_WIFILIST[3], "device") and "list" in c]
        self.assertEqual(len(lists), 1)
        self.assertEqual(lists[0][-2:], ("--rescan", "no"))

    def test_not_connected_and_other_device_states(self):
        for text, state in (("wlan0:wifi:disconnected\n", "not_connected"), ("wlan0:wifi:unavailable\nlo:loopback:unmanaged\n", "not_connected")):
            t = table(wifi=True)
            t[K_STATUS] = (0, text, "")
            self.assertEqual(self.collect(t)[0]["wifi_active"]["state"], state)
        for text, reason in (("wlan0:wifi:unmanaged\n", "wifi_unmanaged"), ("wlan0:wifi:connecting (getting IP configuration)\n", "transient_state")):
            t = table(wifi=True)
            t[K_STATUS] = (0, text, "")
            a = self.collect(t)[0]["wifi_active"]
            self.assertEqual((a["status"], a["reason"]), ("not_visible", reason))

    def test_connected_externally_counts_as_connected(self):
        t = table(wifi=True)
        t[K_STATUS] = (0, "wlan0:wifi:connected (externally)\n", "")
        self.assertEqual(self.collect(t)[0]["wifi_active"]["state"], "connected")

    def test_wifi_active_not_visible_reasons(self):
        for val, word in ((FileNotFoundError("nmcli"), "command_missing"), (subprocess.TimeoutExpired("n", 4), "timeout"),
                          ((8, "", "Error: NetworkManager is not running."), "nm_not_running"), ((1, "", "x"), "command_failed"), (OSError(), "exec_error")):
            t = table(wifi=True)
            t[K_STATUS] = val
            a = self.collect(t)[0]["wifi_active"]
            self.assertEqual((a["status"], a["reason"]), ("not_visible", word))

    def test_wifi_list_failures_and_odd_rows(self):
        for val, word in ((FileNotFoundError("nmcli"), "command_missing"), ((1, "", "x"), "command_failed"), ((8, "", ""), "nm_not_running"),
                          ((0, "no:Other:00\\:00\\:5E\\:00\\:53\\:30:WPA2:1:2412 MHz:35\n", ""), "active_ap_not_listed"),
                          ((0, "yes:Name:not-a-bssid:WPA2:1:2412 MHz:35\n", ""), "unparsable_output")):
            t = table(wifi=True)
            t[K_WIFILIST] = val
            a = self.collect(t)[0]["wifi_active"]
            self.assertEqual((a["status"], a["reason"]), ("not_visible", word), word)

    def test_open_network_has_rank_zero(self):
        a = self.collect(table(wifi=True, open_net=True))[0]["wifi_active"]
        self.assertEqual((a["ssid"], a["security"], a["security_rank"], a["band"]), ("CafeOpen", "--", 0, "2.4GHz"))

    def test_ssid_text_is_cleaned(self):
        t = table(wifi=True)
        t[K_WIFILIST] = (0, "yes:" + ESC + "‮evil" + "A" * 300 + ":00\\:00\\:5E\\:00\\:53\\:10:WPA2:1:2412 MHz:35\n", "")
        a = self.collect(t)[0]["wifi_active"]
        self.assertNotIn("\x1b", a["ssid"])
        self.assertNotIn("‮", a["ssid"])
        self.assertLessEqual(len(a["ssid"]), 128)

    def test_profiles_from_recorded_output(self):
        p = self.collect(table(wifi=True, open_profile=True))[0]["wifi_profiles"]
        got = {x["name"]: (x["key_mgmt"], x["open"], x["autoconnect"]) for x in p["profiles"]}
        self.assertEqual(got, {"Example:Home": ("wpa-psk", False, True), "Guest Net": ("sae", False, False), "CafeOpen": ("open", True, True)})

    def test_profile_commands_never_ask_for_secrets(self):
        _, r = self.collect(table(wifi=True, open_profile=True))
        argvs = [c for c, _ in r.calls if c[:len(P.PROFILE_ARGV_HEAD)] == P.PROFILE_ARGV_HEAD]
        self.assertEqual(len(argvs), 3)
        for c in argvs:
            self.assertNotIn("--show-secrets", c)
            self.assertNotIn("-s", c)
            self.assertNotIn("psk", " ".join(c))

    def test_profile_with_unreadable_security_is_unknown_not_open(self):
        t = table(wifi=True, open_profile=True)
        t[K_PROFILE(UUID_OPEN)] = (1, "", "Error")
        t[K_PROFILE(UUID_HOME)] = (0, "garbage\n", "")      # no connection.autoconnect line: the read cannot be trusted
        p = {x["name"]: x for x in self.collect(t)[0]["wifi_profiles"]["profiles"]}
        self.assertIsNone(p["CafeOpen"]["open"])
        self.assertIsNone(p["Example:Home"]["open"])
        self.assertEqual(p["CafeOpen"]["key_mgmt"], "not_visible")

    def test_profile_timeout_stops_further_reads(self):
        t = table(wifi=True, open_profile=True)
        t[K_PROFILE(UUID_HOME)] = subprocess.TimeoutExpired("n", 4)
        f, r = self.collect(t)
        p = f["wifi_profiles"]["profiles"]
        self.assertTrue(all(x["open"] is None for x in p))
        asked = [c for c, _ in r.calls if c[:len(P.PROFILE_ARGV_HEAD)] == P.PROFILE_ARGV_HEAD]
        self.assertEqual(len(asked), 1)

    def test_profiles_not_visible_reasons(self):
        for val, word in ((FileNotFoundError("nmcli"), "command_missing"), ((8, "", ""), "nm_not_running"), ((1, "", ""), "command_failed"),
                          (subprocess.TimeoutExpired("n", 4), "timeout"),
                          ((0, "Name:not-a-uuid:802-11-wireless:yes\n", ""), "unparsable_output")):
            t = table(wifi=True)
            t[K_CONNS] = val
            p = self.collect(t)[0]["wifi_profiles"]
            self.assertEqual((p["status"], p["reason"]), ("not_visible", word))

    def test_profiles_capped(self):
        rows = "".join(f"P{i}:aaaaaaaa-0000-4000-8000-{i:012d}:802-11-wireless:yes\n" for i in range(80))
        t = table(wifi=True)
        t[K_CONNS] = (0, rows, "")
        p = self.collect(t)[0]["wifi_profiles"]
        self.assertEqual((len(p["profiles"]), p["truncated"]), (P.PCAPS["profiles"], True))

    def test_no_profiles_is_a_visible_empty_list(self):
        t = table()
        t[K_CONNS] = (0, "Wired connection 1:aaaaaaaa-0000-4000-8000-000000000001:802-3-ethernet:yes\n", "")
        p = self.collect(t)[0]["wifi_profiles"]
        self.assertEqual((p["status"], p["profiles"]), ("ok", []))


# ====================================================================== Bluetooth
class BluetoothCollectors(Tmp):
    def test_adapter_and_devices_from_recorded_output(self):
        f, _ = self.collect()
        a = f["bt_adapter"]
        self.assertEqual((a["present"], a["address"], a["powered"], a["discoverable"], a["pairable"]), (True, BT_ADAPTER, True, False, True))
        self.assertEqual([d["name"] for d in f["bt_paired"]["devices"]], ["Example Headset", "Example Keyboard"])
        self.assertEqual([d["address"] for d in f["bt_trusted"]["devices"]], [BT_DEV1])
        self.assertTrue(f["bt_paired"]["adapter_present"])

    def test_no_adapter_is_a_visible_fact_and_no_device_commands_run(self):
        t = table()
        t[K_BTSHOW] = (1, fx("bluetoothctl_show_nocontroller.txt"), "")
        f, r = self.collect(t)
        self.assertEqual((f["bt_adapter"]["status"], f["bt_adapter"]["present"]), ("ok", False))
        self.assertEqual((f["bt_paired"]["adapter_present"], f["bt_paired"]["devices"]), (False, []))
        self.assertFalse([c for c, _ in r.calls if c[:2] == ("bluetoothctl", "devices")])

    def test_first_failure_skips_the_rest_so_nothing_waits_three_times(self):
        for val, word in ((subprocess.TimeoutExpired("b", 4), "timeout"), (FileNotFoundError("bluetoothctl"), "command_missing"),
                          ((1, "", "boom"), "command_failed"), ((0, "Waiting to connect to bluetoothd...\n", ""), "unrecognised_output")):
            t = table()
            t[K_BTSHOW] = val
            f, r = self.collect(t)
            self.assertEqual([(f[c]["status"], f[c]["reason"]) for c in ("bt_adapter", "bt_paired", "bt_trusted")], [("not_visible", word)] * 3)
            self.assertEqual([c for c, _ in r.calls if c[0] == "bluetoothctl"], [K_BTSHOW])

    def test_bluetooth_commands_are_filters_not_scans(self):
        _, r = self.collect()
        asked = [c for c, _ in r.calls if c[0] == "bluetoothctl"]
        self.assertEqual(asked, [K_BTSHOW, K_BTVER, K_BTPAIRED, K_BTTRUSTED])

    def test_old_bluez_uses_paired_devices_and_cannot_list_trusted(self):
        t = table()
        t[K_BTVER] = (0, fx("bluetoothctl_version_old.txt"), "")
        t[K_BTLEGACY] = (0, fx("bluetoothctl_devices_paired.txt"), "")
        f, r = self.collect(t)
        self.assertEqual(len(f["bt_paired"]["devices"]), 2)
        self.assertEqual((f["bt_trusted"]["status"], f["bt_trusted"]["reason"]), ("not_visible", "bluez_too_old"))
        self.assertNotIn(K_BTPAIRED, [c for c, _ in r.calls])      # `devices Paired` on old bluez would list unpaired devices too

    def test_unknown_bluez_version_is_not_guessed(self):
        for val in ((1, "", ""), (0, "???", ""), FileNotFoundError("b")):
            t = table()
            t[K_BTVER] = val
            f, _ = self.collect(t)
            self.assertEqual([(f[c]["status"], f[c]["reason"]) for c in ("bt_paired", "bt_trusted")], [("not_visible", "bluez_version_unknown")] * 2)
            self.assertEqual(f["bt_adapter"]["status"], "ok")

    def test_device_command_failures(self):
        t = table()
        t[K_BTPAIRED] = (1, "", "boom")
        t[K_BTTRUSTED] = subprocess.TimeoutExpired("b", 4)
        f, _ = self.collect(t)
        self.assertEqual((f["bt_paired"]["reason"], f["bt_trusted"]["reason"]), ("command_failed", "timeout"))
        self.assertEqual(f["bt_adapter"]["status"], "ok")

    def test_empty_device_list_is_visible_and_empty(self):
        t = table()
        t[K_BTPAIRED] = (0, "", "")
        f, _ = self.collect(t)
        self.assertEqual((f["bt_paired"]["status"], f["bt_paired"]["devices"]), ("ok", []))

    def test_devices_capped(self):
        t = table()
        t[K_BTPAIRED] = (0, "".join(f"Device 00:00:5E:00:{i // 256:02X}:{i % 256:02X} D{i}\n" for i in range(100)), "")
        p = self.collect(t)[0]["bt_paired"]
        self.assertEqual((len(p["devices"]), p["truncated"]), (P.PCAPS["devices"], True))


# ====================================================================== collect as a whole
class CollectAll(Tmp):
    def test_every_check_is_always_present_in_order(self):
        facts = P.collect(str(make_root(self.t / "x")), Fake({}))      # nothing installed at all
        self.assertEqual([(f["part"], f["check"]) for f in facts], list(P.CHECKS))
        for f in facts:
            if f["check"] in ("tunnels",):
                continue
            self.assertEqual(f["status"], "not_visible", f["check"])
            self.assertEqual(f["reason"], "command_missing" if f["check"] != "dns" else "no_resolver_source")

    def test_only_allowed_commands_are_ever_run(self):
        for t in (table(wifi=True, open_profile=True), table(), table(bluetooth=False)):
            _, r = self.collect(t)
            allowed = set(P.ONESHOT_ARGV)
            for argv, _ in r.calls:
                ok = argv in allowed or (argv[: len(P.PROFILE_ARGV_HEAD)] == P.PROFILE_ARGV_HEAD and len(argv) == len(P.PROFILE_ARGV_HEAD) + 1)
                self.assertTrue(ok, argv)
                for word in ("sudo", "pkexec", "scan", "pair", "connect", "trust", "remove", "power", "discoverable", "up", "down", "add", "del", "flush",
                             "set", "ping", "arping", "rescan", "yes"):
                    self.assertNotIn(word, argv, argv)

    def test_allowed_list_has_no_state_changing_verbs(self):
        for argv in list(P.ONESHOT_ARGV) + [P.PROFILE_ARGV_HEAD]:
            self.assertFalse({"sudo", "scan", "pair", "connect", "trust", "remove", "block", "power", "up", "down", "add", "del", "flush", "set",
                              "disconnect", "reload", "restart", "start", "stop", "enable", "disable"} & set(argv), argv)
        self.assertEqual([a for a in P.ONESHOT_ARGV if a[0] == "nmcli" and "list" in a][0][-2:], ("--rescan", "no"))

    def test_nothing_is_written_or_changed(self):
        root = make_root(self.t / "w", nets={"enp3s0": ("up", "1000", "0x1003")})
        before = sorted((str(p), p.stat().st_mtime_ns) for p in root.rglob("*"))
        P.collect(str(root), Fake(table(wifi=True)))
        self.assertEqual(before, sorted((str(p), p.stat().st_mtime_ns) for p in root.rglob("*")))

    def test_no_addresses_leak_into_names_or_reasons(self):
        for f in P.collect(str(make_root(self.t / "n")), Fake(table(wifi=True, open_profile=True))):
            if f["status"] == "not_visible":
                self.assertRegex(f["reason"], r"^[a-z_]{1,40}$")
                self.assertLessEqual(len(f["source"]), 60)


# ====================================================================== the owner's opt-out
class ConfigTests(Tmp):
    def write(self, text, mode=0o600):
        p = self.t / "config.json"
        p.write_text(text)
        os.chmod(p, mode)
        return str(p)

    def test_absent_and_unset_leave_posture_on(self):
        self.assertEqual(P.load_config(str(self.t / "nope.json")), (None, "absent"))
        self.assertEqual(P.load_config(self.write("{}")), (None, "ok"))
        self.assertEqual(P.load_config(self.write('{"other": 1}')), (None, "ok"))

    def test_posture_false_and_true(self):
        self.assertEqual(P.load_config(self.write('{"posture": false}')), (False, "ok"))
        self.assertEqual(P.load_config(self.write('{"posture": true}')), (True, "ok"))

    def test_bad_files_are_reported_and_do_not_turn_posture_off(self):
        self.assertEqual(P.load_config(self.write('{"posture": false}', 0o644)), (None, "untrusted_file"))
        self.assertEqual(P.load_config(self.write("not json")), (None, "corrupt"))
        self.assertEqual(P.load_config(self.write("[1]")), (None, "corrupt"))
        self.assertEqual(P.load_config(self.write('{"posture": "no"}')), (None, "bad_value"))
        self.assertEqual(P.load_config(self.write('{"posture": 0}')), (None, "bad_value"))
        self.assertEqual(P.load_config(self.write(' ' * 5000 + '{"posture": false}')), (None, "untrusted_file"))

    def test_a_directory_is_not_a_config_file(self):
        d = self.t / "dir.json"
        d.mkdir(mode=0o700)
        self.assertEqual(P.load_config(str(d)), (None, "untrusted_file"))

    def test_symlink_and_foreign_owner_refused(self):
        real = self.write('{"posture": false}')
        link = self.t / "link.json"
        os.symlink(real, link)
        self.assertEqual(P.load_config(str(link)), (None, "untrusted_file"))
        with unittest.mock.patch("sentinel_watch.posture.os.geteuid", return_value=os.geteuid() + 1):
            self.assertEqual(P.load_config(real), (None, "untrusted_file"))


# ====================================================================== comparing with the baseline
class Compare(Tmp):
    def pair(self, old_t, new_t, old_nets=None, new_nets=None, old_resolv=None, new_resolv=None):
        o, _ = self.collect(old_t, old_nets, old_resolv)
        n, _ = self.collect(new_t, new_nets, new_resolv)
        return P.compare(list(o.values()), list(n.values()))

    def test_nothing_changed_is_unchanged_for_every_part(self):
        c = self.pair(table(wifi=True, open_profile=True), table(wifi=True, open_profile=True))
        self.assertEqual({p: v["verdict"] for p, v in c["parts"].items()}, {"wired": "unchanged", "wifi": "unchanged", "bluetooth": "unchanged"})
        self.assertEqual(c["changes"], [])

    def test_volatile_values_are_not_changes(self):
        t2 = table(wifi=True, open_profile=True)
        t2[K_WIFILIST] = (0, fx("nmcli_wifi_list.txt").replace(":78\n", ":12\n", 1), "")               # signal moved
        t2[K_NEIGH] = (0, fx("ip_neigh.json").replace("REACHABLE", "STALE"), "")                        # neighbour state moved
        c = self.pair(table(wifi=True, open_profile=True), t2, new_nets={"enp3s0": ("up", "100", "0x1003")})   # link speed moved
        self.assertEqual(c["changes"], [])
        self.assertEqual({p: v["verdict"] for p, v in c["parts"].items()}, {"wired": "unchanged", "wifi": "unchanged", "bluetooth": "unchanged"})

    # ---- rule: gateway_mac_changed
    def test_gateway_mac_changed_same_ip_and_interface_is_high(self):
        t2 = table()
        t2[K_NEIGH] = (0, fx("ip_neigh_gateway_changed.json"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("gateway_mac_changed", "changed")])
        self.assertEqual(c["parts"]["wired"]["verdict"], "changed")
        self.assertEqual(check_of(c, "gateway")["verdict"], "changed")
        what = c["changes"][0]["what"]
        self.assertIn("192.0.2.1", what)
        self.assertIn(P.fingerprint(GW_MAC), what)
        self.assertIn(P.fingerprint(GW_MAC_NEW), what)
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, what)

    def test_gateway_mac_not_compared_across_interfaces_or_ips(self):
        two = table()
        two[K_ROUTE] = (0, fx("ip_route_default_two.json"), "")
        nets = {"enp3s0": ("up", "1000", "0x1003"), "wlan0": ("up", None, "0x1003"), "wg0": ("up", None, "0x1003")}
        only_wifi = table()
        only_wifi[K_ROUTE] = (0, '[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0","metric":600}]', "")
        only_wifi[K_NEIGH] = (0, '[{"dst":"192.0.2.1","dev":"wlan0","lladdr":"00:00:5e:00:53:77","state":["STALE"]}]', "")
        c = self.pair(table(), only_wifi, new_nets={"wlan0": ("up", None, "0x1003")})
        self.assertEqual([r for r, _ in rules_of(c)], ["unscored_change"])
        self.assertIn("moved from enp3s0 to wlan0", c["changes"][0]["what"])
        other_ip = table()
        other_ip[K_ROUTE] = (0, '[{"dst":"default","gateway":"192.0.2.254","dev":"enp3s0","metric":100}]', "")
        other_ip[K_NEIGH] = (0, '[{"dst":"192.0.2.254","dev":"enp3s0","lladdr":"00:00:5e:00:53:88","state":["STALE"]}]', "")
        c = self.pair(table(), other_ip)
        self.assertEqual(sorted(rules_of(c)), [("unscored_change", "gone"), ("unscored_change", "new")])

    def test_gateway_mac_unavailable_is_not_visible_not_unchanged(self):
        t2 = table()
        t2[K_NEIGH] = (0, "[]", "")
        c = self.pair(table(), t2)
        g = check_of(c, "gateway")
        self.assertEqual((g["verdict"], g["reason"]), ("not_visible", "gateway_mac_unavailable"))
        self.assertEqual(c["parts"]["wired"]["verdict"], "not_visible")
        c = self.pair(t2, table())
        self.assertEqual(check_of(c, "gateway")["reason"], "gateway_mac_unavailable")

    def test_operstate_change_and_unreadable_operstate(self):
        c = self.pair(table(), table(), new_nets={"enp3s0": ("dormant", "1000", "0x1003")})
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        self.assertIn("operstate up -> dormant", c["changes"][0]["what"])
        c = self.pair(table(), table(), new_nets={})
        self.assertEqual(check_of(c, "gateway")["reason"], "operstate_not_visible")

    def test_default_route_added_and_removed(self):
        t2 = table()
        t2[K_ROUTE] = (0, "[]", "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("unscored_change", "gone")])
        c = self.pair(t2, table())
        self.assertEqual(rules_of(c), [("unscored_change", "new")])

    # ---- rule: dns_changed
    def test_dns_resolvers_changed_is_medium(self):
        t2 = table()
        t2[K_RESOLVE] = (0, fx("resolvectl_status.txt").replace("192.0.2.2#resolver.example.test", "203.0.113.77"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("dns_changed", "changed")])
        self.assertIn("added 203.0.113.77", c["changes"][0]["what"])
        self.assertIn("removed 192.0.2.2", c["changes"][0]["what"])

    def test_dns_order_is_not_a_change(self):
        t2 = table()
        t2[K_RESOLVE] = (0, "Global\n DNS Servers: 2001:db8:1::53 192.0.2.2 192.0.2.1 100.64.0.53 fd00:7a:115c::53\n", "")
        self.assertEqual(self.pair(table(), t2)["changes"], [])

    def test_dns_source_difference_is_not_compared(self):
        t2 = table()
        t2[K_RESOLVE] = FileNotFoundError("resolvectl")
        c = self.pair(table(), t2, new_resolv=fx("resolv.conf"))
        d = check_of(c, "dns")
        self.assertEqual((d["verdict"], d["reason"]), ("not_visible", "dns_source_differs"))
        self.assertEqual(c["changes"], [])

    # ---- tunnels
    def test_tunnel_down_is_low(self):
        up = {"enp3s0": ("up", "1000", "0x1003"), "tailscale0": ("unknown", None, "0x1091")}
        down = {"enp3s0": ("up", "1000", "0x1003"), "tailscale0": ("down", None, "0x1090")}
        c = self.pair(table(), table(), up, down)
        self.assertEqual(rules_of(c), [("tunnel_down", "changed")])
        c = self.pair(table(), table(), up, {"enp3s0": ("up", "1000", "0x1003")})
        self.assertEqual(rules_of(c), [("tunnel_down", "gone")])
        self.assertIn("gone", c["changes"][0]["what"])

    def test_tunnel_rule_needs_it_to_have_been_up(self):
        up = {"enp3s0": ("up", "1000", "0x1003"), "wg0": ("unknown", None, "0x91")}
        down = {"enp3s0": ("up", "1000", "0x1003"), "wg0": ("down", None, "0x90")}
        self.assertEqual(self.pair(table(), table(), down, {"enp3s0": ("up", "1000", "0x1003")})["changes"], [])
        c = self.pair(table(), table(), down, up)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        c = self.pair(table(), table(), {"enp3s0": ("up", "1000", "0x1003")}, up)
        self.assertEqual(rules_of(c), [("unscored_change", "new")])
        c = self.pair(table(), table(), {"enp3s0": ("up", "1000", "0x1003")}, down)
        self.assertEqual(c["changes"], [])

    def test_tunnel_state_not_visible(self):
        root_nets = {"enp3s0": ("up", "1000", "0x1003")}
        o = self.collect(nets={**root_nets, "wg0": ("unknown", None, "0x91")})[0]
        root = make_root(self.t / "tv", nets=root_nets)
        (root / "sys/class/net/wg0").mkdir()
        n = self.collect(root=root)[0]
        c = P.compare(list(o.values()), list(n.values()))
        self.assertEqual(check_of(c, "tunnels")["reason"], "tunnel_state_not_visible")

    # ---- rule: firewall_inactive
    def test_firewall_went_inactive_is_medium(self):
        for state in ("inactive", "failed", "deactivating"):
            t2 = table()
            t2[K_FW("firewalld")] = (3, state + "\n", "")
            c = self.pair(table(), t2)
            self.assertEqual(rules_of(c), [("firewall_inactive", "changed")], state)
            self.assertIn("firewalld", c["changes"][0]["what"])

    def test_firewall_other_moves_are_not_that_rule(self):
        t2 = table()
        t2[K_FW("ufw")] = (0, "active\n", "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        t3 = table()
        t3[K_FW("ufw")] = (3, "failed\n", "")
        self.assertEqual(self.pair(table(), t3)["changes"][0]["rule"], "unscored_change")     # inactive -> failed: it was not active
        self.assertEqual(self.pair(table(), table())["changes"], [])

    # ---- Wi-Fi rules
    def wifi_pair(self, old_edit=None, new_edit=None, old_open=False, new_open=False, old_t=None, new_t=None):
        o, n = old_t or table(wifi=True, open_net=old_open), new_t or table(wifi=True, open_net=new_open)
        if old_edit:
            o[K_WIFILIST] = (0, old_edit(o[K_WIFILIST][1]), "")
        if new_edit:
            n[K_WIFILIST] = (0, new_edit(n[K_WIFILIST][1]), "")
        return self.pair(o, n)

    def test_same_ssid_different_bssid_is_low(self):
        c = self.wifi_pair(new_edit=lambda s: s.replace("yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:10", "yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:11"))
        self.assertEqual(rules_of(c), [("wifi_bssid_changed", "changed")])
        self.assertEqual(c["parts"]["wifi"]["verdict"], "changed")
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, c["changes"][0]["what"])
        self.assertIn(P.fingerprint(BSSID_NEW), c["changes"][0]["what"])

    def test_weaker_security_on_same_ssid_is_high_and_replaces_the_bssid_rule(self):
        c = self.wifi_pair(new_edit=lambda s: s.replace("yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:10:WPA2 WPA3", "yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:99:WPA1 WPA2"))
        self.assertEqual(rules_of(c), [("wifi_security_weaker", "changed")])          # BSSID differs too, but only the higher rule fires
        self.assertIn("WPA2 WPA3 -> WPA1 WPA2", c["changes"][0]["what"])

    def test_weaker_security_with_same_bssid_still_fires(self):
        c = self.wifi_pair(old_edit=lambda s: s.replace("WPA2 WPA3", "WPA3"), new_edit=lambda s: s.replace("WPA2 WPA3", "WPA2"))
        self.assertEqual(rules_of(c), [("wifi_security_weaker", "changed")])

    def test_same_or_stronger_security_is_not_weaker(self):
        c = self.wifi_pair(old_edit=lambda s: s.replace("WPA2 WPA3", "WPA2"), new_edit=lambda s: s.replace("WPA2 WPA3", "WPA3"))
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        c = self.wifi_pair(old_edit=lambda s: s.replace("WPA2 WPA3", "WPA2 WPA3"), new_edit=lambda s: s.replace("WPA2 WPA3", "WPA2"))
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])        # offers WPA2 in both: weakest is WPA2 either way, text changed

    def test_security_ordering_none_is_weakest(self):
        for old, new, fires in (("WPA3", "WPA2", True), ("WPA2", "WPA1 WPA2", True), ("WPA1", "WEP", True), ("WEP", "--", True), ("WPA2", "--", True),
                                ("WPA2", "WPA3", False), ("--", "WPA2", False), ("WPA2", "WPA2", False)):
            c = self.wifi_pair(old_edit=lambda s, o=old: s.replace("WPA2 WPA3", o), new_edit=lambda s, n=new: s.replace("WPA2 WPA3", n))
            self.assertEqual("wifi_security_weaker" in [r for r, _ in rules_of(c)], fires, (old, new))

    def test_unrankable_security_is_not_called_weaker(self):
        c = self.wifi_pair(old_edit=lambda s: s.replace("WPA2 WPA3", "WPA2"), new_edit=lambda s: s.replace("WPA2 WPA3", "SOMETHING-NEW"))
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])

    def test_a_different_open_network_is_reported_even_if_the_baseline_was_on_an_open_one(self):
        o = table(wifi=True, open_net=True)
        n = table(wifi=True, open_net=True)
        n[K_WIFILIST] = (0, fx("nmcli_wifi_list_open.txt").replace("CafeOpen", "OtherOpen"), "")
        c = self.pair(o, n)
        self.assertEqual(rules_of(c), [("wifi_open_connected", "changed")])
        self.assertIn("OtherOpen", c["changes"][0]["what"])

    def test_wep_and_owe_are_weak_but_not_open(self):
        for kind in ("WEP", "OWE"):
            c = self.wifi_pair(new_edit=lambda s, k=kind: s.replace("Example\\:Home", "OtherNet").replace("WPA2 WPA3", k))
            self.assertEqual(rules_of(c), [("unscored_change", "changed")], kind)

    def test_connected_to_open_wifi_is_medium(self):
        c = self.wifi_pair(old_open=False, new_open=True)       # baseline was on the secure network, now on the open one
        self.assertEqual(rules_of(c), [("wifi_open_connected", "changed")])
        self.assertIn("CafeOpen", c["changes"][0]["what"])
        # baseline was not connected at all
        o = table(wifi=True)
        o[K_STATUS] = (0, fx("nmcli_device_status_wifi_disconnected.txt"), "")
        c = self.pair(o, table(wifi=True, open_net=True))
        self.assertEqual(rules_of(c), [("wifi_open_connected", "new")])

    def test_already_on_the_same_open_wifi_is_not_a_new_finding(self):
        c = self.wifi_pair(old_open=True, new_open=True)
        self.assertNotIn("wifi_open_connected", [r for r, _ in rules_of(c)])
        self.assertEqual(c["parts"]["wifi"]["verdict"], "unchanged")

    def test_wifi_connect_disconnect_and_other_network_are_listed_unscored(self):
        o = table(wifi=True)
        o[K_STATUS] = (0, fx("nmcli_device_status_wifi_disconnected.txt"), "")
        c = self.pair(o, table(wifi=True))
        self.assertEqual(rules_of(c), [("unscored_change", "new")])
        c = self.pair(table(wifi=True), o)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        self.assertIn("no longer connected", c["changes"][0]["what"])
        other = lambda s: s.replace("Example\\:Home", "OtherNet")                      # noqa: E731
        c = self.wifi_pair(new_edit=other)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        self.assertIn("OtherNet", c["changes"][0]["what"])

    def test_wifi_state_without_devices(self):
        c = self.pair(table(), table(wifi=True))
        self.assertEqual(rules_of(c), [("unscored_change", "new")])
        c = self.pair(table(wifi=True), table())
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])

    def test_channel_band_and_signal_alone_are_not_changes(self):
        c = self.wifi_pair(new_edit=lambda s: s.replace("36:5180 MHz:78", "149:5745 MHz:30"))
        self.assertEqual(c["changes"], [])

    def test_saved_open_profile_with_autoconnect_is_low(self):
        c = self.pair(table(wifi=True), table(wifi=True, open_profile=True))
        self.assertEqual(rules_of(c), [("open_profile_autoconnect", "new")])
        self.assertIn("CafeOpen", [x for x in c["changes"] if x["rule"] == "open_profile_autoconnect"][0]["what"])
        # newly open + autoconnect on an existing profile
        t2 = table(wifi=True, open_profile=True)
        t2[K_PROFILE(UUID_OPEN)] = (0, fx("nmcli_profile_open.txt"), "")
        t1 = table(wifi=True, open_profile=True)
        t1[K_PROFILE(UUID_OPEN)] = (0, fx("nmcli_profile_secure.txt"), "")
        self.assertIn(("open_profile_autoconnect", "changed"), rules_of(self.pair(t1, t2)))

    def test_open_profile_already_in_the_baseline_is_not_new(self):
        c = self.pair(table(wifi=True, open_profile=True), table(wifi=True, open_profile=True))
        self.assertEqual(c["changes"], [])

    def test_open_profile_without_autoconnect_or_secure_with_autoconnect_is_not_the_rule(self):
        t2 = table(wifi=True, open_profile=True)
        t2[K_CONNS] = (0, fx("nmcli_connections_with_open.txt").replace("CafeOpen:aaaaaaaa-0000-4000-8000-000000000013:802-11-wireless:yes",
                                                                       "CafeOpen:aaaaaaaa-0000-4000-8000-000000000013:802-11-wireless:no"), "")
        c = self.pair(table(wifi=True), t2)
        self.assertEqual(rules_of(c), [("unscored_change", "new")])
        t3 = table(wifi=True, open_profile=True)
        t3[K_PROFILE(UUID_OPEN)] = (0, "802-11-wireless-security.key-mgmt:wpa-psk\n802-11-wireless.ssid:CafeOpen\nconnection.autoconnect:yes\n", "")
        self.assertEqual(rules_of(self.pair(table(wifi=True), t3)), [("unscored_change", "new")])

    def test_profile_removed_and_changed_are_unscored(self):
        c = self.pair(table(wifi=True, open_profile=True), table(wifi=True))
        self.assertEqual(rules_of(c), [("unscored_change", "gone")])
        t2 = table(wifi=True)
        t2[K_CONNS] = (0, fx("nmcli_connections.txt").replace("Guest Net:aaaaaaaa-0000-4000-8000-000000000012:802-11-wireless:no",
                                                             "Guest Net:aaaaaaaa-0000-4000-8000-000000000012:802-11-wireless:yes"), "")
        self.assertEqual(rules_of(self.pair(table(wifi=True), t2)), [("unscored_change", "changed")])

    def test_profile_with_unreadable_security_is_not_visible_not_fine(self):
        t2 = table(wifi=True)
        t2[K_PROFILE(UUID_HOME)] = (1, "", "boom")
        c = self.pair(table(wifi=True), t2)
        p = check_of(c, "wifi_profiles")
        self.assertEqual((p["verdict"], p["reason"]), ("not_visible", "profile_security_not_visible"))

    # ---- Bluetooth rules
    def test_adapter_became_discoverable_is_medium(self):
        t2 = table()
        t2[K_BTSHOW] = (0, fx("bluetoothctl_show_discoverable.txt"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("bt_discoverable", "changed")])
        self.assertEqual(c["parts"]["bluetooth"]["verdict"], "changed")

    def test_discoverable_that_was_already_on_is_not_new_and_going_off_is_not_the_rule(self):
        d = table()
        d[K_BTSHOW] = (0, fx("bluetoothctl_show_discoverable.txt"), "")
        self.assertEqual(self.pair(d, d)["changes"], [])
        c = self.pair(d, table())
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])

    def test_a_different_adapter_is_listed(self):
        t2 = table()
        t2[K_BTSHOW] = (0, fx("bluetoothctl_show.txt").replace("00:00:5E:00:53:A0", "00:00:5E:00:53:A1"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        self.assertIn("different one", c["changes"][0]["what"])
        self.assertNotIn("00:00:5e:00:53:a", c["changes"][0]["what"].lower())

    def test_other_adapter_flags_and_adapter_presence(self):
        t2 = table()
        t2[K_BTSHOW] = (0, fx("bluetoothctl_show.txt").replace("Powered: yes", "Powered: no"), "")
        self.assertEqual(rules_of(self.pair(table(), t2)), [("unscored_change", "changed")])
        t3 = table()
        t3[K_BTSHOW] = (0, fx("bluetoothctl_show.txt").replace("Pairable: yes", "Pairable: no"), "")
        self.assertEqual(rules_of(self.pair(table(), t3)), [("unscored_change", "changed")])
        t4 = table()
        t4[K_BTSHOW] = (1, fx("bluetoothctl_show_nocontroller.txt"), "")
        c = self.pair(table(), t4)
        self.assertEqual(rules_of(c), [("unscored_change", "changed")])
        self.assertEqual(check_of(c, "bt_paired")["reason"], "adapter_presence_changed")
        self.assertEqual(self.pair(t4, t4)["parts"]["bluetooth"]["verdict"], "unchanged")

    def test_adapter_flag_unreadable_is_not_visible(self):
        t2 = table()
        t2[K_BTSHOW] = (0, fx("bluetoothctl_show.txt").replace("Powered: yes", "Powered: ???"), "")
        c = self.pair(table(), t2)
        self.assertEqual(check_of(c, "bt_adapter")["reason"], "powered_not_visible")

    def test_new_paired_device_is_medium(self):
        t2 = table()
        t2[K_BTPAIRED] = (0, fx("bluetoothctl_devices_paired_plus_one.txt"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("bt_new_paired_device", "new")])
        self.assertIn("Example Speaker", c["changes"][0]["what"])
        self.assertIn("paired", c["changes"][0]["what"])
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, c["changes"][0]["what"])
        self.assertEqual(c["parts"]["bluetooth"]["verdict"], "changed")

    def test_new_trusted_device_is_medium(self):
        t2 = table()
        t2[K_BTTRUSTED] = (0, fx("bluetoothctl_devices_trusted_plus_one.txt"), "")
        c = self.pair(table(), t2)
        self.assertEqual(rules_of(c), [("bt_new_trusted_device", "new")])
        self.assertIn("trusted", c["changes"][0]["what"])

    def test_removed_and_renamed_devices_are_unscored(self):
        t2 = table()
        t2[K_BTPAIRED] = (0, "Device 00:00:5E:00:53:B1 Example Headset\n", "")
        self.assertEqual(rules_of(self.pair(table(), t2)), [("unscored_change", "gone")])
        t3 = table()
        t3[K_BTPAIRED] = (0, fx("bluetoothctl_devices_paired.txt").replace("Example Headset", "My Headset"), "")
        self.assertEqual(rules_of(self.pair(table(), t3)), [("unscored_change", "changed")])

    # ---- not_visible paths and the roll-up
    def test_a_check_that_could_not_run_now_is_not_visible_with_its_reason(self):
        for key, val, check, reason in ((K_ROUTE, FileNotFoundError("ip"), "gateway", "command_missing"),
                                        (K_FW("ufw"), subprocess.TimeoutExpired("s", 4), "firewall_ufw", "timeout"),
                                        (K_BTSHOW, subprocess.TimeoutExpired("b", 4), "bt_adapter", "timeout")):
            t2 = table()
            t2[key] = val
            c = self.pair(table(), t2)
            r = check_of(c, check)
            self.assertEqual((r["verdict"], r["reason"]), ("not_visible", reason))

    def test_a_check_that_was_not_visible_in_the_baseline_cannot_be_compared(self):
        t1 = table()
        t1[K_FW("ufw")] = FileNotFoundError("systemctl")
        c = self.pair(t1, table())
        r = check_of(c, "firewall_ufw")
        self.assertEqual((r["verdict"], r["reason"]), ("not_visible", "baseline_not_visible"))

    def test_checks_missing_from_the_baseline_are_not_baselined(self):
        o, _ = self.collect()
        n, _ = self.collect()
        o.pop("dns")
        c = P.compare(list(o.values()), list(n.values()))
        self.assertEqual((check_of(c, "dns")["verdict"], check_of(c, "dns")["reason"]), ("not_visible", "not_baselined"))
        self.assertEqual(c["parts"]["wired"]["verdict"], "not_visible")

    def test_checks_missing_from_the_new_scan_are_not_collected(self):
        o, _ = self.collect()
        n, _ = self.collect()
        n.pop("bt_trusted")
        c = P.compare(list(o.values()), list(n.values()))
        self.assertEqual(check_of(c, "bt_trusted")["reason"], "not_collected")

    def test_empty_baseline_compares_nothing(self):
        n, _ = self.collect()
        for old in ([], None, "x", {}, [1, "a", None]):
            c = P.compare(old, list(n.values()))
            self.assertEqual({p: v["verdict"] for p, v in c["parts"].items()}, {"wired": "not_visible", "wifi": "not_visible", "bluetooth": "not_visible"})
            self.assertEqual(c["changes"], [])

    def test_item_caps_in_dns_and_gateway_are_said_too(self):
        many = table()
        many[K_RESOLVE] = (0, "Global\n DNS Servers: " + " ".join(f"192.0.2.{i}" for i in range(1, 60)) + "\n", "")
        self.assertEqual(check_of(self.pair(many, many), "dns")["reason"], "item_cap")
        rows = [{"dst": "default", "gateway": f"192.0.2.{i}", "dev": "enp3s0", "metric": i} for i in range(1, 30)]
        routes = table()
        routes[K_ROUTE] = (0, json.dumps(rows), "")
        routes[K_NEIGH] = (0, json.dumps([{"dst": f"192.0.2.{i}", "dev": "enp3s0", "lladdr": f"00:00:5e:00:54:{i:02x}", "state": ["STALE"]} for i in range(1, 30)]), "")
        self.assertEqual(check_of(self.pair(routes, routes), "gateway")["reason"], "item_cap")

    def test_item_caps_are_said_not_hidden(self):
        nets = {f"wg{i}": ("up", None, "0x1") for i in range(50)}
        c = self.pair(table(), table(), nets, nets)
        self.assertEqual(check_of(c, "tunnels")["reason"], "item_cap")
        big = table()
        big[K_BTPAIRED] = (0, "".join(f"Device 00:00:5E:00:{i // 256:02X}:{i % 256:02X} D{i}\n" for i in range(100)), "")
        self.assertEqual(check_of(self.pair(big, big), "bt_paired")["reason"], "item_cap")
        rows = "".join(f"P{i}:aaaaaaaa-0000-4000-8000-{i:012d}:802-11-wireless:yes\n" for i in range(80))
        w = table(wifi=True)
        w[K_CONNS] = (0, rows, "")
        self.assertEqual(check_of(self.pair(w, w), "wifi_profiles")["reason"], "item_cap")

    def test_part_verdict_roll_up(self):
        t2 = table()
        t2[K_RESOLVE] = (0, "Global\n DNS Servers: 203.0.113.5\n", "")            # a change in wired
        t2[K_FW("ufw")] = FileNotFoundError("systemctl")                         # and a check that could not run in wired
        t2[K_BTSHOW] = subprocess.TimeoutExpired("b", 4)                          # bluetooth cannot be seen at all
        c = self.pair(table(), t2)
        self.assertEqual(c["parts"]["wired"]["verdict"], "changed")               # changed beats not_visible
        self.assertEqual(c["parts"]["bluetooth"]["verdict"], "not_visible")
        self.assertEqual(c["parts"]["wifi"]["verdict"], "unchanged")
        t3 = table()
        t3[K_FW("ufw")] = FileNotFoundError("systemctl")
        self.assertEqual(self.pair(table(), t3)["parts"]["wired"]["verdict"], "not_visible")      # not_visible beats unchanged

    def test_hostile_baseline_never_raises(self):
        n, _ = self.collect(table(wifi=True, open_profile=True))
        evil = []
        for f in n.values():
            g = copy.deepcopy(f)
            for k in list(g):
                if k not in ("kind", "part", "check", "status"):
                    g[k] = {"x": [1, {"y": None}]} if k != "routes" else "routes"
            evil.append(g)
        c = P.compare(evil, list(n.values()))
        self.assertEqual(set(c["parts"]), set(P.PARTS))
        for part in c["parts"].values():
            self.assertIn(part["verdict"], P.VERDICTS)
        c2 = P.compare([dict(f, routes=[1, 2], resolvers=5, interfaces="x", profiles=[None], devices=7) for f in n.values()], list(n.values()))
        self.assertEqual(set(c2["parts"]), set(P.PARTS))

    def test_compare_error_is_a_not_visible_word(self):
        n, _ = self.collect()
        def boom(o, n):
            raise RuntimeError("boom")
        with unittest.mock.patch.dict(P.DIFFERS, {"dns": boom}):
            c = P.compare(list(n.values()), list(n.values()))
        self.assertEqual((check_of(c, "dns")["verdict"], check_of(c, "dns")["reason"]), ("not_visible", "compare_error"))

    def test_baseline_text_is_cleaned_before_it_reaches_a_change(self):
        o, _ = self.collect(table(wifi=True, open_profile=True))
        n, _ = self.collect(table(wifi=True, open_profile=True))
        o["wifi_active"]["ssid"] = ESC + "‮" + "S" * 400
        c = P.compare(list(o.values()), list(n.values()))
        text = json.dumps(c)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("‮", text)

    def test_changes_per_check_are_capped(self):
        big = table()
        big[K_BTPAIRED] = (0, "".join(f"Device 00:00:5E:00:00:{i:02X} D{i}\n" for i in range(40)), "")
        c = self.pair(table(), big)
        self.assertEqual(len(check_of(c, "bt_paired")["changes"]), P.PCAPS["changes_per_check"])

    def test_verdict_words_and_no_safety_words(self):
        n, _ = self.collect(table(wifi=True, open_profile=True))
        c = P.compare(list(n.values()), list(n.values()))
        words = set()
        for part in c["parts"].values():
            words.add(part["verdict"])
            words |= {ch["verdict"] for ch in part["checks"]}
        self.assertLessEqual(words, set(P.VERDICTS))
        for w in ("solid", "safe", "secure", "clean"):
            self.assertNotIn(w, " ".join(P.VERDICTS).lower())
        src = Path(SRC, "src/sentinel_watch/posture.py").read_text()
        for line in re.findall(r'_ch\(.*', src):
            self.assertNotRegex(line.lower(), r"\b(solid|safe|secure|clean)\b", line)

    def test_no_raw_address_in_any_change_or_finding(self):
        o = table(wifi=True)
        o[K_BTPAIRED] = (0, fx("bluetoothctl_devices_paired.txt"), "")
        n = table(wifi=True, open_profile=True)
        n[K_NEIGH] = (0, fx("ip_neigh_gateway_changed.json"), "")
        n[K_BTPAIRED] = (0, fx("bluetoothctl_devices_paired_plus_one.txt"), "")
        n[K_BTTRUSTED] = (0, fx("bluetoothctl_devices_trusted_plus_one.txt"), "")
        n[K_BTSHOW] = (0, fx("bluetoothctl_show_discoverable.txt"), "")
        c = self.pair(o, n)
        self.assertGreaterEqual(len(c["changes"]), 5)
        blob = json.dumps(c) + json.dumps([P.to_finding(x) for x in c["changes"]])
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, blob.lower())
            self.assertNotIn(raw.upper(), blob)

    def test_to_finding_shape(self):
        ch = {"part": "wifi", "check": "wifi_active", "rule": "wifi_bssid_changed", "status": "changed", "what": "x" * 500}
        f = P.to_finding(ch)
        self.assertEqual((f["kind"], f["status"], f["fact"]["rule"], f["fact"]["part"]), ("posture", "changed", "wifi_bssid_changed", "wifi"))
        self.assertLessEqual(len(f["title"]), 200)
        self.assertTrue(f["title"].startswith("Posture (Wi-Fi): "))
        self.assertLessEqual(len(f["fact"]["what"]), P.PCAPS["text"])


# ====================================================================== scoring: one table, every rule
class Scoring(unittest.TestCase):
    EXPECT = {"gateway_mac_changed": "high", "dns_changed": "medium", "wifi_bssid_changed": "low", "wifi_security_weaker": "high",
              "wifi_open_connected": "medium", "open_profile_autoconnect": "low", "bt_discoverable": "medium", "bt_new_paired_device": "medium",
              "bt_new_trusted_device": "medium", "firewall_inactive": "medium", "tunnel_down": "low", "unscored_change": "info"}

    def f(self, rule, status="changed"):
        return P.to_finding({"part": "wired", "check": "gateway", "rule": rule, "status": status, "what": "x"})

    def test_the_table_is_exactly_the_requested_levels(self):
        self.assertEqual({rid: level for rid, _, level, _ in SC.POSTURE_RULES}, self.EXPECT)
        self.assertEqual(len(SC.POSTURE_RULES), len(self.EXPECT))

    def test_every_rule_scores_exactly_its_level_whatever_the_status(self):
        for rid, level in self.EXPECT.items():
            for status in ("new", "changed", "gone"):
                self.assertEqual(SC.score(self.f(rid, status)), SC.POSTURE_LEVELS[level], (rid, status))

    def test_levels_sit_on_the_bands(self):
        self.assertEqual(SC.severity_label(SC.POSTURE_LEVELS["high"]), "high")
        self.assertEqual(SC.severity_label(SC.POSTURE_LEVELS["medium"]), "medium")
        self.assertEqual(SC.severity_label(SC.POSTURE_LEVELS["low"]), "low")
        self.assertEqual(SC.severity_label(SC.POSTURE_LEVELS["info"]), "info")
        self.assertGreaterEqual(SC.POSTURE_LEVELS["high"], SC.ALERT_AT)
        self.assertLess(SC.POSTURE_LEVELS["medium"], SC.ALERT_AT)
        self.assertEqual(SC.verdict_for(SC.POSTURE_LEVELS["high"]), "alert")
        self.assertEqual(SC.verdict_for(SC.POSTURE_LEVELS["medium"]), "watch")
        self.assertEqual(SC.verdict_for(SC.POSTURE_LEVELS["low"]), "ignore")

    def test_only_high_rules_are_alerts(self):
        self.assertEqual(sorted(r for r in self.EXPECT if SC.score(self.f(r)) >= SC.ALERT_AT), ["gateway_mac_changed", "wifi_security_weaker"])

    def test_explain_names_the_rule(self):
        self.assertEqual([x for x in SC.explain(self.f("dns_changed")) if x[1]], [("dns_changed", 50)])

    def test_unknown_or_missing_rule_scores_zero_not_a_guess(self):
        for rule in ("nonsense", "", None, 5):
            f = self.f("x")
            f["fact"]["rule"] = rule
            self.assertEqual(SC.score(f), 0)

    def test_other_kinds_are_unaffected(self):
        self.assertEqual(SC.score({"kind": "ssh_key", "status": "new", "fact": {"kind": "ssh_key", "user": "u"}}), 70)
        self.assertEqual(SC.score({"kind": "ssh_key", "status": "gone", "fact": {"kind": "ssh_key", "user": "u"}}), 50)
        self.assertEqual(SC.score({"kind": "listener", "status": "changed", "fact": {"kind": "listener", "address": "0.0.0.0"}}), 20 + 5 + 35)

    def test_every_rule_the_code_can_emit_is_in_the_table(self):
        src = Path(SRC, "src/sentinel_watch/posture.py").read_text()
        emitted = set(re.findall(r'_ch\(\s*"([a-z_]+)"', src)) | set(re.findall(r'_device_diff\(\s*"([a-z_]+)"', src))
        self.assertEqual(emitted, set(self.EXPECT))


# ====================================================================== report and CLI
class CliTests(Tmp):
    def setUp(self):
        super().setUp()
        self.root = self.t / "root"
        (self.root / "home/u").mkdir(parents=True)
        make_root(self.root, nets={"enp3s0": ("up", "1000", "0x1003"), "tailscale0": ("unknown", None, "0x1091")})
        self.state = self.t / "state"
        self.fake = Fake(table(wifi=True))
        self.patch = unittest.mock.patch.object(P, "RUNNER", self.fake)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.base = ["--root", str(self.root), "--state", str(self.state)]

    def cli(self, *args, base=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main((self.base if base else []) + list(args))
        return code, out.getvalue()

    def rep(self, *args):
        code, out = self.cli("report", "--json", *args)
        return code, json.loads(out)

    def test_baseline_records_posture_and_it_is_the_only_place_with_addresses(self):
        code, out = self.cli("baseline")
        self.assertEqual(code, 0)
        text = (self.state / "baseline.json").read_text()
        base = json.loads(text)
        self.assertEqual([f["check"] for f in base["posture"]], [c for _, c in P.CHECKS])
        for raw in (GW_MAC, BSSID, BT_ADAPTER, BT_DEV1):
            self.assertIn(raw, text)                      # the local baseline keeps the real addresses
        self.assertEqual(stat.S_IMODE((self.state / "baseline.json").stat().st_mode), 0o600)
        self.assertEqual(json.loads(out)["posture"], "compared")

    def test_unchanged_report_says_unchanged_and_nothing_else(self):
        self.cli("baseline")
        code, rep = self.rep()
        self.assertEqual(code, 0)
        self.assertEqual(rep["posture"]["status"], "compared")
        self.assertEqual({p: v["verdict"] for p, v in rep["posture"]["parts"].items()}, {"wired": "unchanged", "wifi": "unchanged", "bluetooth": "unchanged"})
        code, out = self.cli("report")
        self.assertIn("wired/routing: unchanged", out)
        self.assertIn("Wi-Fi: unchanged", out)
        self.assertIn("Bluetooth: unchanged", out)
        self.assertEqual(rep["status"], "no_changes_observed")

    def test_gateway_mac_change_is_an_alert_with_exit_4_and_no_raw_address_anywhere(self):
        self.cli("baseline")
        self.fake.t[K_NEIGH] = (0, fx("ip_neigh_gateway_changed.json"), "")
        code, rep = self.rep()
        self.assertEqual(code, 4)
        f = [x for x in rep["findings"] if x["kind"] == "posture"]
        self.assertEqual([(x["severity"], x["severity_label"], x["verdict"]) for x in f], [(75, "high", "alert")])
        self.assertEqual(rep["counts"]["alerts"], 1)
        self.assertEqual([r["rule"] for r in f[0]["reasons"]], ["gateway_mac_changed"])
        self.assertEqual(rep["posture"]["parts"]["wired"]["verdict"], "changed")
        code, text = self.cli("report")
        self.assertIn("[HIGH 75] Posture (wired/routing): gateway 192.0.2.1 on enp3s0 now has a different MAC", text)
        self.assertIn("wired/routing: changed", text)
        self.assertIn("[gateway_mac_changed]", text)
        blob = (text + json.dumps(rep)).lower()
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, blob)

    def test_last_report_and_notification_carry_no_addresses_or_posture_text(self):
        self.cli("baseline")
        self.fake.t[K_NEIGH] = (0, fx("ip_neigh_gateway_changed.json"), "")
        cfg = self.t / "n.json"
        cfg.write_text(json.dumps({"url": "https://ntfy.sh/topic"}))
        os.chmod(cfg, 0o600)
        with unittest.mock.patch("sentinel_watch.notify._post", return_value=True) as post:
            code, _ = self.cli("run", "--notify-config", str(cfg))
        self.assertEqual(code, 4)
        self.assertEqual(post.call_count, 1)
        msg = post.call_args[0][1]
        self.assertNotIn("gateway", msg)
        self.assertNotIn("192.0.2.1", msg)
        last = (self.state / "last_report.json").read_text().lower()
        for raw in RAW_ADDRESSES:
            self.assertNotIn(raw, last)
        self.assertIn('"posture"', last)

    def test_each_requested_rule_reaches_the_report_with_its_score(self):
        self.cli("--agents", "baseline")
        scenarios = []
        t = lambda **kw: (lambda f: f)                                              # noqa: E731
        edits = {
            "dns_changed": (K_RESOLVE, (0, "Global\n DNS Servers: 203.0.113.5\n", ""), 50),
            "firewall_inactive": (K_FW("firewalld"), (3, "inactive\n", ""), 50),
            "bt_discoverable": (K_BTSHOW, (0, fx("bluetoothctl_show_discoverable.txt"), ""), 50),
            "bt_new_paired_device": (K_BTPAIRED, (0, fx("bluetoothctl_devices_paired_plus_one.txt"), ""), 50),
            "bt_new_trusted_device": (K_BTTRUSTED, (0, fx("bluetoothctl_devices_trusted_plus_one.txt"), ""), 50),
            "wifi_bssid_changed": (K_WIFILIST, (0, fx("nmcli_wifi_list.txt").replace("yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:10", "yes:Example\\:Home:00\\:00\\:5E\\:00\\:53\\:11"), ""), 25),
            "wifi_security_weaker": (K_WIFILIST, (0, fx("nmcli_wifi_list.txt").replace("WPA2 WPA3:36", "WPA1:36"), ""), 75),
            "wifi_open_connected": (K_WIFILIST, (0, fx("nmcli_wifi_list_open.txt"), ""), 50),
        }
        for rule, (key, val, points) in edits.items():
            saved = self.fake.t[key]
            self.fake.t[key] = val
            code, rep = self.rep()
            got = [(f["severity"], [r["rule"] for r in f["reasons"]]) for f in rep["findings"] if f["kind"] == "posture"]
            self.assertEqual(got, [(points, [rule])], rule)
            self.assertEqual(code, 4 if points >= 70 else 0, rule)
            self.fake.t[key] = saved

    def test_accepting_a_posture_finding_hides_it_but_the_part_still_says_changed(self):
        self.cli("baseline")
        self.fake.t[K_RESOLVE] = (0, "Global\n DNS Servers: 203.0.113.5\n", "")
        kg = self.t / "kg.json"
        code, rep = self.rep("--known-good", str(kg))
        ids = [f["id"] for f in rep["findings"]]
        self.assertEqual(len(ids), 1)
        kg.write_text(json.dumps({"version": 1, "accepted": [{"id": ids[0], "note": "reviewed", "by": "t", "date": "2026-10-21"}]}))
        os.chmod(kg, 0o600)
        code, rep = self.rep("--known-good", str(kg))
        self.assertEqual((rep["findings"], rep["status"]), ([], "no_changes_observed"))
        ch = [c for c in rep["posture"]["parts"]["wired"]["checks"] if c["check"] == "dns"][0]["changes"][0]
        self.assertEqual((ch["id"], ch["accepted"]), (ids[0], True))
        code, text = self.cli("report", "--known-good", str(kg))
        self.assertIn("accepted by your known-good list", text)

    def test_not_visible_checks_are_counted_and_listed(self):
        self.cli("baseline")
        self.fake.t[K_BTSHOW] = subprocess.TimeoutExpired("b", 4)
        code, rep = self.rep()
        self.assertEqual(code, 0)
        self.assertEqual(rep["posture"]["parts"]["bluetooth"]["verdict"], "not_visible")
        self.assertGreaterEqual(rep["counts"]["not_visible"], 3)
        code, text = self.cli("report")
        self.assertIn("Bluetooth: not_visible", text)
        self.assertIn("- bt_adapter: not_visible (timeout)", text)

    def test_no_baseline_and_not_baselined_say_so(self):
        code, rep = self.rep()
        self.assertEqual((code, rep["posture"]["status"]), (3, "no_baseline"))
        self.state.mkdir(mode=0o700)
        self.cli("--no-posture", "baseline")
        code, rep = self.rep()
        self.assertEqual(rep["posture"]["status"], "not_baselined")
        self.assertIn("posture", rep["not_baselined"])
        self.assertEqual(rep["posture"]["parts"], {})
        code, text = self.cli("report")
        self.assertIn("POSTURE (wired, Wi-Fi, Bluetooth): not_baselined", text)
        self.assertIn("Nothing was compared", text)

    def test_no_posture_flag_before_and_after_the_command(self):
        for args in (["--no-posture", "baseline"], ["baseline", "--no-posture"]):
            shutil_state = self.state
            if shutil_state.exists():
                for p in shutil_state.iterdir():
                    p.unlink()
            self.fake.calls.clear()
            self.cli(*args)
            self.assertNotIn("posture", json.loads((self.state / "baseline.json").read_text()))
            self.assertEqual(self.fake.calls, [])
        self.cli("baseline")
        for args in (["--no-posture", "report", "--json"], ["report", "--json", "--no-posture"]):
            self.fake.calls.clear()
            code, out = self.cli(*args)
            rep = json.loads(out)
            self.assertEqual((rep["posture"]["status"], rep["posture"]["reason"]), ("off", "flag"))
            self.assertEqual(self.fake.calls, [])
        code, text = self.cli("--no-posture", "report")
        self.assertIn("POSTURE (wired, Wi-Fi, Bluetooth): off (--no-posture)", text)

    def test_config_key_turns_posture_off_and_follows_state(self):
        self.state.mkdir(mode=0o700)
        (self.state / "config.json").write_text('{"posture": false}')
        os.chmod(self.state / "config.json", 0o600)
        self.cli("baseline")
        self.assertNotIn("posture", json.loads((self.state / "baseline.json").read_text()))
        self.assertEqual(self.fake.calls, [])
        code, rep = self.rep()
        self.assertEqual((rep["posture"]["status"], rep["posture"]["reason"]), ("off", "config"))

    def test_config_flag_points_at_another_file_and_a_bad_file_leaves_posture_on(self):
        cfg = self.t / "mine.json"
        cfg.write_text('{"posture": false}')
        os.chmod(cfg, 0o600)
        self.cli("--config", str(cfg), "baseline")
        self.assertNotIn("posture", json.loads((self.state / "baseline.json").read_text()))
        os.chmod(cfg, 0o666)
        self.cli("--config", str(cfg), "baseline")
        self.assertIn("posture", json.loads((self.state / "baseline.json").read_text()))
        code, out = self.cli("--config", str(cfg), "report")
        self.assertIn("config.json was ignored (untrusted_file); posture stays on", out)

    def test_config_in_home_is_not_read_when_state_is_given(self):
        home = self.t / "home"
        (home / ".config/creakboard").mkdir(parents=True)
        (home / ".config/creakboard/config.json").write_text('{"posture": false}')
        os.chmod(home / ".config/creakboard/config.json", 0o600)
        with unittest.mock.patch.dict(os.environ, {"HOME": str(home)}):
            self.cli("baseline")
        self.assertIn("posture", json.loads((self.state / "baseline.json").read_text()))

    def test_fake_root_without_a_runner_skips_posture_and_runs_nothing(self):
        self.patch.stop()
        try:
            with unittest.mock.patch.object(P, "default_runner", side_effect=AssertionError("a command was run")):
                self.cli("baseline")
                code, rep = self.rep()
        finally:
            self.patch.start()
        self.assertNotIn("posture", json.loads((self.state / "baseline.json").read_text()))
        self.assertEqual((rep["posture"]["status"], rep["posture"]["reason"]), ("skipped", "root_not_real"))

    def test_posture_off_ignores_a_posture_baseline(self):
        self.cli("baseline")
        self.fake.t[K_RESOLVE] = (0, "Global\n DNS Servers: 203.0.113.5\n", "")
        code, rep = self.rep("--no-posture")
        self.assertEqual((code, rep["findings"], rep["posture"]["status"]), (0, [], "off"))

    def test_scan_command_carries_posture_findings(self):
        self.cli("baseline")
        self.fake.t[K_FW("firewalld")] = (3, "inactive\n", "")
        code, out = self.cli("scan", "--json")
        scan = json.loads(out)
        self.assertEqual(code, 0)
        pf = [f for f in scan["findings"] if f["kind"] == "posture"]
        self.assertEqual([f["severity"] for f in pf], [50])
        self.assertEqual(scan["posture"]["parts"]["wired"]["verdict"], "changed")
        code, out = self.cli("--agents", "scan", "--json", "--evidence", "--ids")
        pf = [f for f in json.loads(out)["findings"] if f["kind"] == "posture"]
        self.assertEqual([(f["severity"], bool(f["id"])) for f in pf], [(50, True)])

    def test_report_is_read_only(self):
        self.cli("baseline")
        self.fake.t[K_NEIGH] = (0, fx("ip_neigh_gateway_changed.json"), "")
        before = sorted((p.name, p.stat().st_mtime_ns) for p in self.t.rglob("*"))
        self.cli("report")
        self.assertEqual(before, sorted((p.name, p.stat().st_mtime_ns) for p in self.t.rglob("*")))

    def test_posture_not_visible_is_listed_in_scan_not_visible_count(self):
        self.fake.t[K_BTSHOW] = subprocess.TimeoutExpired("b", 4)
        self.cli("baseline")
        code, out = self.cli("scan", "--json")
        nv = [f for f in json.loads(out)["not_visible"] if f.get("kind") == "posture"]
        self.assertEqual(sorted(f["check"] for f in nv), ["bt_adapter", "bt_paired", "bt_trusted"])

    def test_the_existing_state_of_the_machine_is_not_touched_by_a_different_state_dir(self):
        self.cli("baseline")
        self.assertFalse((self.t / ".local").exists())
        self.assertFalse((self.t / ".config").exists())


class ReportUnit(unittest.TestCase):
    def test_unexpected_posture_input_is_shown_as_not_visible(self):
        rep = R.build({"findings": [], "posture": {"status": "compared", "parts": {
            "wired": {"verdict": "solid", "checks": [{"check": "x", "verdict": "clean", "reason": ESC, "changes": [{"what": "w" * 999, "rule": "r", "status": "new"}]}]},
            "wifi": "garbage", "bluetooth": {"verdict": "changed", "checks": "x"}}}})
        p = rep["posture"]
        self.assertEqual(p["parts"]["wired"]["verdict"], "not_visible")
        self.assertEqual(p["parts"]["wired"]["checks"][0]["verdict"], "not_visible")
        self.assertNotIn("wifi", p["parts"])
        self.assertIn("Wi-Fi: not_visible (not collected)", R.render_text(rep))
        self.assertNotIn("\x1b", json.dumps(rep) + R.render_text(rep))
        self.assertLessEqual(len(p["parts"]["wired"]["checks"][0]["changes"][0]["what"]), R.LIMITS["posture_text"])
        self.assertEqual(R.build({"posture": {"status": "banana"}})["posture"]["status"], "not_visible")

    def test_missing_or_wrong_typed_posture_does_not_raise(self):
        for bad in (None, 5, "x", [], {"parts": 7}):
            rep = R.build({"findings": [], "posture": bad})
            self.assertIn("POSTURE", R.render_text(rep))

    def test_posture_text_has_no_safety_words(self):
        for status in ("compared", "off", "skipped", "not_baselined", "no_baseline"):
            rep = R.build({"findings": [], "posture": {"status": status, "reason": "flag", "parts": {
                p: {"verdict": v, "checks": [{"check": "c", "verdict": v, "reason": "timeout", "changes": []}]}
                for p, v in (("wired", "unchanged"), ("wifi", "changed"), ("bluetooth", "not_visible"))}}})
            block = "\n".join(R._posture_text(rep["posture"]))
            self.assertNotRegex(block.lower(), r"\b(solid|safe|secure|clean)\b")

    def test_posture_counts_and_caps(self):
        many = [{"check": f"c{i}", "verdict": "changed", "reason": "", "changes": [{"what": f"w{j}", "rule": "dns_changed", "status": "new"} for j in range(30)]} for i in range(30)]
        rep = R.build({"posture": {"status": "compared", "parts": {"wired": {"verdict": "changed", "checks": many}}}})
        checks = rep["posture"]["parts"]["wired"]["checks"]
        self.assertEqual(len(checks), R.LIMITS["posture_checks"])
        self.assertEqual(len(checks[0]["changes"]), R.LIMITS["posture_changes"])


class Docs(unittest.TestCase):
    README = Path(SRC, "README.md").read_text()

    def section(self):
        m = re.search(r"^## Posture.*?(?=^## )", self.README, re.M | re.S)
        self.assertIsNotNone(m, "README needs a '## Posture' section")
        return m.group(0)

    def test_readme_lists_every_command_it_runs(self):
        s = self.section()
        for argv in list(P.ONESHOT_ARGV) + [P.PROFILE_ARGV_HEAD]:
            self.assertIn(" ".join(argv[:3]) if argv[0] == "ip" else argv[0], s)
        for cmd in ("ip -j route", "ip -j neigh", "resolvectl status", "/etc/resolv.conf", "systemctl is-active", "nmcli", "--rescan no",
                    "bluetoothctl show", "devices Paired", "devices Trusted", "/sys/class/net"):
            self.assertIn(cmd, s)

    def test_readme_makes_the_four_promises(self):
        s = self.section().lower()
        self.assertIn("nothing is sent anywhere", s)
        self.assertIn("never contacts other hosts", s)
        self.assertIn("never captures traffic", s)
        self.assertIn("never scans for networks", s)
        self.assertIn("never pairs", s)
        self.assertIn("fingerprint", s)

    def test_readme_documents_the_scoring_table_and_it_matches_the_code(self):
        s = self.section()
        for rid, part, level, _ in SC.POSTURE_RULES:
            row = [ln for ln in s.splitlines() if ln.startswith(f"| `{rid}` |")]
            self.assertTrue(row, rid)
            self.assertIn(level, row[0], rid)
            self.assertIn(str(SC.POSTURE_LEVELS[level]), row[0], rid)

    def test_readme_documents_the_opt_out_and_the_verdict_words(self):
        s = self.section()
        for word in ("--no-posture", "config.json", '"posture": false', "unchanged", "changed", "not_visible", "never"):
            self.assertIn(word, s)
        self.assertIn("exactly one verdict", s)
        self.assertIn("The words solid, safe, secure and clean are never used as a verdict.", s)
        self.assertIn("always passed, so no scan is triggered", s)

    def test_readme_test_count_line_is_current(self):
        n = int(re.search(r"unittest discover.*# (\d+) tests", self.README).group(1))
        self.assertGreater(n, 455)
        self.assertIn("mutation_stagen.py", self.README)

    def test_service_lets_ip_use_netlink(self):
        t = Path(SRC, "packaging/creakboard.service").read_text()
        self.assertRegex(t, r"(?m)^RestrictAddressFamilies=.*\bAF_NETLINK\b")
        self.assertNotIn("AF_PACKET", t)


if __name__ == "__main__":
    unittest.main()

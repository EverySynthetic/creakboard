"""Mutation demonstration for connections, neighbours, watch and explanations. Disable ONE rule, refusal or
display guard in a temp copy; tests/test_job4.py must FAIL. A guard the tests do not notice prints NOT DEMONSTRATED
and the run exits non-zero. The copy holds every module, both data tables and the README. An UNMUTATED copy must pass.
Run: python3 -I tests/mutation_job4.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_job4.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "src/sentinel_watch/advisories.json", "src/sentinel_watch/relay_ports.json", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f


M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


CN, NB, EX, SC, SCN, RDM = "connections.py", "neighbors.py", "explain.py", "scoring.py", "scan.py", "README.md"
JS = "src/sentinel_watch/relay_ports.json"

# ------------------------------------------------------------------ one level per rule, in the one table
m("rule_connection_new_program_is_medium", SC,
  '("connection_new_program", "medium", "a program that did not make outbound connections in the baseline now does")',
  '("connection_new_program", "info", "a program that did not make outbound connections in the baseline now does")')
m("rule_connection_new_port_is_low", SC,
  '("connection_new_port", "low", "a known program is using a remote port it did not use in the baseline")',
  '("connection_new_port", "info", "a known program is using a remote port it did not use in the baseline")')
m("rule_connection_risky_exe_is_high", SC,
  '("connection_risky_exe", "high", "an outbound connection from a temporary, download, hidden or world-writable directory, or from a deleted executable")',
  '("connection_risky_exe", "low", "an outbound connection from a temporary, download, hidden or world-writable directory, or from a deleted executable")')
m("rule_connection_relay_port_is_medium", SC,
  '("connection_relay_port", "medium", "an outbound connection on a remote-shell or anonymity-relay port from a program that is not the matching known client")',
  '("connection_relay_port", "low", "an outbound connection on a remote-shell or anonymity-relay port from a program that is not the matching known client")')
m("rule_neighbor_new_mac_is_low", SC,
  '("neighbor_new_mac", "low", "a device MAC was not in the baseline")',
  '("neighbor_new_mac", "info", "a device MAC was not in the baseline")')
m("rule_neighbor_churn_is_info", SC,
  '("neighbor_churn", "info", "the neighbour table is changing enough that the new MACs are churn, not one new device")',
  '("neighbor_churn", "low", "the neighbour table is changing enough that the new MACs are churn, not one new device")')
m("rule_neighbor_ip_mac_changed_is_medium", SC,
  '("neighbor_ip_mac_changed", "medium", "the same IP now answers with a different MAC; a gateway change stays with the posture rule")',
  '("neighbor_ip_mac_changed", "low", "the same IP now answers with a different MAC; a gateway change stays with the posture rule")')

# ------------------------------------------------------------------ the rule still has to fire
m("connection_new_program_fires", CN,
  'changes.append(_change("connection_new_program", "new", fact, _ports_of(fact)))',
  'changes.append(_change("connection_new_port", "new", fact, _ports_of(fact)))')
m("connection_new_port_fires", CN,
  'changes.append(_change("connection_new_port", "changed", fact, added))',
  'changes.append(_change("connection_new_program", "changed", fact, added))')
m("connection_risky_exe_fires_for_a_new_program", CN,
  'changes.append(_change("connection_risky_exe", "new", fact, _ports_of(fact)))',
  'changes.append(_change("connection_new_port", "new", fact, _ports_of(fact)))')
m("connection_risky_exe_fires_when_a_known_program_becomes_risky", CN,
  'changes.append(_change("connection_risky_exe", "changed", fact, _ports_of(fact)))',
  'changes.append(_change("connection_new_port", "changed", fact, _ports_of(fact)))')
m("connection_relay_port_fires", CN,
  'return {p for p in ports if p in table and client not in table[p]["clients"]}',
  "return set()")
m("relay_skips_the_known_client", CN,
  'client not in table[p]["clients"]',
  "True")
m("neighbor_new_mac_fires", NB,
  '"rule": "neighbor_new_mac", "status": "new", "dev": row.get("dev"), "ip": row.get("ip"),',
  '"rule": "neighbor_churn", "status": "new", "dev": row.get("dev"), "ip": row.get("ip"),')
m("neighbor_churn_is_one_finding", NB,
  "if len(fresh) >= CHURN_MIN and len(fresh) * 2 > max(1, len(new_macs)):",
  "if False and len(fresh) >= CHURN_MIN and len(fresh) * 2 > max(1, len(new_macs)):")
m("neighbor_ip_mac_changed_fires", NB,
  '"rule": "neighbor_ip_mac_changed", "status": "changed", "dev": f.get("dev"), "ip": f.get("ip"),',
  '"rule": "neighbor_new_mac", "status": "changed", "dev": f.get("dev"), "ip": f.get("ip"),')
m("gateway_is_not_counted_again", NB,
  'if f.get("ip") in skip:\n                continue',
  "if False:\n                continue")
m("churn_says_it_is_not_one_device", NB,
  "this is not a single new device",
  "this is one new device")

# ------------------------------------------------------------------ socket tables and programs
m("loopback_is_not_outbound", CN,
  "if ip.is_loopback or ip.is_unspecified or ip.is_multicast:",
  "if ip.is_unspecified or ip.is_multicast:")
m("unreadable_socket_table_blocks_the_diff", CN,
  'if src == "proc" or src.startswith("proc/net/"):',
  'if src == "proc":')
m("a_baseline_that_is_not_a_list_is_not_all_new", CN,
  "if rows is None:\n        return False",
  "if False and rows is None:\n        return False")
m("unreadable_processes_are_counted", CN,
  'facts.append(_nv("proc/pids", "unreadable_processes", count=unseen))',
  "facts.append(_nv(\"proc/pids\", \"unreadable\", count=unseen))")
m("deleted_executable_is_marked", CN,
  "deleted = bool(flagged or on_disk is False)",
  "deleted = False")
m("tmp_directory_is_risky", CN,
  'if _TMP.match(path):\n        why.append("tmp")',
  "if False:\n        why.append(\"tmp\")")
m("download_directory_is_risky", CN,
  'if any(p in _DOWNLOAD for p in parts):\n        why.append("download")',
  "if False:\n        why.append(\"download\")")
m("hidden_directory_is_risky", CN,
  'if any(p.startswith(".") and p not in (".", "..") for p in parts):\n        why.append("hidden")',
  "if False:\n        why.append(\"hidden\")")
m("world_writable_directory_is_risky", CN,
  "if stat.S_IMODE(st.st_mode) & 0o002:\n            return True",
  "if stat.S_IMODE(st.st_mode) & 0:\n            return True")
m("missing_connections_key_is_not_baselined", SCN,
  'if old_conn is None:\n            extra.setdefault("not_baselined", []).append("connections")',
  'if False:\n            extra.setdefault("not_baselined", []).append("connections")')
m("ssh_why_comes_from_the_port_table", JS,
  '"port": 22, "why": "SSH remote shell"',
  '"port": 22, "why": "shell"')
m("tor_why_comes_from_the_port_table", JS,
  '"port": 9050, "why": "Tor SOCKS proxy"',
  '"port": 9050, "why": "proxy"')

# ------------------------------------------------------------------ neighbours stay on this machine
m("fingerprint_matches_posture", NB,
  'return hashlib.sha256(str(addr).strip().lower().encode("utf-8", "replace")).hexdigest()[:8]',
  "return str(addr).strip().lower()")
m("finding_has_no_vendor", NB,
  '{"kind": "neighbor", "rule": rule, "dev": clean(dev, 16), "ip": clean(ip, 64), "fingerprint": clean(fp, 8)}',
  '{"kind": "neighbor", "rule": rule, "dev": clean(dev, 16), "ip": clean(ip, 64), "fingerprint": clean(fp, 8), "vendor": "oui"}')
m("fake_root_does_not_run_ip", NB,
  "if runner is None and RUNNER is None and not _real_root(root):",
  "if False and not _real_root(root):")
m("neighbour_command_stays_on_the_allow_list", NB,
  'NEIGH_ARGV = ("ip", "-j", "neigh", "show")',
  'NEIGH_ARGV = ("ip", "neigh")')
m("a_missing_mac_is_not_a_new_device", NB,
  'return {f["mac"] for f in rows if f.get("mac")}',
  'return {f.get("mac") or "" for f in rows}')

# ------------------------------------------------------------------ explanations are display-only
m("non_loopback_url_is_refused", EX,
  "err = loopback_error(url)\n    if err:\n        return None, err",
  "err = loopback_error(url)\n    if False and err:\n        return None, err")
m("loopback_is_the_whole_127_8", EX,
  'loop = ipaddress.ip_network("127.0.0.0/8")',
  'loop = ipaddress.ip_network("127.0.0.1/32")')
m("localhost_is_the_literal_name", EX,
  'if host.lower() == "localhost":\n        return None',
  'if "localhost" in host.lower():\n        return None')
m("forbidden_words_drop_the_explanation", EX,
  "if _forbidden(text):\n        return (\"forbidden\",)",
  "if False and _forbidden(text):\n        return (\"forbidden\",)")
m("timeout_is_20_seconds", EX, "TIMEOUT = 20", "TIMEOUT = 19")
m("explanation_does_not_change_the_score", EX,
  'f["explanation"] = answered[1]',
  'f["explanation"] = answered[1]\n        f["severity"] = 1')
m("explanation_starts_at_medium", EX,
  "or sev < MEDIUM_AT:",
  "or sev < 0:")
m("at_most_ten_explanations", EX, "CAP = 10", "CAP = 100")
m("prompt_carries_the_fixed_instruction", EX,
  '"prompt": INSTRUCTION + "\\nTitle: " + title + "\\nDetail: " + detail,',
  '"prompt": title,')
m("stream_is_false", EX, '"stream": False,', '"stream": True,')
m("temperature_is_zero", EX, '"options": {"temperature": 0},', '"options": {"temperature": 1},')
m("a_missing_model_stops_at_one_note", EX,
  "if status == 404:\n        return (\"missing\",)",
  "if status == 404:\n        return (\"fail\",)")
m("a_redirect_is_not_an_explanation", EX,
  "if status in _REDIRECTS:\n        return (\"fail\",)",
  "if status in _REDIRECTS:\n        return (\"text\", \"followed\")")

# ------------------------------------------------------------------ watch
m("minutes_outside_1_to_120_are_refused", SCN,
  'sys.stderr.write("creakboard: --minutes must be from 1 to 120\\n")',
  'sys.stderr.write("creakboard: --duration must be from 1 to 120\\n")')
m("watch_samples_on_the_interval", CN,
  "sleep(min(INTERVAL, left))",
  "sleep(INTERVAL + left)")
m("ctrl_c_is_a_partial_report", CN, "partial = True", "partial = False")
m("watch_does_not_write_the_baseline", SCN,
  "# watch never writes the baseline or last_report\n    print(json.dumps(rep) if a.json else report.render_text(rep), end=\"\" if not a.json else \"\\n\")",
  "write({}, state)  # watch never writes the baseline or last_report\n    print(json.dumps(rep) if a.json else report.render_text(rep), end=\"\" if not a.json else \"\\n\")")

# ------------------------------------------------------------------ README
m("readme_looks_at_this_computer", RDM,
  "Creakboard looks at this computer's own records.",
  "Creakboard looks at other computers' records.")
m("readme_only_new_network_access", RDM,
  "The only new network access is the opt-in loopback call that asks a local model to explain a finding.",
  "The program may contact other hosts to explain a finding.")
m("readme_not_a_full_inventory", RDM,
  "It is not a full inventory of the network: it only knows devices this computer has recently talked to or heard from.",
  "It is a full inventory of the network.")
m("readme_leaves_vendor_names_out", RDM,
  "The IEEE OUI database's licence does not clearly allow bundling it",
  "Vendor names come from the IEEE OUI database bundled with this program")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir), "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=60).returncode
    except subprocess.TimeoutExpired:
        return 1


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

"""Mutation demonstration for Creakboard posture (wired, Wi-Fi, Bluetooth): disable ONE guard, rule or not_visible path in a temp
copy; the posture tests (tests/test_stagen.py) must FAIL. A guard whose removal the tests do not notice prints NOT DEMONSTRATED
and the run exits non-zero. The copy holds every module, the packaging files, pyproject.toml and the README, and an UNMUTATED
copy must pass first (so a failure can only come from the mutation).
Run: python3 -I tests/mutation_stagen.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_stagen.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["pyproject.toml", "packaging/creakboard.service", "packaging/creakboard.timer", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


PO, SCR, RP, SCN, CM, RDM, SVC = "posture.py", "scoring.py", "report.py", "scan.py", "common.py", "README.md", "packaging/creakboard.service"

# ------------------------------------------------------------------ running commands: no shell, no sudo, scrubbed, bounded
m("runner_has_no_shell", PO, "shell=False, check=False, creationflags=procs.NO_WINDOW)", "shell=True, check=False, creationflags=procs.NO_WINDOW)")
m("runner_scrubs_environment", PO, "env=dict(CMD_ENV)", "env=None")
m("runner_has_timeout", PO, "timeout=timeout, env=dict(CMD_ENV)", "timeout=None, env=dict(CMD_ENV)")
m("runner_gives_no_stdin", PO, "stdin=subprocess.DEVNULL, capture_output=True", "capture_output=True")
m("runner_output_capped", PO, 'return p.returncode, p.stdout[: PCAPS["out_bytes"]], p.stderr[: PCAPS["out_bytes"]]', "return p.returncode, p.stdout, p.stderr")
m("exec_output_capped", PO, 'return None, rc, str(out)[: PCAPS["out_bytes"]], str(err)[: PCAPS["out_bytes"]]', "return None, rc, str(out), str(err)")
m("exec_missing_command_is_a_word", PO, 'except FileNotFoundError:\n        return "command_missing", None, "", ""', 'except FileNotFoundError:\n        return "exec_error", None, "", ""')
m("exec_timeout_is_a_word", PO, 'except subprocess.TimeoutExpired:\n        return "timeout", None, "", ""', 'except subprocess.TimeoutExpired:\n        return "exec_error", None, "", ""')
m("exec_failure_is_swallowed", PO, "    except Exception:                  # PermissionError, OSError, a broken injected runner: never echo the exception text", "    except ZeroDivisionError:          # x")
m("exec_odd_return_shape_is_an_error", PO, "    if not isinstance(rc, int) or isinstance(rc, bool):", "    if False:")
m("wifi_list_never_rescans", PO, '"device", "wifi", "list",\n                                     "--rescan", "no"], PCAPS["nmcli_timeout"])', '"device", "wifi", "list"], PCAPS["nmcli_timeout"])')
m("profile_read_never_asks_for_secrets", PO, "802-11-wireless-security.key-mgmt,802-11-wireless.ssid,connection.autoconnect", "802-11-wireless-security.psk,802-11-wireless.ssid,connection.autoconnect")
m("profile_read_has_no_show_secrets", PO, '"connection", "show", "uuid")', '"connection", "show", "--show-secrets", "uuid")')
m("gateway_runs_the_listed_command", PO, '_exec(run, ["ip", "-j", "route", "show", "default"])', '_exec(run, ["ip", "-j", "route"])')
m("allowed_list_wifi_rescan_no", PO, '"device", "wifi", "list", "--rescan", "no"),', '"device", "wifi", "list"),')

# ------------------------------------------------------------------ wired: gateway collector and its not_visible paths
m("gateway_command_failure_not_visible", PO, 'if reason or rc != 0:\n        return _nv(part, check, reason or "command_failed")', 'if False:\n        return _nv(part, check, reason or "command_failed")')
m("gateway_bad_json_not_visible", PO, 'rows = json.loads(out) if out.strip() else []\n    except (ValueError, RecursionError):\n        return _nv(part, check, "unparsable_output")', 'rows = json.loads(out) if out.strip() else []\n    except ZeroDivisionError:\n        return _nv(part, check, "unparsable_output")')
m("gateway_non_list_not_visible", PO, 'if not isinstance(rows, list):\n        return _nv(part, check, "unparsable_output")', 'if False:\n        return _nv(part, check, "unparsable_output")')
m("gateway_bad_entry_not_visible", PO, "if gw_ip is None or not isinstance(dev, str) or not IFNAME.match(dev):", "if False:")
m("gateway_routes_capped", PO, 'routes = routes[: PCAPS["routes"]]', "routes = routes")
m("gateway_neigh_failure_flagged", PO, 'if nreason or nrc != 0:\n        nstatus = "neigh_not_visible"', 'if False:\n        nstatus = "neigh_not_visible"')
m("gateway_neigh_bad_json_flagged", PO, 'nrows, nstatus = [], "neigh_not_visible"', "nrows, nstatus = [], None")
m("gateway_no_neighbour_entry_flagged", PO, 'r["mac"], r["mac_status"], r["neigh_state"] = "", "no_neighbour_entry", ""', 'r["mac"], r["mac_status"], r["neigh_state"] = "", "ok", ""')
m("gateway_neighbour_must_match_interface", PO, 'e = neigh.get((r["gateway"], r["dev"]))', 'e = next((v for (a_, b_), v in neigh.items() if a_ == r["gateway"]), None)')
m("gateway_mac_must_be_valid", PO, 'r["mac"], r["mac_status"] = (mac, "ok") if mac else ("", "no_lladdr")', 'r["mac"], r["mac_status"] = (str(e.get("lladdr", "")), "ok")')
m("interface_name_validated", PO, "    if not IFNAME.match(dev):\n        return NV, None", "    if False:\n        return NV, None")
m("operstate_from_a_known_list", PO, "    if state not in OPERSTATES:\n        state = NV", "    if False:\n        state = NV")
m("speed_must_be_sane", PO, "speed = v if 0 < v < 10_000_000 else None", "speed = v")

# ------------------------------------------------------------------ wired: DNS
m("dns_resolvectl_must_succeed", PO, "if reason is None and rc == 0 and out.strip():", "if True:")
m("dns_falls_back_or_says_not_visible", PO, 'st, text = _read_resolv_conf(root)\n    if st != "ok":\n        return _nv(part, check, "no_resolver_source")', 'st, text = _read_resolv_conf(root)\n    if False:\n        return _nv(part, check, "no_resolver_source")')
m("dns_fallback_servers_not_counted", PO, 'collecting = m.group(1).strip() == "DNS Servers"', 'collecting = m.group(1).strip().endswith("DNS Servers")')
m("dns_wrapped_lines_read", PO, "            found += raw.split()", "            pass")
m("dns_symlink_target_must_be_known", PO, "    if target not in RESOLV_LINK_OK:", "    if False:")
m("dns_relative_symlink_resolved", PO, 'target = link if link.startswith("/") else posixpath.normpath(posixpath.join("/etc", link))', "target = link")
m("dns_resolvers_capped", PO, 'return _fact(part, check, source="resolvectl", resolvers=res[: PCAPS["resolvers"]]', 'return _fact(part, check, source="resolvectl", resolvers=res')
m("dns_source_differs_not_compared", PO, 'if _s(o.get("source")) != _s(n.get("source")):\n        return [], ["dns_source_differs"]', 'if False:\n        return [], ["dns_source_differs"]')
m("dns_item_cap_said", PO, 'return [], ["dns_source_differs"]\n    nv = ["item_cap"] if o.get("truncated") or n.get("truncated") else []', 'return [], ["dns_source_differs"]\n    nv = []')
m("dns_same_set_is_unchanged", PO, "    if a == b:\n        return [], nv", "    if False:\n        return [], nv")

# ------------------------------------------------------------------ wired: tunnels
m("tunnel_names_filtered", PO, "if IFNAME.match(n) and n.lower().startswith(TUNNEL_PREFIXES)]", "if IFNAME.match(n)]")
m("tunnel_up_flag_decides_for_unknown", PO, 'return ("up" if int(t2.strip(), 16) & 0x1 else "down"), (oper if oper in OPERSTATES else NV)', 'return "down", (oper if oper in OPERSTATES else NV)')
m("tunnel_operstate_down_wins_over_flag", PO, 'if oper in ("down", "lowerlayerdown", "notpresent"):\n        return "down", oper', 'if False:\n        return "down", oper')
m("tunnel_unknown_state_not_guessed", PO, "    return NV, (oper if oper in OPERSTATES else NV)", '    return "down", (oper if oper in OPERSTATES else NV)')
m("tunnels_unreadable_not_visible", PO, 'return _nv(part, check, "sys_class_net_unreadable" if st == NV else "sys_class_net_absent")', "return _fact(part, check, interfaces=[], truncated=False)")
m("tunnels_capped", PO, 'for n in names[: PCAPS["tunnels"]]:', "for n in names:")
m("tunnel_item_cap_said", PO, 'changes, nv = [], (["item_cap"] if o.get("truncated") or n.get("truncated") else [])\n    a = {_s(x.get("name"))', 'changes, nv = [], []\n    a = {_s(x.get("name"))')
m("tunnel_state_not_visible_said", PO, '            nv.append("tunnel_state_not_visible")\n    for nm in sorted(set(b) - set(a)):', "            pass\n    for nm in sorted(set(b) - set(a)):")
m("tunnel_down_state_detected", PO, 'if a[nm] == "up" and b.get(nm) == "down":', "if False:")
m("tunnel_gone_detected", PO, 'elif a[nm] == "up" and nm not in b:', "elif False:")
m("tunnel_back_up_listed", PO, 'elif a[nm] == "down" and b.get(nm) == "up":', "elif False:")
m("tunnel_new_up_listed", PO, '    for nm in sorted(set(b) - set(a)):\n        if b[nm] == "up":', "    for nm in sorted(set(b) - set(a)):\n        if False:")
m("rule_tunnel_down_changed", PO, '_ch("tunnel_down", "changed",', '_ch("unscored_change", "changed",')
m("rule_tunnel_down_gone", PO, '_ch("tunnel_down", "gone",', '_ch("unscored_change", "gone",')

# ------------------------------------------------------------------ wired: firewall service
m("firewall_command_reason_kept", PO, "        if reason:\n            return _nv(part, check, reason)", "        if False:\n            return _nv(part, check, reason)")
m("firewall_unrecognised_not_visible", PO, '        if word not in FW_STATES:\n            return _nv(part, check, "unrecognised_output")', "        if False:\n            pass")
m("firewall_transient_not_visible", PO, '        if word not in ("active",) + FW_DOWN:\n            return _nv(part, check, "transient_state")', "        if False:\n            pass")
m("firewall_down_states", PO, 'FW_DOWN = ("inactive", "failed", "deactivating")', 'FW_DOWN = ("inactive",)')
m("rule_firewall_inactive", PO, '_ch("firewall_inactive", "changed",', '_ch("unscored_change", "changed",')
m("firewall_rule_needs_it_to_have_been_active", PO, 'if a == "active" and b in FW_DOWN:', "if b in FW_DOWN:")
m("firewall_rule_fires", PO, 'if a == "active" and b in FW_DOWN:', "if False:")

# ------------------------------------------------------------------ wired: gateway comparison
m("rule_gateway_mac_changed", PO, '_ch("gateway_mac_changed", "changed",', '_ch("unscored_change", "changed",')
m("gateway_mac_compared", PO, "                if ma != mb:", "                if False:")
m("gateway_mac_shown_as_fingerprint", PO, "(id {fingerprint(ma)} -> {fingerprint(mb)})", "({ma} -> {mb})")
m("gateway_mac_unavailable_not_visible", PO, '            else:\n                nv.append("gateway_mac_unavailable")', "            else:\n                pass")
m("gateway_moved_interface_is_not_a_mac_change", PO, '& {k[0] for k in removed} - {""}):', "& set()):")
m("gateway_operstate_not_visible_said", PO, '            nv.append("operstate_not_visible")', "            pass")
m("gateway_operstate_change_listed", PO, "        elif oa != ob:", "        elif False:")
m("gateway_new_route_listed", PO, "    for gw, dev in sorted(added):", "    for gw, dev in []:")
m("gateway_gone_route_listed", PO, "    for gw, dev in sorted(removed):", "    for gw, dev in []:")
m("gateway_item_cap_said", PO, 'if o.get("truncated") or n.get("truncated"):\n        nv.append("item_cap")', 'if False:\n        nv.append("item_cap")')

# ------------------------------------------------------------------ Wi-Fi: collection
m("wifi_reason_words_kept", PO, "    if reason:\n        return reason\n", "    if False:\n        return reason\n")
m("wifi_nm_not_running_word", PO, 'return "nm_not_running" if rc == 8 else "command_failed"', 'return "command_failed"')
m("wifi_device_status_failure_not_visible", PO, '"device", "status"], PCAPS["nmcli_timeout"])\n    if reason or rc != 0:', '"device", "status"], PCAPS["nmcli_timeout"])\n    if False:')
m("wifi_list_failure_not_visible", PO, '"--rescan", "no"], PCAPS["nmcli_timeout"])\n    if reason or rc != 0:', '"--rescan", "no"], PCAPS["nmcli_timeout"])\n    if False:')
m("wifi_no_device_is_a_fact", PO, '    if not devs:\n        return _fact(part, check, state="no_wifi_device")', "    if False:\n        pass")
m("wifi_unmanaged_not_visible", PO, '        if all(d == "unmanaged" for d in devs):', "        if False:")
m("wifi_transient_not_visible", PO, '        if any(d.startswith(("connecting", "deactivating")) for d in devs):', "        if False:")
m("wifi_connected_prefix", PO, 'connected = [d for d in devs if d.startswith("connected")]', 'connected = [d for d in devs if d == "connected"]')
m("wifi_only_the_active_row", PO, 'if len(f) < 7 or f[0] != "yes":', "if len(f) < 7:")
m("wifi_bssid_must_be_valid", PO, '        if bssid is None:\n            return _nv(part, check, "unparsable_output")', "        if False:\n            pass")
m("wifi_ap_not_listed_not_visible", PO, 'return _nv(part, check, "active_ap_not_listed")', 'return _fact(part, check, state="not_connected")')
m("wifi_weakest_protocol_decides", PO, "return None if any(r is None for r in ranks) else min(ranks)", "return None if any(r is None for r in ranks) else max(ranks)")
m("wifi_unknown_security_is_not_open", PO, "return None if any(r is None for r in ranks) else min(ranks)", "return min(r or 0 for r in ranks)")
m("wifi_8021x_is_not_a_rank", PO, 'toks = [t for t in str(text).split() if t != "802.1X"]', "toks = [t for t in str(text).split()]")
m("wifi_6ghz_band", PO, "    if 5925 <= freq_mhz <= 7125:", "    if False:")
m("profiles_open_means_no_security_setting", PO, 'entry["open"] = km in ("", "--")', 'entry["open"] = False')
m("profiles_read_must_be_proven", PO, '                if "connection.autoconnect" in kv:', "                if True:")
m("profiles_timeout_stops_further_reads", PO, '            if r2 in ("timeout", "command_missing"):\n                stop = r2', '            if False:\n                stop = r2')
m("profiles_uuid_validated", PO, '            if not UUID.match(f[1].strip()):\n                return _nv(part, check, "unparsable_output")', "            if False:\n                pass")
m("profiles_capped", PO, 'for pname, uuid, auto in rows[: PCAPS["profiles"]]:', "for pname, uuid, auto in rows:")
m("profiles_autoconnect_read", PO, 'rows.append((name(f[0]), f[1].strip().lower(), f[3].strip().lower() == "yes"))', "rows.append((name(f[0]), f[1].strip().lower(), True))")
m("profiles_list_failure_not_visible", PO, '"connection", "show"], PCAPS["nmcli_timeout"])\n    if reason or rc != 0:', '"connection", "show"], PCAPS["nmcli_timeout"])\n    if False:')

# ------------------------------------------------------------------ Wi-Fi: comparison and rules
m("rule_wifi_bssid_changed", PO, '_ch("wifi_bssid_changed", "changed",', '_ch("unscored_change", "changed",')
m("wifi_bssid_compared", PO, '    if _s(o.get("bssid")) != bssid:', "    if False:")
m("wifi_bssid_shown_as_fingerprint", PO, "(id {fingerprint(_s(o.get('bssid')))} -> {fingerprint(bssid)},", "({_s(o.get('bssid'))} -> {bssid},")
m("rule_wifi_security_weaker", PO, '_ch("wifi_security_weaker", "changed",', '_ch("unscored_change", "changed",')
m("wifi_weaker_needs_a_lower_rank", PO, "if ro is not None and rn is not None and rn < ro:", "if ro is not None and rn is not None and rn <= ro:")
m("wifi_weaker_compared", PO, "if ro is not None and rn is not None and rn < ro:", "if False:")
m("wifi_security_text_change_listed", PO, '    elif _s(o.get("security")) != sec:', "    elif False:")
m("rule_wifi_open_connected_new", PO, '_ch("wifi_open_connected", "new",', '_ch("unscored_change", "new",')
m("rule_wifi_open_connected_changed", PO, '_ch("wifi_open_connected", "changed",', '_ch("unscored_change", "changed",')
m("wifi_open_on_a_different_network", PO, '        if _open_wifi(rn):\n            return [_ch("wifi_open_connected", "changed",', '        if False:\n            return [_ch("wifi_open_connected", "changed",')
m("wifi_open_when_baseline_was_not_connected", PO, '        if _open_wifi(rn):\n            return [_ch("wifi_open_connected", "new",', '        if False:\n            return [_ch("wifi_open_connected", "new",')
m("wifi_open_means_rank_zero", PO, "def _open_wifi(rank):\n    return rank == 0", "def _open_wifi(rank):\n    return rank is not None and rank <= 1")
m("wifi_disconnect_listed", PO, '        if so == "connected":\n            return [_ch("unscored_change", "changed", f"Wi-Fi: no longer connected', '        if False:\n            return [_ch("unscored_change", "changed", f"Wi-Fi: no longer connected')
m("rule_open_profile_autoconnect", PO, '_ch("open_profile_autoconnect", "new" if old is None else "changed",', '_ch("unscored_change", "new" if old is None else "changed",')
m("open_profile_already_in_baseline_is_not_new", PO, "if _open_auto(pn) and not (old is not None and _open_auto(old)):", "if _open_auto(pn):")
m("open_profile_needs_autoconnect", PO, '    return p.get("open") is True and p.get("autoconnect") is True', '    return p.get("open") is True')
m("profile_added_listed", PO, "        elif old is None:", "        elif False:")
m("profile_removed_listed", PO, "    for u in sorted(set(a) - set(b)):", "    for u in []:")
m("profile_security_not_visible_said", PO, '            nv.append("profile_security_not_visible")', "            pass")
m("profile_unreadable_security_is_not_a_change", PO, '(\n                old.get("open") is not None and pn.get("open") is not None and _s(old.get("key_mgmt")) != _s(pn.get("key_mgmt"))):', "(\n                _s(old.get(\"key_mgmt\")) != _s(pn.get(\"key_mgmt\"))):")
m("profile_item_cap_said", PO, 'changes, nv = [], (["item_cap"] if o.get("truncated") or n.get("truncated") else [])\n    a = {_s(p.get("uuid"))', 'changes, nv = [], []\n    a = {_s(p.get("uuid"))')

# ------------------------------------------------------------------ Bluetooth
m("bt_first_failure_skips_the_rest", PO, "    if reason:                                     # one failure", "    if False:                                      # one failure")
m("bt_nonzero_exit_is_a_failure", PO, '    if reason is None and rc != 0 and "No default controller available" not in out + err:\n        reason = "command_failed"', '    if False:\n        reason = "command_failed"')
m("bt_unrecognised_output_not_visible", PO, '    if status == "bad":', "    if False:")
m("bt_no_adapter_is_a_fact", PO, '    if status == "no_adapter":', "    if False:")
m("bt_controller_line_required", PO, '    if first is None:\n        return "bad", None', "    if False:\n        return \"bad\", None")
m("bt_adapter_address_validated", PO, "    if len(head) < 2 or not _BT_ADDR.match(head[1]):", "    if False:")
m("bt_flag_unknown_is_none", PO, 'return True if v == "yes" else False if v == "no" else None', 'return v == "yes"')
m("bt_version_gates_the_filter", PO, "        if version is not None and version >= (5, 65):", "        if True:")
m("bt_old_bluez_uses_paired_devices", PO, "            argv = legacy                          # bluez older", "            argv = [\"bluetoothctl\", \"devices\", filt]  # bluez older")
m("bt_unknown_version_not_guessed", PO, 'facts.append(_nv(part, check, "bluez_version_unknown" if version is None else "bluez_too_old"))', 'facts.append(_nv(part, check, "bluez_too_old"))')
m("bt_device_command_failure", PO, '        if r is None and c != 0:\n            r = "command_failed"', '        if False:\n            r = "command_failed"')
m("bt_only_device_lines_count", PO, 'if len(parts) >= 2 and parts[0] == "Device" and _BT_ADDR.match(parts[1]):', "if len(parts) >= 2:")
m("bt_devices_capped", PO, 'devices=items[: PCAPS["devices"]]', "devices=items")
m("bt_adapter_presence_change_listed", PO, '        if po != pn:\n            return [_ch("unscored_change", "changed", "Bluetooth adapter " +', '        if False:\n            return [_ch("unscored_change", "changed", "Bluetooth adapter " +')
m("bt_other_adapter_listed", PO, '    if _s(o.get("address")) != _s(n.get("address")):', "    if False:")
m("rule_bt_discoverable", PO, '_ch("bt_discoverable", "changed",', '_ch("unscored_change", "changed",')
m("bt_discoverable_only_when_it_became_so", PO, 'elif flag == "discoverable" and b and not a:', 'elif flag == "discoverable" and b:')
m("bt_flag_not_visible_said", PO, '            nv.append(f"{flag}_not_visible")', "            pass")
m("bt_flag_changes_listed", PO, "        elif a != b:\n            changes.append(_ch(\"unscored_change\", \"changed\", f\"Bluetooth adapter {flag}", "        elif False:\n            changes.append(_ch(\"unscored_change\", \"changed\", f\"Bluetooth adapter {flag}")
m("rule_bt_new_paired_device", PO, '_device_diff("bt_new_paired_device", "paired")', '_device_diff("unscored_change", "paired")')
m("rule_bt_new_trusted_device", PO, '_device_diff("bt_new_trusted_device", "trusted")', '_device_diff("unscored_change", "trusted")')
m("bt_adapter_presence_change_not_compared", PO, '            if o.get("adapter_present") != n.get("adapter_present"):\n                return [], ["adapter_presence_changed"]', '            if False:\n                return [], ["adapter_presence_changed"]')
m("bt_removed_device_listed", PO, "        for ad in sorted(set(a) - set(b)):", "        for ad in []:")
m("bt_renamed_device_listed", PO, "            if a[ad] != b[ad]:", "            if False:")
m("bt_device_item_cap_said", PO, '            return [], []\n        nv = ["item_cap"] if o.get("truncated") or n.get("truncated") else []', "            return [], []\n        nv = []")
m("bt_address_shown_as_fingerprint", PO, "(id {fingerprint(ad)})\"))\n        for ad in sorted(set(a) - set(b)):", "({ad})\"))\n        for ad in sorted(set(a) - set(b)):")

# ------------------------------------------------------------------ the owner's opt-out
m("config_must_be_regular_file", PO, "if not stat.S_ISREG(st.st_mode) or ", "if ")
m("config_must_be_ours", PO, "st.st_uid != os.geteuid() or ", "")
m("config_not_group_or_world_accessible", PO, "st.st_mode & 0o077 or ", "")
m("config_size_capped", PO, ' or st.st_size > PCAPS["config_bytes"]:', ":")
m("config_corrupt_is_reported", PO, '    except (OSError, ValueError, RecursionError):\n        return None, "corrupt"', '    except ZeroDivisionError:\n        return None, "corrupt"')
m("config_must_be_an_object", PO, '    if not isinstance(data, dict):\n        return None, "corrupt"', "    if False:\n        return None, \"corrupt\"")
m("config_value_must_be_boolean", PO, '    if not isinstance(data["posture"], bool):\n        return None, "bad_value"', "    if False:\n        return None, \"bad_value\"")
m("config_false_turns_posture_off", PO, 'return data["posture"], "ok"', 'return True, "ok"')
m("scan_no_posture_flag", SCN, '    if getattr(a, "no_posture", False):\n        return "off", "flag", note', '    if False:\n        return "off", "flag", note')
m("scan_config_key", SCN, '    if setting is False:\n        return "off", "config", note', '    if False:\n        return "off", "config", note')
m("scan_config_follows_state", SCN, 'a.config = _default_config(state, state_given, "config.json")', 'a.config = _default_config(state, False, "config.json")')
m("scan_flag_works_after_the_command", SCN, "default=argparse.SUPPRESS, help=\"same as --no-posture before the command\"", "default=False, help=\"same as --no-posture before the command\"")
m("scan_fake_root_skips_posture", SCN, "    if not _is_real_root(a.root) and posture.RUNNER is None:", "    if False:")

# ------------------------------------------------------------------ comparison: verdicts and not_visible
m("verdict_changed_beats_not_visible", PO, '"changed" if "changed" in verdicts else NV if NV in verdicts else "unchanged"', 'NV if NV in verdicts else "changed" if "changed" in verdicts else "unchanged"')
m("verdict_not_visible_beats_unchanged", PO, '"changed" if "changed" in verdicts else NV if NV in verdicts else "unchanged"', '"changed" if "changed" in verdicts else "unchanged"')
m("verdict_unchanged_only_when_nothing_differs", PO, '"changed" if "changed" in verdicts else NV if NV in verdicts else "unchanged"', '"changed" if "changed" in verdicts else NV')
m("check_not_collected_not_visible", PO, '{"verdict": NV, "reason": "not_collected", "changes": []}', '{"verdict": "unchanged", "reason": "", "changes": []}')
m("check_not_visible_now_passes_through", PO, '    if nf.get("status") == NV:\n        return', '    if False:\n        return')
m("check_not_baselined_not_visible", PO, '    if of is None:\n        return {"verdict": NV, "reason": "not_baselined", "changes": []}', "    if False:\n        pass")
m("check_baseline_not_visible", PO, '    if of.get("status") == NV:\n        return', '    if False:\n        return')
m("compare_error_is_not_visible", PO, "    except Exception:                  # a hostile or malformed baseline must not take the report down", "    except ZeroDivisionError:          # x")
m("unchanged_needs_no_not_visible_reason", PO, '    if nvs:\n        return {"verdict": NV, "reason": clean(nvs[0], 40), "changes": []}', "    if False:\n        pass")
m("changes_per_check_capped", PO, 'for c in changes[: PCAPS["changes_per_check"]]]', "for c in changes]")
# baseline_text_cleaned: retired. _safe() cleaning is defence in depth: every string that reaches a change goes through _t() as well, and that guard is demonstrated below.
m("baseline_must_be_a_list", PO, "    for f in facts if isinstance(facts, list) else []:", "    for f in facts:")
m("fingerprint_is_eight_hex", PO, ".encode(\"utf-8\", \"replace\")).hexdigest()[:8]", ".encode(\"utf-8\", \"replace\")).hexdigest()[:40]")
m("fingerprint_is_a_hash", PO, '    return hashlib.sha256(str(addr).strip().lower().encode("utf-8", "replace")).hexdigest()[:8]', "    return str(addr)[:8]")
# finding_title_cleaned_and_capped: retired. The title is a fixed prefix plus `what`, which _t() has already cleaned and capped at 160, so clean(..., 200) cannot change it.
m("change_text_cleaned_and_capped", PO, "def _t(text):\n    return clean(text, PCAPS[\"text\"])", "def _t(text):\n    return str(text)")

# ------------------------------------------------------------------ scoring: the one table
for rid, part, level, other in (("gateway_mac_changed", "wired", "high", "low"), ("dns_changed", "wired", "medium", "low"),
                                ("wifi_bssid_changed", "wifi", "low", "medium"), ("wifi_security_weaker", "wifi", "high", "medium"),
                                ("wifi_open_connected", "wifi", "medium", "low"), ("open_profile_autoconnect", "wifi", "low", "medium"),
                                ("bt_discoverable", "bluetooth", "medium", "low"), ("bt_new_paired_device", "bluetooth", "medium", "low"),
                                ("bt_new_trusted_device", "bluetooth", "medium", "low"), ("firewall_inactive", "wired", "medium", "low"),
                                ("tunnel_down", "wired", "low", "medium"), ("unscored_change", "any", "info", "low")):
    m(f"table_level_{rid}", SCR, f'("{rid}", "{part}", "{level}",', f'("{rid}", "{part}", "{other}",')
m("table_high_is_75", SCR, 'POSTURE_LEVELS = {"high": 75,', 'POSTURE_LEVELS = {"high": 65,')
m("table_medium_is_50", SCR, 'POSTURE_LEVELS = {"high": 75, "medium": 50, "low": 25, "info": 10}', 'POSTURE_LEVELS = {"high": 75, "medium": 40, "low": 25, "info": 10}')
m("table_low_is_25", SCR, '"low": 25,', '"low": 30,')
m("table_info_is_10", SCR, 'POSTURE_LEVELS = {"high": 75, "medium": 50, "low": 25, "info": 10}', 'POSTURE_LEVELS = {"high": 75, "medium": 50, "low": 25, "info": 20}')
m("posture_has_no_base_score", SCR, '        "posture": 0, "advisory": 0}', '        "posture": 40, "advisory": 0}')
m("posture_has_no_status_adjustment", SCR, 'return 0 if _exact_duplicate(c) or c.kind in ("posture", "advisory", "connection", "neighbor") else STATUS_ADJ.get(c.status, 0)', 'return 0 if _exact_duplicate(c) or c.kind == "advisory" else STATUS_ADJ.get(c.status, 0)')
m("posture_rules_apply_to_gone_findings", SCR, 'return c.status != "gone" or c.kind in ("posture", "advisory", "connection", "neighbor")', 'return c.status != "gone" or c.kind == "advisory"')
m("each_rule_matches_only_its_own_id", SCR, 'tuple((rid, ("posture",), pts, None, (lambda r: lambda c: c.fact.get("rule") == r)(rid)) for rid, pts in POSTURE_POINTS.items())', 'tuple((rid, ("posture",), pts, None, (lambda r: lambda c: True)(rid)) for rid, pts in POSTURE_POINTS.items())')

# ------------------------------------------------------------------ report and scan
m("report_carries_posture", RP, '"posture": _posture(result.get("posture")),', '"posture": _posture(None),')
m("report_prints_posture", RP, '        out += _posture_text(rep["posture"])', "        pass")
m("report_posture_status_clamped", RP, 'status = p.get("status") if p.get("status") in POSTURE_STATUS else "not_visible"', 'status = p.get("status")')
m("report_check_verdict_clamped", RP, '"verdict": c.get("verdict") if c.get("verdict") in POSTURE_VERDICTS else "not_visible",', '"verdict": c.get("verdict"),')
m("report_part_verdict_clamped", RP, 'verdict = pd.get("verdict") if pd.get("verdict") in POSTURE_VERDICTS else "not_visible"', 'verdict = pd.get("verdict")')
m("report_change_text_cleaned", RP, '"what": clean(ch.get("what", ""), LIMITS["posture_text"])', '"what": str(ch.get("what", ""))')
m("report_reason_cleaned", RP, '"reason": clean(c.get("reason", ""), 40),', '"reason": str(c.get("reason", "")),')
m("report_checks_capped", RP, '[: LIMITS["posture_checks"]]', "[:]")
m("report_changes_capped", RP, '[: LIMITS["posture_changes"]]', "[:]")
m("report_says_when_posture_was_not_compared", RP, '    if p["status"] != "compared":', "    if False:")
m("report_lists_checks_it_could_not_see", RP, '            if c["verdict"] == "not_visible":', "            if False:")
m("report_marks_accepted_changes", RP, 'acc = " (accepted by your known-good list)" if ch["accepted"] else ""', 'acc = ""')
m("report_says_when_config_was_ignored", RP, '    if p["config_ignored"]:', "    if False:")
m("report_names_a_part_it_has_no_data_for", RP, '        if pd is None:\n            out.append(f"  {names[part]}: not_visible (not collected)")', '        if pd is None:\n            out.append(f"  {names[part]}: unchanged")')
m("scan_records_posture_in_the_baseline", SCN, '    if pmode == "on":\n        data["posture"] = posture.collect(a.root)', '    if False:\n        data["posture"] = posture.collect(a.root)')
m("scan_keeps_posture_out_of_the_generic_diff", SCN, 'new_posture, old_posture = data.pop("posture", None), old.pop("posture", None)', 'new_posture, old_posture = data.pop("posture", None), old.get("posture")')
m("scan_says_posture_not_baselined", SCN, '            extra.setdefault("not_baselined", []).append("posture")', "            pass")
m("scan_adds_posture_findings_with_facts", SCN, "findings = evidence.findings_with_facts(old, data) + pfindings", "findings = evidence.findings_with_facts(old, data)")
m("scan_adds_posture_findings_plain", SCN, "findings = diff(old, data) + pfindings", "findings = diff(old, data)")
m("scan_scores_posture_findings", SCN, '            for _, f in pairs:\n                f["severity"] = scoring.score(f)', '            for _, f in pairs:\n                f["severity"] = 1')
m("scan_ties_changes_to_ids", SCN, 'c["id"] = f.get("id", "")', 'c["id"] = ""')
m("scan_marks_accepted_changes", SCN, 'c["accepted"] = id(f) not in kept or bool(f.get("accepted"))', 'c["accepted"] = False')
m("scan_counts_posture_not_visible", SCN, '"not_visible": not_visible(data) + not_visible({"posture": new_posture or []})', '"not_visible": not_visible(data)')
m("scan_no_baseline_status", SCN, '    if warning is not None and pmode == "on":\n        section["status"] = "no_baseline"', '    if False:\n        section["status"] = "no_baseline"')
m("scan_not_baselined_status", SCN, '        section["status"] = "not_baselined"', '        section["status"] = "compared"')
m("scan_posture_comparison_runs", SCN, "            cmp = posture.compare(old_posture, new_posture)", "            cmp = None")

# ------------------------------------------------------------------ the kernel's /sys/class/net symlink: exact path and target only
m("sys_net_symlink_target_must_name_the_interface", CM, 're.escape(m.group(1)) + r"$")', 'r"[^/]*$")')
m("sys_net_symlink_must_stay_in_devices", CM, 'r"^\\.\\./\\.\\./devices/[A-Za-z0-9_.:/-]{1,300}/net/"', 'r"^[A-Za-z0-9_.:/-]{1,300}/net/"')
m("other_symlinks_still_refused", CM, "        if m is None:\n            return False", "        if m is None:\n            return True")

# ------------------------------------------------------------------ packaging and documentation
m("service_allows_netlink_for_ip", SVC, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
m("service_does_not_allow_raw_packets", SVC, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET")
m("readme_has_the_posture_section", RDM, "## Posture: wired, Wi-Fi and Bluetooth", "## Network checks")
m("readme_says_nothing_is_sent", RDM, "Nothing is sent anywhere: these tools", "Few things are sent: these tools")
m("readme_says_no_other_hosts", RDM, "The program never contacts other hosts, never captures traffic, never scans for", "The program may contact other hosts, never captures traffic, never scans for")
m("readme_says_no_traffic_capture", RDM, "never captures traffic, never scans for", "may capture traffic, never scans for")
m("readme_says_no_scanning", RDM, "never scans for networks or\ndevices", "may scan for networks or\ndevices")
m("readme_says_no_pairing", RDM, "never pairs, connects, trusts or removes a device", "may pair, connects, trusts or removes a device")
m("readme_says_addresses_are_fingerprints", RDM, "8-hex fingerprint (`id 1a2b3c4d`)", "short code (`id 1a2b3c4d`)")
m("readme_documents_rescan_no", RDM, "`--rescan no` is always passed, so no scan is triggered", "scans happen")
m("readme_documents_systemctl", RDM, "`systemctl is-active firewalld`, `ufw`, `nftables`", "a service query")
m("readme_documents_bluetooth_filters", RDM, "`bluetoothctl devices Paired` and `devices Trusted`", "`bluetoothctl list`")
m("readme_documents_the_opt_out_flag", RDM, "`creakboard --no-posture baseline`", "`creakboard baseline`")
m("readme_documents_the_opt_out_config", RDM, '`{"posture": false}`', "`{}`")
m("readme_bans_the_safety_words", RDM, "The words solid, safe, secure and clean are never used as a verdict.", "The words solid and safe are fine.")
m("readme_documents_the_verdict_words", RDM, "Each of the three parts gets exactly one verdict:", "Each part gets a mark:")
for rid, part, level, pts, newlevel in (("gateway_mac_changed", "wired", "high", 75, "low | 25"), ("dns_changed", "wired", "medium", 50, "low | 25"),
                                        ("wifi_bssid_changed", "Wi-Fi", "low", 25, "high | 75"), ("wifi_security_weaker", "Wi-Fi", "high", 75, "low | 25"),
                                        ("wifi_open_connected", "Wi-Fi", "medium", 50, "low | 25"), ("open_profile_autoconnect", "Wi-Fi", "low", 25, "high | 75"),
                                        ("bt_discoverable", "Bluetooth", "medium", 50, "low | 25"), ("bt_new_paired_device", "Bluetooth", "medium", 50, "low | 25"),
                                        ("bt_new_trusted_device", "Bluetooth", "medium", 50, "low | 25"), ("firewall_inactive", "wired", "medium", 50, "low | 25"),
                                        ("tunnel_down", "wired", "low", 25, "high | 75"), ("unscored_change", "any", "info", 10, "low | 25")):
    m(f"readme_scoring_table_{rid}", RDM, f"| `{rid}` | {part} | {level} | {pts} |", f"| `{rid}` | {part} | {newlevel} |")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=300).returncode


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    with tempfile.TemporaryDirectory() as d:  # an unmutated COPY must pass too, or every 'failure' below proves nothing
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
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

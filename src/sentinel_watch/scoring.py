"""Creakboard stage B scoring: a deterministic 0-100 severity for a finding. Pure function of the finding (its fact and its
evidence); no model, no clock, no I/O. The rules are the tables below; each rule has an id so a score can be explained.

score = clamp(BASE[kind] + STATUS_ADJ[status] + sum(applicable RULES; one per GROUP, the highest), 0, 100), then raised to
the highest applicable FLOOR. A 'gone' finding gets only the base and the status adjustment. Evidence that is
not_visible never lowers a score: unknown is not safe.
"""
from __future__ import annotations

import posixpath
import re

from .evidence import exec_paths, sched_paths

BASE = {"ssh_key": 70, "account": 50, "group": 45, "sshd": 45, "systemd_unit": 30, "scheduled": 30, "listener": 20,
        # stage C: agent footprint
        "mcp_server": 35, "agent_hook": 40, "agent_permission": 25, "agent_component": 25, "git_hook": 40, "git_config": 35,
        "shell_rc": 30, "npm_global": 25, "pip_user": 20, "config_secret": 45, "agent_config": 55,
        "connection": 0, "neighbor": 0,
        "posture": 0, "advisory": 0}
BASE_UNKNOWN_KIND = 40
STATUS_ADJ = {"new": 0, "changed": 5, "gone": -20}
BANDS = ((85, "critical"), (70, "high"), (50, "medium"), (25, "low"), (0, "info"))
ALERT_AT, WATCH_AT = 70, 35            # the verdict a deterministic score implies (triage uses these)

# ------------------------------------------------------------------ posture (network links and radios): ONE table, edit the level here
# A posture finding's score is exactly the points of its level: no base, no status adjustment. Levels sit on the bands above:
# high 75 is an alert (70 and up), medium 50, low 25 (worth noting, below the 35 'worth a look' line), info 10.
POSTURE_LEVELS = {"high": 75, "medium": 50, "low": 25, "info": 10}
# (rule id, part, level, what it means). posture.py decides WHEN a rule fires (always compared with the baseline); this table
# decides how much it counts. 'unscored_change' is not one of the nine requested rules: it keeps any other difference visible.
POSTURE_RULES = (
    ("gateway_mac_changed", "wired", "high", "the default gateway's MAC changed while its IP (and interface) stayed the same"),
    ("dns_changed", "wired", "medium", "the set of DNS resolvers changed"),
    ("wifi_bssid_changed", "wifi", "low", "same SSID, different access point (BSSID)"),
    ("wifi_security_weaker", "wifi", "high", "same SSID, weaker security type than in the baseline (replaces wifi_bssid_changed)"),
    ("wifi_open_connected", "wifi", "medium", "connected to a Wi-Fi network with no security (and the baseline was not on that open network)"),
    ("open_profile_autoconnect", "wifi", "low", "a saved Wi-Fi profile with no security and autoconnect on (new, or newly so)"),
    ("bt_discoverable", "bluetooth", "medium", "the Bluetooth adapter became discoverable"),
    ("bt_new_paired_device", "bluetooth", "medium", "a Bluetooth device is paired that was not in the baseline"),
    ("bt_new_trusted_device", "bluetooth", "medium", "a Bluetooth device is trusted that was not in the baseline"),
    ("firewall_inactive", "wired", "medium", "a firewall service (firewalld, ufw, nftables) that was active is no longer active"),
    ("tunnel_down", "wired", "low", "a tunnel/VPN interface that was up in the baseline is now down or gone"),
    ("unscored_change", "any", "info", "any other difference from the baseline in the posture checks"),
)
POSTURE_POINTS = {rid: POSTURE_LEVELS[level] for rid, _, level, _ in POSTURE_RULES}

# ------------------------------------------------------------------ October 2026 PHP, Ollama and LiteLLM: ONE table, edit the level here
# An advisory finding's score is exactly the points of its level: no base, no status adjustment. advisories.py decides WHEN
# a rule fires. high 75 is an alert (70 and up). End of life is medium on purpose: it is not vulnerable-for-certain.
ADVISORY_LEVELS = {"high": 75, "medium": 50, "info": 10}
ADVISORY_RULES = (
    ("advisory_vulnerable_exposed", "high", "a version the table calls vulnerable, and the service is exposed"),
    ("advisory_vulnerable_unexposed", "medium", "a version the table calls vulnerable; exposure was checked and it is not exposed"),
    ("advisory_vulnerable_exposure_not_visible", "high", "a version the table calls vulnerable, and exposure could not be checked"),
    ("advisory_reported_exposed", "high", "a reported-affected version, and the service is exposed"),
    ("advisory_reported_unexposed", "medium", "a reported-affected version; exposure was checked and it is not exposed"),
    ("advisory_reported_exposure_not_visible", "high", "a reported-affected version, and exposure could not be checked"),
    ("advisory_end_of_life", "medium", "end of life: check your vendor's backport (not vulnerable-for-certain)"),
    ("advisory_ollama_lib", "high", "a file in an Ollama library directory is new or changed since the baseline"),
    ("advisory_ollama_model_layout", "high", "a file in the models directory is outside blobs/ and manifests/"),
    ("advisory_php_web_changed", "medium", "a .php, .phtml or .phar file in a web root changed since the baseline"),
    ("advisory_php_web_new", "medium", "a new .php, .phtml or .phar file in a web root"),
    ("advisory_php_web_upload", "high", "a new .php, .phtml or .phar file in an upload, cache or tmp-looking directory"),
    ("advisory_php_ini_changed", "medium", "php.ini or a conf.d file is new or changed since the baseline"),
    ("advisory_php_auto_prepend", "high", "auto_prepend_file or auto_append_file newly set"),
    ("advisory_footprint_gone", "info", "an advisory footprint file is gone since the baseline"),
    ("advisory_litellm_release", "high", "a LiteLLM release named in GHSA-92x9-889m-jgmw is installed"),
    ("advisory_litellm_cook", "high", "cook.pth is in a Python site-packages folder"),
    ("advisory_litellm_sitecustomize", "high", "sitecustomize.py is next to a named LiteLLM release"),
    ("advisory_litellm_image", "high", "a container image matches the LiteLLM incident digest from 21 Oct 2026"),
    ("advisory_litellm_proxy", "high", "a LiteLLM version named in GHSA-7hp6-4w63-5g45 is installed"),
    ("advisory_node_vulnerable", "high", "a Node.js version below the 21 Oct 2026 security release is installed"),
)
ADVISORY_POINTS = {rid: ADVISORY_LEVELS[level] for rid, level, _ in ADVISORY_RULES}

# ------------------------------------------------------------------ connections and neighbour devices: ONE table each, edit the level here
# These scores are exactly the posture level points: no base, no status adjustment. connections.py and neighbors.py decide WHEN.
CONNECTION_RULES = (
    ("connection_new_program", "medium", "a program that did not make outbound connections in the baseline now does"),
    ("connection_new_port", "low", "a known program is using a remote port it did not use in the baseline"),
    ("connection_risky_exe", "high", "an outbound connection from a temporary, download, hidden or world-writable directory, or from a deleted executable"),
    ("connection_relay_port", "medium", "an outbound connection on a remote-shell or anonymity-relay port from a program that is not the matching known client"),
)
NEIGHBOR_RULES = (
    ("neighbor_new_mac", "low", "a device MAC was not in the baseline"),
    ("neighbor_churn", "info", "the neighbour table is changing enough that the new MACs are churn, not one new device"),
    ("neighbor_ip_mac_changed", "medium", "the same IP now answers with a different MAC; a gateway change stays with the posture rule"),
)
CONNECTION_POINTS = {rid: POSTURE_LEVELS[level] for rid, level, _ in CONNECTION_RULES}
NEIGHBOR_POINTS = {rid: POSTURE_LEVELS[level] for rid, level, _ in NEIGHBOR_RULES}

TMP = re.compile(r"^/(tmp|var/tmp|dev/shm)(/|$)")
HOME = re.compile(r"^/(home/[^/]+|root)/(.*)$")
RISKY_TEXT = re.compile(r"/dev/tcp/|(curl|wget)[^|]{0,200}\|\s*(ba|z|da)?sh\b|\bnc\s+-\S*e\b|base64\s+(-d|--decode)|\bbash\s+-i\b", re.I)


class _Ctx:
    def __init__(self, finding):
        f = finding.get("fact")
        self.fact = f if isinstance(f, dict) else {}
        ev = finding.get("evidence")
        self.ev = ev if isinstance(ev, dict) else {}
        kind = self.fact.get("kind") or finding.get("kind")
        self.kind = kind if isinstance(kind, str) else ""
        status = finding.get("status")
        self.status = status if isinstance(status, str) else ""
        files = self.ev.get("files")
        self.files = [x for x in files if isinstance(x, dict)] if isinstance(files, list) else []
        self.process = self.ev.get("process") if isinstance(self.ev.get("process"), dict) else {}
        self.paths = self._exec_paths()
        link = self.fact.get("link")
        self.link = posixpath.normpath(link) if isinstance(link, str) and link.startswith("/") else ""
        added = finding.get("added_risk")
        risk = added if self.kind == "shell_rc" and self.status == "changed" and isinstance(added, list) else self.fact.get("risk")
        self.risk = [x for x in risk if isinstance(x, str)] if isinstance(risk, list) else []

    def _exec_paths(self):
        out = []
        for v in _strs(self.fact, "exec"):
            out += exec_paths(v)
        for v in _strs(self.fact, "lines"):
            out += sched_paths(v)
        for x in self.files:
            if x.get("role") in ("exec", "process_exe") and isinstance(x.get("path"), str):
                out.append(x["path"])
        exe = self.process.get("exe")
        if isinstance(exe, str) and exe.startswith("/"):
            out.append(exe)
        return [posixpath.normpath(p) for p in dict.fromkeys(out)]

    def role(self, *roles):
        return [x for x in self.files if x.get("role") in roles and x.get("status") == "ok"]


def _strs(fact, key):
    v = fact.get(key, [])
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _flag(c, key):
    flags = c.fact.get("flags")
    v = flags.get(key) if isinstance(flags, dict) else None
    return v.strip().lower() if isinstance(v, str) else ""


def _group(c):
    """The watched group this fact gives the powers of: its own name, or the group it shares a group number with."""
    return c.fact.get("same_gid_as") or c.fact.get("name")


def _uid0(c):
    """uid 0 as the system can read it: '00' is root too, and so is a number past 32 bits that wraps round to 0."""
    u = str(c.fact.get("uid", ""))
    return u.isascii() and u.isdigit() and int(u) % 2**32 == 0


def _where(p):
    if TMP.match(p):
        return "tmp"
    m = HOME.match(p)
    if m:
        return "home_hidden" if any(part.startswith(".") for part in m.group(2).split("/")) else "home"
    return ""


def _world_writable(x):
    try:
        return bool(int(x.get("mode", "0"), 8) & 0o002) and x.get("type") != "symlink"
    except (TypeError, ValueError):
        return False


def _address(c):
    a = c.fact.get("address")
    return a if isinstance(a, str) else ""


def _excerpt_risky(c):
    return any(isinstance(x.get("excerpt"), str) and RISKY_TEXT.search(x["excerpt"]) for x in c.files) or \
        any(RISKY_TEXT.search(v) for v in _strs(c.fact, "exec") + _strs(c.fact, "lines"))


def _all_owned(c):
    files = c.role("unit", "exec", "process_exe")
    return bool(files) and all(x.get("package_status") == "owned" for x in files)


def _exact_duplicate(c):
    """A second line that says exactly what the first says (collectors._mark_duplicates): sshd and getpwnam already use
    the first line, so this one changes nothing. It gets no base points, no floor and only its own small rule."""
    return c.kind in ("account", "group", "ssh_key") and bool(c.fact.get("duplicate")) and c.fact.get("same_as_first") is True


UNITISH, LISTEN = ("systemd_unit", "scheduled"), ("listener",)
# (id, kinds, points, group or None, predicate); unit_unowned ignores files under /home or /root, which no package can own
# (the location rule already prices those), and links, which no package owns (link_location_* prices where they point)
RULES = (
    ("location_tmp", UNITISH + LISTEN, 45, "location", lambda c: any(_where(p) == "tmp" for p in c.paths)),
    ("location_home_hidden", UNITISH, 40, "location", lambda c: any(_where(p) == "home_hidden" for p in c.paths)),
    ("location_home", UNITISH, 20, "location", lambda c: any(_where(p) == "home" for p in c.paths)),
    ("link_location_tmp", UNITISH, 45, "location", lambda c: _where(c.link) == "tmp"),
    ("link_location_home_hidden", UNITISH, 40, "location", lambda c: _where(c.link) == "home_hidden"),
    ("link_location_home", UNITISH, 20, "location", lambda c: _where(c.link) == "home"),
    ("listener_location_home_hidden", LISTEN, 15, "location", lambda c: any(_where(p) == "home_hidden" for p in c.paths)),
    ("listener_location_home", LISTEN, 10, "location", lambda c: any(_where(p) == "home" for p in c.paths)),
    ("unit_unowned", UNITISH, 20, None, lambda c: any(x.get("package_status") == "unowned" and not _where(str(x.get("path", "")))
                                                      and x.get("type") != "symlink" for x in c.role("unit", "config"))),
    ("exec_unowned", UNITISH, 25, None, lambda c: any(x.get("package_status") == "unowned" for x in c.role("exec"))),
    ("listener_exe_unowned", LISTEN, 15, None, lambda c: any(x.get("package_status") == "unowned" for x in c.role("process_exe"))),
    ("exec_world_writable", UNITISH + LISTEN, 25, None, lambda c: any(_world_writable(x) for x in c.role("exec", "process_exe"))),
    ("exec_foreign_owner", ("systemd_unit",), 15, None, lambda c: c.fact.get("scope") == "system" and any(x.get("uid") not in (0, None) for x in c.role("exec"))),
    ("exec_text_risky", UNITISH + LISTEN, 30, None, _excerpt_risky),
    ("unit_enabled", ("systemd_unit",), 5, None, lambda c: c.fact.get("enabled") is True),
    # a link to a package's own unit, or to /dev/null, is how systemd names or switches off a unit (enabling PipeWire on
    # Fedora and Arch adds one in /etc/systemd/user): nothing new runs, so the user-unit points do not apply
    ("unit_user_scope", ("systemd_unit",), 10, None, lambda c: c.fact.get("scope") == "user"
                                                    and not (c.link == "/dev/null" or c.link.startswith(("/usr/lib/systemd/", "/lib/systemd/")))),
    ("package_owned", UNITISH + LISTEN, -20, None, _all_owned),
    ("ssh_root_key", ("ssh_key",), 15, None, lambda c: c.fact.get("user") == "root"),
    ("ssh_from_restricted", ("ssh_key",), -10, None, lambda c: "from=" in str(c.fact.get("options", ""))),
    ("listener_all_interfaces", LISTEN, 35, "exposure", lambda c: _address(c) in ("0.0.0.0", "::")),
    ("listener_loopback", LISTEN, -10, "exposure", lambda c: _address(c) == "::1" or _address(c).startswith("127.")),
    ("listener_other_address", LISTEN, 20, "exposure", lambda c: _address(c) not in ("0.0.0.0", "::", "::1", "") and not _address(c).startswith("127.")),
    ("listener_process_not_visible", LISTEN, 10, None, lambda c: c.process.get("status") == "not_visible" or c.fact.get("process") == "not_visible"),
    ("account_uid0_not_root", ("account",), 40, None, lambda c: _uid0(c) and c.fact.get("name") != "root"),
    ("group_wheel_sudo", ("group",), 30, None, lambda c: _group(c) in ("wheel", "sudo")),
    ("group_docker", ("group",), 25, None, lambda c: _group(c) == "docker"),
    ("group_adm", ("group",), 5, None, lambda c: _group(c) == "adm"),
    ("group_same_gid", ("group",), 10, None, lambda c: bool(c.fact.get("same_gid_as"))),
    ("duplicate_entry", ("account", "group", "ssh_key"), 10, None, lambda c: bool(c.fact.get("duplicate")) and not _exact_duplicate(c)),
    ("duplicate_key_exact", ("ssh_key",), 10, None, _exact_duplicate),
    ("duplicate_line_exact", ("account", "group"), 10, None, _exact_duplicate),
    ("sshd_root_login", ("sshd",), 30, "sshd_root", lambda c: _flag(c, "permitrootlogin") == "yes"),
    ("sshd_password_auth", ("sshd",), 15, None, lambda c: _flag(c, "passwordauthentication") == "yes"),
    ("sshd_empty_passwords", ("sshd",), 30, None, lambda c: _flag(c, "permitemptypasswords") == "yes"),
    ("sshd_pubkey_off", ("sshd",), 10, None, lambda c: _flag(c, "pubkeyauthentication") == "no"),
)


def _flag_rules(prefix, kinds, table):
    """One rule per (risk flag, points): the collector sets the flag, this table prices it."""
    return tuple((f"{prefix}_{flag}", kinds, pts, None, (lambda f: lambda c: f in c.risk)(flag)) for flag, pts in table)


_REMOTE = (("curl_pipe_sh", 40), ("dev_tcp", 40), ("base64_decode", 25))
RULES += (
    _flag_rules("mcp", ("mcp_server",), _REMOTE + (("shell", 30), ("npx_y", 15), ("unpinned_package", 15), ("http_url", 15),
                                                   ("non_local_url", 20), ("url_userinfo", 15), ("malformed", 10)))
    + _flag_rules("hook", ("agent_hook",), _REMOTE + (("remote_fetch", 10), ("project_scope", 10)))
    + _flag_rules("perm", ("agent_permission",), (("dangerous", 45), ("broad_allow", 25), ("curl_pipe_sh", 30), ("gateway_redirect", 50), ("proxy_set", 15), ("project_scope", 10)))
    + (("perm_deny_rule", ("agent_permission",), -15, None, lambda c: c.fact.get("setting") == "deny"),)
    + _flag_rules("component", ("agent_component",), (("has_executables", 15), ("has_scripts", 10), ("contains_symlinks", 10), ("symlink", 15), ("repo_instructions", 8), ("attack_harness", 60)))
    + (("git_hook_executable", ("git_hook",), 20, None, lambda c: c.fact.get("executable") is True),)
    + _flag_rules("git_hook", ("git_hook",), _REMOTE + (("symlink", 15), ("not_regular", 15), ("oversize", 15)))
    + _flag_rules("git_config", ("git_config",), (("external_hooks_path", 30), ("global_hooks_path", 20), ("unparseable", 20)))
    + _flag_rules("rc", ("shell_rc",), _REMOTE + (("unparseable", 20), ("gateway_redirect", 45), ("proxy_set", 15), ("gateway_unverified", 25)))
    + _flag_rules("npm", ("npm_global",), (("lifecycle_script", 25), ("curl_pipe_sh", 30), ("dev_tcp", 30), ("base64_decode", 20),
                                           ("lifecycle_fetches", 20), ("symlink", 15), ("unparseable", 15)))
    + _flag_rules("pip", ("pip_user",), (("entry_points", 5),))
    + _flag_rules("secret", ("config_secret",), (("world_readable", 25), ("group_readable", 10), ("known_format", 10)))
    + tuple((rid, ("posture",), pts, None, (lambda r: lambda c: c.fact.get("rule") == r)(rid)) for rid, pts in POSTURE_POINTS.items())
    + tuple((rid, ("advisory",), pts, None, (lambda r: lambda c: c.fact.get("rule") == r)(rid)) for rid, pts in ADVISORY_POINTS.items())
    + tuple((rid, ("connection",), pts, None, (lambda r: lambda c: c.fact.get("rule") == r)(rid)) for rid, pts in CONNECTION_POINTS.items())
    + tuple((rid, ("neighbor",), pts, None, (lambda r: lambda c: c.fact.get("rule") == r)(rid)) for rid, pts in NEIGHBOR_POINTS.items())
)
# (id, kinds, floor, predicate): applied after the sum, only to new/changed findings
FLOORS = (
    ("floor_uid0_account", ("account",), 95, lambda c: _uid0(c) and c.fact.get("name") != "root"),
    ("floor_empty_passwords", ("sshd",), 80, lambda c: _flag(c, "permitemptypasswords") == "yes"),
    ("floor_exec_in_tmp", UNITISH + LISTEN, 80, lambda c: any(_where(p) == "tmp" for p in c.paths)),
    ("floor_mcp_remote_exec", ("mcp_server",), 80, lambda c: "curl_pipe_sh" in c.risk or "dev_tcp" in c.risk),
    ("floor_hook_remote_exec", ("agent_hook", "git_hook"), 80, lambda c: "curl_pipe_sh" in c.risk or "dev_tcp" in c.risk),
    ("floor_rc_remote_exec", ("shell_rc",), 75, lambda c: "curl_pipe_sh" in c.risk or "dev_tcp" in c.risk),
)
# applied to a 'gone' finding: a removed safeguard is a loosening, not a clean-up
GONE_FLOORS = (
    ("floor_deny_rule_removed", ("agent_permission",), 50, lambda c: c.fact.get("setting") in ("deny", "ask")),
)


def _novelty(c):
    """posture and advisory findings carry their whole score in the rule table: new/changed/gone adds nothing."""
    return 0 if _exact_duplicate(c) or c.kind in ("posture", "advisory", "connection", "neighbor") else STATUS_ADJ.get(c.status, 0)


def _has_rules(c):
    return c.status != "gone" or c.kind in ("posture", "advisory", "connection", "neighbor")


def _group_points(c):
    best, total, trace = {}, 0, []
    exact = _exact_duplicate(c)
    for rid, kinds, pts, group, test in RULES:
        if c.kind not in kinds or not test(c) or (exact and not rid.startswith("duplicate_")):
            continue
        if group is None:
            total += pts
            trace.append((rid, pts))
        elif pts > best.get(group, (None, -10**9))[1]:
            best[group] = (rid, pts)
    for rid, pts in best.values():
        total += pts
        trace.append((rid, pts))
    return total, trace


def explain(finding):
    """[(rule id, points)] that produced score(finding), in order."""
    c = _Ctx(finding)
    base = 0 if _exact_duplicate(c) else BASE.get(c.kind, BASE_UNKNOWN_KIND)
    trace = [("base", base), ("status_" + str(c.status), _novelty(c))]
    if _has_rules(c):
        trace += _group_points(c)[1]
    return trace


def score_parts(finding):
    """The score split into what each part says. base: how much this KIND of thing matters. novelty: new/changed/gone
    since the baseline (the status adjustment). unusual: the sum of the rules that fired on the content itself, which
    does not depend on the status. floor: a hard minimum from FLOORS/GONE_FLOORS, or None. routine: nothing unusual."""
    c = _Ctx(finding)
    exact = _exact_duplicate(c)
    base, novelty = 0 if exact else BASE.get(c.kind, BASE_UNKNOWN_KIND), _novelty(c)
    unusual = _group_points(c)[0] if _has_rules(c) else 0
    total = max(0, min(100, base + novelty + unusual))
    floor = None
    table = () if exact else FLOORS if c.status in ("new", "changed") else GONE_FLOORS if c.status == "gone" else ()
    for _, kinds, lo, test in table:
        if c.kind in kinds and test(c):
            floor = lo if floor is None else max(floor, lo)
    if floor is not None:
        total = max(total, floor)
    return {"base": base, "novelty": novelty, "unusual": unusual, "floor": floor, "score": int(total), "routine": unusual <= 0 and floor is None}


def score(finding):
    return score_parts(finding)["score"]


def severity_label(value):
    for lo, label in BANDS:
        if value >= lo:
            return label
    return BANDS[-1][1]


def verdict_for(value):
    return "alert" if value >= ALERT_AT else "watch" if value >= WATCH_AT else "ignore"

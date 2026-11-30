"""Creakboard UI: the plain-English words the page shows. Pure data and pure functions, no I/O.

The report (report.py) says WHAT changed in the tool's own terms. This module adds, for a non-technical owner, a short
'what this means' and 'what to do' line per family of finding, plain names for the posture and advisory checks, and plain
sentences for every status word. Nothing here is a verdict: the words safe, secure, clean, protected and 'not compromised'
are never used (a test scans every string in this module for them).
"""
from __future__ import annotations

import os

from . import scoring

KIND_LABEL = {
    "ssh_key": "SSH login key", "account": "User account", "group": "User group", "sshd": "SSH login setting",
    "systemd_unit": "Background service", "scheduled": "Scheduled job", "listener": "Network listener",
    "mcp_server": "AI tool helper (MCP server)", "agent_config": "AI tool settings file",
    "agent_permission": "AI tool permission", "agent_hook": "AI tool hook", "agent_component": "AI tool add-on",
    "git_hook": "Git hook", "git_config": "Git setting", "shell_rc": "Shell startup file",
    "npm_global": "Global npm package", "pip_user": "Python package (your user)", "config_secret": "Password-like value",
    "posture": "Network or radio", "advisory": "PHP, Ollama or LiteLLM",
    "connection": "Outbound connection", "neighbor": "Device on your network",
}
STATUS_LABEL = {"new": "New", "changed": "Changed", "gone": "Gone", "current": "Right now"}

AGENT_KINDS = ("mcp_server", "agent_config", "agent_permission", "agent_hook", "agent_component", "git_hook", "git_config",
               "shell_rc", "npm_global", "pip_user", "config_secret")

MEANING = {
    "ssh_key": "A key that lets someone log in to this computer over SSH was added, changed or removed.",
    "account": "A user account on this computer was added, changed or removed.",
    "group": "Who belongs to a user group changed. Some groups (sudo, wheel, docker) give wide control of the computer.",
    "sshd": "A setting of the SSH login service changed.",
    "systemd_unit": "A background service or timer that starts programs on this computer was added, changed or removed.",
    "scheduled": "A scheduled job or an autostart entry (something that runs a program by itself) was added, changed or removed.",
    "listener": "A program started or stopped waiting for connections on a network port.",
    "mcp_server": "An AI tool has a new or changed connection to a helper program (an MCP server). A helper like that can run commands or reach services for the tool.",
    "agent_config": "A settings file of an AI coding tool changed.",
    "agent_permission": "What an AI coding tool may do without asking you changed.",
    "agent_hook": "An AI coding tool is set to run a command by itself when something happens (a hook).",
    "agent_component": "A skill, plugin, command or rules folder used by an AI coding tool changed.",
    "git_hook": "A program that git runs by itself inside a project (a git hook) was added, changed or removed.",
    "git_config": "A git setting changed, for example where git looks for its hooks.",
    "shell_rc": "A shell startup file changed. Whatever it contains runs every time you open a terminal.",
    "npm_global": "A globally installed npm package changed. Packages can run scripts when they are installed.",
    "pip_user": "A Python package installed for your user account changed.",
    "config_secret": "A password-like value appeared or changed in a settings file. Creakboard shows only its name and a short fingerprint, never the value.",
    "connection": "A program on this computer is connecting out to another computer in a way it did not in your baseline: a new program, a new port, a program running from a temporary or hidden folder, or a remote-shell or Tor port.",
    "neighbor": "This computer has seen a device on your local network that was not in your baseline, or an address that now answers from a different device. Creakboard only knows devices this computer has talked to or heard from; it does not scan the network.",
}
FAMILY_MEANING = {
    "network": "Something about this computer's own network connection or radios (wired and routing, Wi-Fi, Bluetooth) differs from your baseline.",
    "php": "PHP on this computer has a version that appears on a list of published problems, or a PHP file or setting is new or changed since your baseline.",
    "ollama": "Ollama (a program that runs AI models on this computer) has a version that appears on a list of published problems, or one of its files or settings is new or changed since your baseline.",
    "advisory": "A PHP or Ollama version, file or setting needs a look.",
    "node": "Node.js on this computer has a version below the 21 Oct 2026 security release (fixed in 22.23.4, 24.22.1, 26.12.1), or an end-of-life line. Creakboard does not run node.",
    "litellm": "LiteLLM 1.82.7, 1.82.8, and 1.107.0 are poisoned releases named in GHSA-92x9-889m-jgmw. Versions in GHSA-7hp6-4w63-5g45 are a separate proxy finding. This check looks for those exact releases, for cook.pth in site-packages, and for sitecustomize.py only beside one of those. Not finding them only says those paths were read.",
    "machine": "Something that starts programs, lets people in or listens on the network differs from your baseline.",
    "agent": "An AI coding tool, or something it installs, left or changed a setting, add-on or startup step on this computer.",
}
ADVICE = {
    "agent": "If you did not set this up or approve it, open the file listed here and read it. If it is yours, you can leave it, and accept the current state as the new baseline once you have looked at everything.",
    "machine": "If you did not make this change, look at the item before you accept the current state as the new baseline.",
    "network": "If you changed networks, joined a Wi-Fi network or paired a device, this is expected. If not, check your router and the devices you have paired.",
    "php": "If you did not change these PHP files or settings, look at them. If a version problem is listed, install the update your Linux distribution or PHP vendor provides.",
    "ollama": "If you did not change these Ollama files or settings, look at them. If a version problem is listed, install the newer Ollama release. If Ollama is exposed to the network and you do not need that, change its host setting back to this computer only.",
    "advisory": "Look at the item listed here and update the software if a newer version is available.",
    "node": "Install the Node.js security release for your line (22.23.4, 24.22.1, or 26.12.1), or your distribution's update. Creakboard does not run node.",
    "litellm": "Look at the file named here. Quarantine can move cook.pth aside and put it back. The vendor pin is litellm==1.106.2. Rotate credentials this install could have read. Removing the package is your decision. A .pth file runs when Python starts, including when litellm is not imported. A proxy version named by GHSA-7hp6-4w63-5g45 needs the patched release for that line.",
}
KIND_ADVICE = {
    "connection": "Check which program this is and whether you started it. Something you just installed or updated can explain it. A program you do not recognise, running from a temporary, download or hidden folder, deserves a closer look before you accept the current state as the new baseline.",
    "neighbor": "A new phone, TV, guest or smart device usually explains this. If you do not recognise it, look at your router's list of connected devices. The same address answering from a different device can also mean a device was replaced.",
}
BASE_REASON = "Starting score for this kind of item"
STATUS_REASON = {"status_new": "It is new since your baseline", "status_changed": "It changed since your baseline",
                 "status_gone": "It is gone since your baseline"}

POSTURE_CHECK_LABEL = {
    "gateway": "Default gateway (the router)", "dns": "DNS servers", "tunnels": "VPN and tunnels",
    "firewall_firewalld": "Firewall: firewalld", "firewall_ufw": "Firewall: ufw", "firewall_nftables": "Firewall: nftables",
    "wifi_active": "Current Wi-Fi connection", "wifi_profiles": "Saved Wi-Fi networks",
    "bt_adapter": "Bluetooth adapter", "bt_paired": "Paired Bluetooth devices", "bt_trusted": "Trusted Bluetooth devices",
    "firewall_win_domain": "Windows Firewall: work (domain) networks", "firewall_win_private": "Windows Firewall: private networks",
    "firewall_win_public": "Windows Firewall: public networks",
}
PART_LABEL = {"wired": "Wired and routing", "wifi": "Wi-Fi", "bluetooth": "Bluetooth"}
VERDICT_LABEL = {"unchanged": "Unchanged", "changed": "Changed", "not_visible": "Not visible"}
POSTURE_STATUS_TEXT = {
    "off": "Not read: the network check is turned off.",
    "skipped": "Not read: this run looks at a folder instead of this computer, and the network check reads the live machine.",
    "not_baselined": "Not compared: your baseline has no network section yet. Take a new baseline to include it.",
    "no_baseline": "Not compared: there is no baseline yet.",
    "not_visible": "Not visible: Creakboard could not read this section.",
}
POSTURE_REASON_TEXT = {"flag": "the --no-posture option is on", "config": "config.json turns the network check off",
                       "root_not_real": "--root is not /"}
REASON_TEXT = {
    "command_missing": "the needed program is not installed. Install it and run the scan again",
    "timeout": "the program took too long to answer. Run the scan again",
    "exec_error": "the program could not be run. Run the scan again, or from an elevated prompt if Windows blocked it",
    "command_failed": "the program reported an error",
    "unparsable_output": "the answer could not be understood", "unrecognised_output": "the answer could not be understood",
    "unparsed_output": "the Wi-Fi profile list was not in a form Creakboard can read. Run netsh wlan show profiles from a Command Prompt and compare the text",
    "not_collected": "it was not collected", "not_baselined": "it is not in your baseline yet",
    "baseline_not_visible": "the baseline could not see it either", "compare_error": "the comparison could not be made",
    "item_cap": "there were too many items to list. Review the items that were listed; the cap is on purpose",
    "file_cap": "the file is longer than Creakboard reads, so the end of it was not checked. Open the file and look at its end",
    "not_installed": "not installed",
    "no_resolver_source": "no DNS source could be read", "sys_class_net_absent": "no network interface list was found",
    "wifi_unmanaged": "Wi-Fi is not managed by NetworkManager", "transient_state": "the state was changing while it was read",
    "table_missing": "the advisory table is missing", "ini_unreadable": "a PHP settings file could not be read",
    "no_ini_read": "no PHP settings file was read", "symlink": "it is a link, which Creakboard does not follow",
    "reparse": "this path is a junction or other reparse point, which Creakboard does not follow. Open the real folder yourself",
    "not_this_machine": "not available for this folder. Run on the live machine without --root",
    "command_refused": "the program was not run. Creakboard only runs the listed commands",
    "winreg_unavailable": "the Windows registry could not be opened. Run Creakboard on Windows",
    "hive_refused": "Creakboard does not read this registry key. That is on purpose; only the listed Run keys are opened",
    "unreadable": "this could not be read. Run from an elevated prompt to read this",
    "bad_json": "the answer was not valid JSON. Run the scan again",
    "ollama_not_found": "Ollama was not found on this machine. Install it if you expected it",
    "no_homes": "no user profile folders were found. Check that the Users folder exists",
    "version_not_in_binary": "its version could not be read from the program file",
    "version_ambiguous": "the program file names more than one version",
    "binary_too_large": "the program file is larger than the scan cap and no version mark was found",
    "scan_budget": "the scan reached its read budget before every copy was read",
    "sparse": "the program file is mostly empty on disk, so it was not read as a real binary",
    "homes_not_listed": "not every account home could be listed, so some copies were not scanned",
    "distro_changelog_missing": "your Linux distribution patches this package itself, and the package changelog that would say whether these CVEs are fixed could not be read. Check your distribution's security notice",
    "distro_changelog_version_missing": "your Linux distribution patches this package itself, and the package changelog found does not describe the installed version, so it cannot say whether these CVEs are fixed. Check your distribution's security notice",
    "distro_build_unchecked": "your Linux distribution patches this package itself, and Creakboard does not read this kind of package changelog yet. Check your distribution's security notice",
    "site_packages_unreadable": "a Python site-packages folder could not be read",
    "image_metadata_unreadable": "container image metadata could not be read",
    "image_metadata_too_large": "container image metadata was too large to read",
    "unknown": "the reason is not known",
}
ADV_STATUS_TEXT = {
    "compared": "Files compared with your baseline.",
    "not_baselined": "Not compared: your baseline has no PHP or Ollama file section yet. Take a new baseline to include it.",
    "no_baseline": "Not compared: there is no baseline yet.",
    "recorded": "Files recorded in the baseline.",
    "not_visible": "Not visible: Creakboard could not read this section.",
}
EXPOSURE_TEXT = {"exposed": "Reachable from the network", "not_exposed": "Not reachable from the network",
                 "not_visible": "Could not check whether it is reachable from the network",
                 "not_a_service": "Not checked as a network service."}
UPLOAD_PROGRESS_TEXT = {"on": "on", "off": "off", "absent": "not set in the files read", "not_visible": "not visible"}
NOT_BASELINED_TEXT = {"posture": "network and radios", "advisory_files": "PHP and Ollama files"}
CATEGORY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def human(word):
    """A machine word as plain words: 'wifi_unmanaged' -> 'wifi unmanaged'. Known reasons get a full phrase.
    Windows-only advice (elevated prompt) is omitted on Linux."""
    w = str(word or "")
    if os.name != "nt":
        if w == "unreadable":
            return "this could not be read. Check that the path is readable"
        if w == "exec_error":
            return "the program could not be run. Run the scan again"
    return REASON_TEXT.get(w) or w.replace("_", " ")


def rule_text():
    """rule id -> the sentence the scoring tables already carry for it (posture and advisory rules)."""
    out = {}
    for rid, _part, _level, text in scoring.POSTURE_RULES:
        out[rid] = text
    for rid, _level, text in scoring.ADVISORY_RULES:
        out[rid] = text
    for rid, _level, text in scoring.CONNECTION_RULES + scoring.NEIGHBOR_RULES:
        out[rid] = text
    return out


_RULE_TEXT = rule_text()


RULE_PLAIN = {
    "location_tmp": "Runs from a temporary folder", "location_home_hidden": "Runs from a hidden folder in a home directory",
    "location_home": "Runs from a home directory",
    "link_location_tmp": "It is a link to a file in a temporary folder",
    "link_location_home_hidden": "It is a link to a file in a hidden folder in a home directory",
    "link_location_home": "It is a link to a file in a home directory", "listener_location_home_hidden": "The program is in a hidden folder in a home directory",
    "listener_location_home": "The program is in a home directory", "unit_unowned": "The service file belongs to no installed package",
    "exec_unowned": "The program it runs belongs to no installed package", "listener_exe_unowned": "The program belongs to no installed package",
    "exec_world_writable": "The program can be changed by anyone on this computer", "exec_foreign_owner": "The program is owned by another user",
    "exec_text_risky": "Its text contains a risky pattern", "unit_enabled": "It starts automatically", "unit_user_scope": "It runs as your user",
    "package_owned": "The program belongs to an installed package", "ssh_root_key": "The key is for the root account",
    "ssh_from_restricted": "The key only works from certain addresses", "listener_all_interfaces": "It listens on every network address",
    "listener_loopback": "It listens on this computer only", "listener_other_address": "It listens on a specific network address",
    "listener_process_not_visible": "The program behind it could not be seen", "account_uid0_not_root": "An account other than root has root powers",
    "group_wheel_sudo": "The group can become root", "group_docker": "The group has root-level access through docker",
    "group_adm": "The group can read system logs", "sshd_root_login": "Root may log in over SSH",
    "group_same_gid": "It has the same group number as the sudo, wheel, adm or docker group, so its members get the same powers",
    "duplicate_entry": "The same name or key is on more than one line of the file. Look at every line with this name, not only this one",
    "duplicate_key_exact": "This key is listed twice, with the same options. That is harmless",
    "duplicate_line_exact": "This line is in the file twice, word for word. That is harmless",
    "sshd_password_auth": "Password logins over SSH are allowed", "sshd_empty_passwords": "Empty passwords are allowed over SSH",
    "sshd_pubkey_off": "Key logins over SSH are turned off", "perm_deny_rule": "It is a deny rule",
}
FLAG_PLAIN = {
    "curl_pipe_sh": "Downloads a script and runs it in one step (curl piped into a shell)",
    "dev_tcp": "Opens a network connection from a shell (/dev/tcp), a pattern reverse shells use",
    "base64_decode": "Decodes hidden text before running it (base64)", "shell": "It runs through a shell",
    "npx_y": "Runs a package without asking (npx -y)", "unpinned_package": "Uses a package version that is not fixed",
    "http_url": "Connects over plain http", "non_local_url": "Connects to another computer", "url_userinfo": "Has a user name or password inside a web address",
    "malformed": "Its entry could not be read properly", "remote_fetch": "Fetches something from the internet",
    "gateway_redirect": "It sends this tool's requests, which carry your prompts and files, to another company's server",
    "gateway_unverified": "It sends this tool's requests to an address Creakboard can't read from the file",
    "proxy_set": "It sends this tool's internet traffic through another computer (a proxy)",
    "repo_instructions": "A project you downloaded brings its own instructions for AI tools",
    "attack_harness": "It belongs to a tool built to attack computers automatically",
    "project_scope": "It applies to one project folder", "dangerous": "It gives the tool dangerous permissions",
    "broad_allow": "It allows a wide range of actions without asking", "has_executables": "It contains programs",
    "has_scripts": "It contains scripts", "contains_symlinks": "It contains links to other places", "symlink": "It is a link to somewhere else",
    "not_regular": "It is not an ordinary file", "oversize": "It is unusually large", "external_hooks_path": "Points git at hooks outside the project",
    "global_hooks_path": "Points every git project at one hooks folder", "unparseable": "It could not be read properly",
    "lifecycle_script": "It runs a script when installed", "lifecycle_fetches": "Its install script downloads something",
    "entry_points": "It adds command-line programs", "world_readable": "Anyone on this computer can read the file",
    "group_readable": "Other users in its group can read the file", "known_format": "It looks like a real key from a known service",
    "executable": "It is set to run",
}
FLAG_PREFIXES = ("git_config_", "git_hook_", "component_", "secret_", "hook_", "perm_", "mcp_", "npm_", "pip_", "rc_")


def reason_text(rule):
    if rule == "base":
        return BASE_REASON
    if rule in STATUS_REASON:
        return STATUS_REASON[rule]
    t = _RULE_TEXT.get(rule) or RULE_PLAIN.get(rule)
    if t:
        return t[:1].upper() + t[1:]
    for pre in FLAG_PREFIXES:
        if isinstance(rule, str) and rule.startswith(pre) and rule[len(pre):] in FLAG_PLAIN:
            return FLAG_PLAIN[rule[len(pre):]]
    return human(rule).capitalize()


def family(finding):
    kind = finding.get("kind", "")
    if kind in ("posture", "neighbor"):
        return "network"
    if kind == "advisory":
        t = str(finding.get("title", "")).lower()
        if t.startswith("php"):
            return "php"
        if t.startswith("ollama"):
            return "ollama"
        if t.startswith("litellm"):
            return "litellm"
        if t.startswith("node"):
            return "node"
        return "advisory"
    if kind in AGENT_KINDS:
        return "agent"
    return "machine"


def meaning(finding):
    return MEANING.get(finding.get("kind", "")) or FAMILY_MEANING[family(finding)]


def advice(finding):
    return KIND_ADVICE.get(finding.get("kind", "")) or ADVICE[family(finding)]


def group_of(label):
    """critical and high are shown together as High."""
    return "high" if label in ("critical", "high") else label if label in ("medium", "low") else "info"


def all_strings():
    """Every string this module owns, for the test that scans them for the words the UI must not use."""
    out = []
    for name in ("KIND_LABEL", "STATUS_LABEL", "MEANING", "FAMILY_MEANING", "ADVICE", "STATUS_REASON", "POSTURE_CHECK_LABEL",
                 "PART_LABEL", "VERDICT_LABEL", "POSTURE_STATUS_TEXT", "POSTURE_REASON_TEXT", "REASON_TEXT", "ADV_STATUS_TEXT",
                 "RULE_PLAIN", "FLAG_PLAIN", "EXPOSURE_TEXT", "UPLOAD_PROGRESS_TEXT", "NOT_BASELINED_TEXT", "CATEGORY_LABEL"):
        out += [str(v) for v in globals()[name].values()]
    out.append(BASE_REASON)
    out += [reason_text(r) for r in list(_RULE_TEXT) + ["base"] + list(STATUS_REASON)]
    out += [reason_text(r[0]) for r in scoring.RULES]
    return out

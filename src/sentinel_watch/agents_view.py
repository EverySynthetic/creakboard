"""AI agents view: one card per local AI tool, from footprints Creakboard already collects.

THE_LINE: configs, permissions, hooks, MCP, listeners, key *presence*. Never conversations.
The owner sees the same cards as an AI connected through Creakboard. Read-only.
"""
from __future__ import annotations

import json
import os
import stat

from .common import clean, nt_regular

ONE_LINER = "Creakboard sees what this agent left on the machine, not what it said."
FULL_TRUST = ("YOU'VE GIVEN THIS AGENT FULL TRUST: IT CAN ACT WITHOUT ASKING. "
              "Here is what it did with it.")
BANNED_WORDS = ("dangerous", "unsafe", "safe")

CLIENT_TITLE = {
    "claude-code": "Claude Code",
    "claude-desktop": "Claude Desktop",
    "cursor": "Cursor",
    "vscode": "VS Code Copilot",
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "grok": "Grok",
    "agy": "agy",
    "windsurf": "Windsurf",
    "continue": "Continue",
    "ollama": "Ollama",
    "lmstudio": "LM Studio",
    "agents": "Shared agent skills",
    "attack-tool": "Automatic attack tool",
}

CLIENT_ALIAS = {
    "attack-tool": "attack-tool",
    "claude": "claude-code",
    "claude-code": "claude-code",
    "claude-desktop": "claude-desktop",
    "cursor": "cursor",
    "vscode": "vscode",
    "copilot": "vscode",
    "codex": "codex",
    "gemini": "gemini",
    "grok": "grok",
    "agy": "agy",
    "windsurf": "windsurf",
    "codeium": "windsurf",
    "continue": "continue",
    "ollama": "ollama",
    "lmstudio": "lmstudio",
    "lm-studio": "lmstudio",
    "agents": "agents",
}

PATH_HINTS = (
    ("claude-desktop", ("claude_desktop_config", "/claude/", "\\claude\\", "application support/claude")),
    ("claude-code", (".claude.json", ".claude/", "/.claude", "\\.claude")),
    ("cursor", (".cursor/", "/.cursor", "\\.cursor", "roaming/cursor")),
    ("vscode", ("/code/user/", "\\code\\user\\", ".vscode/", "copilot")),
    ("codex", (".codex/", "/.codex", "\\.codex")),
    ("gemini", (".gemini/", "/.gemini", "\\.gemini")),
    ("grok", (".grok/", "/.grok", "\\.grok", "/grok/")),
    ("agy", (".agy/", "/.agy", "\\.agy")),
    ("windsurf", ("windsurf", ".codeium/")),
    ("continue", (".continue/", "/.continue", "\\.continue")),
    ("lmstudio", ("lmstudio", "lm studio", "lm-studio")),
    ("ollama", ("ollama",)),
)

PROCESS_CLIENT = (
    ("ollama", "ollama"),
    ("lmstudio", "lm-studio"),
    ("lmstudio", "lmstudio"),
    ("grok", "grok"),
)

WINDOW_KINDS = ("agent_config", "agent_permission", "agent_hook", "agent_component", "mcp_server",
                "ssh_key", "scheduled", "startup")
FULL_TRUST_SETTINGS = {
    "skipDangerousModePermissionPrompt", "dangerouslySkipPermissions",
    "autoAccept", "yolo",
}
FULL_TRUST_PAIRS = {
    ("defaultMode", "bypassPermissions"), ("defaultMode", "dontAsk"),
    ("approval_policy", "never"), ("sandbox_mode", "danger-full-access"),
    ("approvalMode", "yolo"),
}
OPEN_ADDRS = {"0.0.0.0", "::", "::0", "*", "unspecified"}

CARD_CAP = 40
LINE_CAP = 20
TIMELINE_CAP = 12
TEXT = 240
RESULT_MAX = 200_000


def _canon(client):
    c = str(client or "").strip().lower()
    return CLIENT_ALIAS.get(c, c.replace("_", "-") if c else "")


def _title_of(cid):
    return CLIENT_TITLE.get(cid, cid.replace("-", " ").title() or "AI tool")


def _client_from_path(text):
    blob = str(text or "").replace("\\", "/").lower()
    for cid, hints in PATH_HINTS:
        if any(h.replace("\\", "/").lower() in blob for h in hints):
            return cid
    return ""


def _client_of_fact(fact):
    if not isinstance(fact, dict):
        return ""
    c = _canon(fact.get("client"))
    if c:
        return c
    return _client_from_path(fact.get("file") or fact.get("path") or fact.get("name") or "")


def _client_of_finding(f):
    if not isinstance(f, dict):
        return ""
    fact = f.get("fact") if isinstance(f.get("fact"), dict) else {}
    c = _client_of_fact(fact)
    if c:
        return c
    files = f.get("files") or []
    blob = " ".join([str(f.get("title") or ""), str(f.get("detail") or "")] + [str(x) for x in files])
    return _client_from_path(blob)


def _client_of_listener(lis):
    if not isinstance(lis, dict) or lis.get("status") == "not_visible":
        return ""
    proc = str(lis.get("process") or lis.get("name") or "").lower()
    for cid, needle in PROCESS_CLIENT:
        if needle in proc:
            return cid
    port = lis.get("port")
    if port == 11434:
        return "ollama"
    if port in (1234, 1235):
        return "lmstudio"
    return ""


def _is_open_addr(addr):
    a = str(addr or "").split("%", 1)[0].lower()
    if a in OPEN_ADDRS:
        return True
    if a.startswith("::ffff:0.0.0.0"):
        return True
    return False


def _loud_perm(setting, value):
    s = str(setting or "").split()[-1]
    v = str(value or "").strip().lower()
    pair = (s, str(value or "").strip())
    pair_l = (s, v)
    if "skip" in s.lower() or "bypass" in v or v == "dontask" or "skip-permissions" in v or "skip_permissions" in v:
        return "SKIP-PERMISSIONS"
    if "always-approve" in v or "always_approve" in v:
        return "ALWAYS-APPROVE"
    if s in ("yolo", "autoAccept") or v in ("yolo",) or "auto-approve" in v or "auto_approve" in v:
        return "AUTO-APPROVE"
    if pair in FULL_TRUST_PAIRS or pair_l in FULL_TRUST_PAIRS or s in FULL_TRUST_SETTINGS:
        return "ALWAYS-APPROVE"
    return ""


def _cmd_line(command, args):
    parts = [str(command or "")] + [str(a) for a in (args or [])]
    return clean(" ".join(p for p in parts if p), TEXT)


def _mcp_line(fact):
    name = clean(fact.get("name") or "server", 80)
    cmd = _cmd_line(fact.get("command"), fact.get("args"))
    risk = set(fact.get("risk") or [])
    pin = ""
    if "unpinned_package" in risk:
        pin = " (not pinned)"
    elif os.path.basename(str(fact.get("command") or "")).lower() in ("npx", "bunx", "pnpx", "uvx", "pipx", "docker", "podman"):
        pin = " (pinned)"
    extra = []
    if "npx_y" in risk:
        extra.append("NPX -Y")
    if "shell" in risk:
        extra.append("SHELL")
    tail = (" [" + ", ".join(extra) + "]") if extra else ""
    if cmd:
        return f"MCP server {name} starts: {cmd}{pin}{tail}"
    url = " ".join(x for x in (fact.get("url_scheme"), fact.get("url_host")) if x)
    return f"MCP server {name}" + (f" at {clean(url, 120)}" if url else "") + pin + tail


def _hook_line(fact):
    ev = clean(fact.get("event") or "hook", 40)
    cmd = clean(fact.get("command") or "", TEXT)
    return f"Hook {ev} runs: {cmd}" if cmd else f"Hook {ev}"


SETTING_WORDS = {
    "skipDangerousModePermissionPrompt": "skip-permissions prompt",
    "dangerouslySkipPermissions": "skip-permissions",
    "enableAllProjectMcpServers": "all-project MCP servers",
    "defaultMode": "default mode",
    "permission_mode": "mode",
    "approval_policy": "approval policy",
    "sandbox_mode": "sandbox mode",
    "approvalMode": "approval mode",
    "autoAccept": "auto-accept",
    "yolo": "yolo",
}


def _plain_setting(setting):
    s = str(setting or "")
    key = s.split()[-1] if s.split() else s
    named = SETTING_WORDS.get(key)
    if named:
        prefix = s[: -len(key)].strip() if key and s.endswith(key) else ""
        return ((prefix + " " + named).strip() if prefix else named)
    out = clean(s, 60)
    for w in ("dangerous", "Dangerous", "DANGEROUS", "unsafe", "Unsafe", "UNSAFE"):
        out = out.replace(w, "")
    return " ".join(out.split()) or "setting"


def _perm_line(fact):
    setting = _plain_setting(fact.get("setting") or "")
    value = clean(fact.get("value") or "", 80)
    return f"Permission {setting}: {value}".strip(": ")


def _gateway_line(fact):
    host = clean(fact.get("value") or "", 80)
    return {"own": f"Sends its requests to {host}",
            "local": f"Sends its requests to this computer ({host})",
            "third": f"Sends its requests to {host}, not the maker's own server",
            "proxy": f"Sends its internet traffic through {host}",
            "proxy_local": f"Sends its internet traffic through this computer ({host})"}.get(fact.get("gateway"), f"Sends its requests to {host}")


def _listener_line(lis):
    proto = clean(lis.get("protocol") or "tcp", 8)
    addr = clean(lis.get("address") or "", 64)
    port = lis.get("port")
    proc = clean(lis.get("process") or lis.get("name") or "", 40)
    where = f"{proto} {addr}:{port}"
    if proc and proc != "not_visible":
        where += f" ({proc})"
    if _is_open_addr(addr):
        return f"Network listener {where}  LISTENS ON 0.0.0.0"
    return f"Network listener {where}"


def _scrub(text):
    out = str(text or "")
    for w in ("dangerous", "Dangerous", "DANGEROUS", "unsafe", "Unsafe", "UNSAFE"):
        out = out.replace(w, "")
    return " ".join(out.split())


def _timeline_item(f):
    kind = clean(f.get("kind") or "", 40)
    status = clean(f.get("status") or "", 16)
    title = _scrub(clean(f.get("title") or kind, TEXT))
    return {"kind": kind, "status": status, "title": title}


def _new_card(cid):
    return {
        "id": cid,
        "title": _title_of(cid),
        "full_trust": False,
        "full_trust_text": "",
        "loud": [],
        "can_do": [],
        "timeline": [],
        "one_liner": ONE_LINER,
        "key_set": False,
    }


def _add_loud(card, token):
    if token and token not in card["loud"]:
        card["loud"].append(token)


def _facts_of(agents):
    if not isinstance(agents, dict):
        return []
    out = []
    for key in ("mcp", "agent_settings", "secrets", "agent_components"):
        rows = agents.get(key) or []
        if isinstance(rows, list):
            out.extend(f for f in rows if isinstance(f, dict) and f.get("status") != "not_visible")
    return out


def build_cards(agents, findings=None, listeners=None):
    """Assemble one card per AI tool from collect_agents output plus listeners and last-report findings."""
    cards = {}

    def card(cid):
        if not cid:
            return None
        if cid not in cards:
            cards[cid] = _new_card(cid)
        return cards[cid]

    repo_notes = {}
    for fact in _facts_of(agents):
        cid = _client_of_fact(fact)
        if not cid:
            continue
        c = card(cid)
        kind = fact.get("kind")
        if kind == "mcp_server":
            line = _mcp_line(fact)
            c["can_do"].append(line)
            risk = set(fact.get("risk") or [])
            if "npx_y" in risk:
                _add_loud(c, "NPX -Y")
            if "shell" in risk:
                _add_loud(c, "SHELL")
        elif kind == "agent_hook":
            c["can_do"].append(_hook_line(fact))
            if "shell" in (fact.get("risk") or []):
                _add_loud(c, "SHELL")
        elif kind == "agent_permission" and fact.get("gateway"):
            c["can_do"].append(_gateway_line(fact))
            if fact.get("gateway") == "third":
                _add_loud(c, "SENDS TO ANOTHER SERVER")
        elif kind == "agent_permission":
            c["can_do"].append(_perm_line(fact))
            token = _loud_perm(fact.get("setting"), fact.get("value"))
            if token:
                _add_loud(c, token)
                c["full_trust"] = True
        elif kind == "agent_component":
            name = clean(fact.get("name") or fact.get("category") or "add-on", 80)
            risk = set(fact.get("risk") or [])
            if "attack_harness" in risk:
                c["can_do"].append(f"Attack tool found: {name}")
                _add_loud(c, "ATTACK TOOL FOUND")
            elif "repo_instructions" in risk:
                repo_notes.setdefault(cid, []).append(name)       # one summary line per card, not one per project
            else:
                c["can_do"].append(f"Add-on present: {name}")
        elif kind == "config_secret":
            c["key_set"] = True
            _add_loud(c, "A KEY IS SET")
        elif kind == "agent_config":
            c["can_do"].append("Settings file present (" + clean(fact.get("reason") or "unparseable", 40) + ")")

    for cid, names in repo_notes.items():
        shown = ", ".join(sorted(set(names))[:3]) + (f" and {len(set(names)) - 3} more" if len(set(names)) > 3 else "")
        card(cid)["can_do"].append(f"Instructions from downloaded projects ({len(set(names))}): {shown}")

    for lis in listeners or []:
        if not isinstance(lis, dict) or lis.get("status") == "not_visible":
            continue
        cid = _client_of_listener(lis)
        if not cid:
            continue
        c = card(cid)
        c["can_do"].append(_listener_line(lis))
        if _is_open_addr(lis.get("address")):
            _add_loud(c, "LISTENS ON 0.0.0.0")

    leftover = []
    for f in findings or []:
        if not isinstance(f, dict) or f.get("kind") not in WINDOW_KINDS:
            continue
        item = _timeline_item(f)
        cid = _client_of_finding(f)
        if cid and cid in cards:
            cards[cid]["timeline"].append(item)
        elif cid:
            card(cid)["timeline"].append(item)
        else:
            leftover.append(item)

    # Unattributed footprints only make sense next to a real AI tool. With none on the machine, a Windows task such as
    # QueueReporting showed up under "AI agents" (0.6.4 VM run); it is still in the main list of changes.
    if leftover and cards:
        other = card("other")
        other["title"] = "Other footprints in this window"
        other["timeline"].extend(leftover)

    out = []
    for cid in sorted(cards, key=lambda k: (k == "other", _title_of(k).lower(), k)):
        c = cards[cid]
        if c["full_trust"]:
            c["full_trust_text"] = FULL_TRUST
        if c["key_set"] and "A key is set" not in c["can_do"] and "a key is set" not in " ".join(c["can_do"]).lower():
            c["can_do"].append("A key is set")
        c["can_do"] = c["can_do"][:LINE_CAP]
        c["timeline"] = c["timeline"][:TIMELINE_CAP]
        c["loud"] = c["loud"][:12]
        c.pop("key_set", None)
        out.append(c)
        if len(out) >= CARD_CAP:
            break
    return out


def summary_dict(cards):
    return {
        "one_liner": ONE_LINER,
        "cards": cards,
        "count": len(cards),
    }


def collect_view(root="/", findings=None, state=None):
    """Live collect (read-only) plus optional last-report timeline."""
    from . import agent_collectors as AC
    from . import collectors
    from . import scan as scan_mod
    facts = AC.collect_agents(root)
    data = {"listeners": collectors.listeners(root)}
    scan_mod._apply_windows(data, root)
    if findings is None:
        findings = findings_from_state(state)
    cards = build_cards(facts, findings=findings or [], listeners=data.get("listeners") or [])
    return summary_dict(cards)


def findings_from_state(state):
    if not state:
        return []
    path = os.path.join(state, "last_report.json")
    try:
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, RESULT_MAX):
                return []
        elif not stat.S_ISREG(st.st_mode) or st.st_size > RESULT_MAX:
            return []
        with open(path, "rb") as fh:
            data = json.loads(fh.read(RESULT_MAX + 1).decode("utf-8"))
        if not isinstance(data, dict):
            return []
        rows = data.get("findings") or []
        return [f for f in rows if isinstance(f, dict)][:500]
    except (OSError, ValueError, RecursionError, UnicodeError):
        return []


def render_text(view):
    """Plain-text cards for `creakboard agents`."""
    cards = (view or {}).get("cards") if isinstance(view, dict) else view
    cards = cards or []
    lines = ["AI agents", ONE_LINER, ""]
    if not cards:
        lines.append("No AI tools found from the configs Creakboard already watches.")
        return "\n".join(lines) + "\n"
    for c in cards:
        lines.append(c.get("title") or c.get("id") or "AI tool")
        loud = c.get("loud") or []
        if loud:
            lines.append("  " + "  ".join(loud))
        if c.get("full_trust"):
            lines.append("  " + FULL_TRUST)
        for item in c.get("can_do") or []:
            lines.append("  - " + item)
        tl = c.get("timeline") or []
        if tl:
            lines.append("  Since the baseline:")
            for t in tl:
                st = t.get("status") or ""
                title = t.get("title") or t.get("kind") or ""
                if st and title.lower().startswith(st.lower()):
                    st = ""                                          # no "changed Changed scheduled: ..."
                lines.append("    * " + " ".join(x for x in (st, title) if x))
        elif c.get("full_trust"):
            lines.append("  No changes since the baseline are in the last report.")
        lines.append("  " + ONE_LINER)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def contains_banned(text):
    blob = str(text or "").lower()
    return any(w in blob for w in BANNED_WORDS)


def cli(a, state):
    """`creakboard agents [--json]`: read-only. Does not write the state folder."""
    view = collect_view(getattr(a, "root", "/") or "/", state=state)
    if getattr(a, "json", False):
        print(json.dumps(view, ensure_ascii=True))
    else:
        print(render_text(view), end="")
    return 0

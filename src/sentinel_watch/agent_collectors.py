"""Creakboard stage C collectors: what AI agents and their tooling leave behind on a machine. Standard library only.

Same rules as stage A: every function takes a `root` (tests pass a fake tree), returns plain-fact dicts, reads only (never
executes, never writes, never follows a symlink, caps everything), and says `not_visible` when it cannot see rather than
"clean". Everything read is DATA from a possibly hostile machine.

Secrets: a secret VALUE is never put in a fact. Environment variables are reported by KEY NAME only, command lines and
shell lines pass through redact_text(), and secret-looking config values are reported as file + key path + a short
fingerprint (sha256, first 8 hex). A parse failure never carries the parser's message (only a fixed reason word).
"""
from __future__ import annotations

import hashlib
import ipaddress
import itertools
import json
import os
import re
import stat
import tomllib
from urllib.parse import urlsplit

from .baseline import AGENT_SOURCES  # noqa: F401  (the source names collect_agents returns)
from .common import CAPS, _walk, clean, decode_text, file_key, home_gaps, homes, is_reparse, list_dir, name, open_read, rel_join, strip_controls

ACAPS = {
    "config_bytes": 2_000_000, "json_depth": 40, "json_nodes": 100_000, "servers": 200, "args": 30, "arg_chars": 200,
    "env_keys": 50, "rules": 300, "hooks": 100, "text": 300, "repo_dirs": 20000, "repo_entries": 20000, "repo_depth": 4, "repos": 200,
    "tree_entries": 2000, "tree_depth": 6, "hash_files": 200, "hash_bytes": 1_000_000, "scripts_listed": 10,
    "rc_bytes": 200_000, "rc_lines": 100, "rc_line_chars": 200, "hook_bytes": 1_000_000, "packages": 500, "key_chars": 150,
    "toml_depth": 40,
}

# (client, path relative to a home directory, kind of file)
MCP_FILES = (
    ("claude-code", ".claude.json"), ("claude-code", ".claude/settings.json"), ("claude-code", ".claude/settings.local.json"),
    ("claude-desktop", ".config/Claude/claude_desktop_config.json"),
    ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("codex", ".codex/config.toml"), ("cursor", ".cursor/mcp.json"), ("gemini", ".gemini/settings.json"),
    ("windsurf", ".codeium/windsurf/mcp_config.json"),
    ("continue", ".continue/config.json"), ("vscode", ".config/Code/User/mcp.json"),
)
SETTINGS_FILES = (("claude-code", ".claude/settings.json"), ("claude-code", ".claude/settings.local.json"),
                  ("claude-code", ".claude.json"), ("codex", ".codex/config.toml"), ("gemini", ".gemini/settings.json"),
                  ("grok", ".grok/config.toml"), ("grok", ".grok/auth.json"),
                  ("agy", ".agy/config.json"), ("agy", ".agy/settings.json"),
                  ("lmstudio", ".lmstudio/settings.json"))
WIN_MCP_FILES = (
    ("claude-desktop", "AppData/Roaming/Claude/claude_desktop_config.json"),
    ("vscode", "AppData/Roaming/Code/User/mcp.json"),
    ("cursor", "AppData/Roaming/Cursor/User/mcp.json"),
    ("lmstudio", "AppData/Roaming/LM Studio/settings.json"),
    ("grok", "AppData/Roaming/Grok/config.toml"),
)
REPO_FILES = (("claude-code", ".mcp.json"), ("vscode", ".vscode/mcp.json"), ("cursor", ".cursor/mcp.json"),
              ("claude-code", ".claude/settings.json"), ("claude-code", ".claude/settings.local.json"))
COMPONENT_DIRS = ((".claude", ("skills", "plugins", "agents", "commands")), (".codex", ("skills", "prompts")),
                  (".cursor", ("rules",)), (".gemini", ("extensions", "commands")), (".agents", ("skills",)))
# Conversation stores Creakboard never reads (docs/THE_LINE.md: footprints yes, chats no).
# Paths are relative to a home directory. Configs, MCP servers, hooks, skills stay in the tables above.
CONVERSATION_STORES = (
    ".claude/projects",                 # Claude Code session jsonl
    ".claude/history.jsonl",
    ".claude/file-history",
    ".cursor/chats",
    ".cursor/ai-tracking",
    ".continue/sessions",
    ".continue/dev_data",
    ".codex/sessions",
    ".codex/history.jsonl",
    ".config/Code/User/globalStorage/github.copilot-chat",
    ".config/Cursor/User/globalStorage/state.vscdb",
    "Library/Application Support/Claude/IndexedDB",
    "Library/Application Support/Claude/Local Storage",
    "Library/Application Support/Claude/Session Storage",
    "Library/Application Support/Cursor/User/workspaceStorage",
    "Library/Application Support/Cursor/User/globalStorage",
    "Library/Application Support/Code/User/globalStorage/github.copilot-chat",
    "Library/Application Support/com.openai.chat",
    "AppData/Roaming/Claude/IndexedDB",
    "AppData/Roaming/Claude/Local Storage",
    "AppData/Roaming/Cursor/User/workspaceStorage",
    "AppData/Roaming/Cursor/User/globalStorage",
    "AppData/Roaming/Code/User/globalStorage/github.copilot-chat",
    ".grok/sessions",
    ".grok/memory",
    ".grok/memory-v2",
)


def is_conversation_store(rel):
    """True if `rel` (posix, maybe under a home) is a chat/prompt/conversation store, not a footprint."""
    p = str(rel or "").replace("\\", "/").lstrip("/")
    for store in CONVERSATION_STORES:
        if p == store or p.startswith(store + "/") or p.endswith("/" + store):
            return True
        if f"/{store}/" in f"/{p}/":
            return True
    return False
RC_FILES = (".bashrc", ".bash_profile", ".zshrc", ".zshenv", ".zprofile", ".profile", ".config/fish/config.fish")
GIT_GLOBAL = (".gitconfig", ".config/git/config")
NPM_ROOTS = (".npm-global/lib/node_modules", ".local/lib/node_modules", "usr/lib/node_modules", "usr/local/lib/node_modules")
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")
SKIP_DIRS = {"node_modules", ".cache", ".npm", ".cargo", ".rustup", ".steam", "snap", ".venv", "venv", "__pycache__", ".git",
             ".local", ".mozilla", ".config", ".var", ".gradle", ".m2", "Trash", ".grok"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"}
RUNNERS = {"npx", "bunx", "pnpx"}
SCRIPT_EXT = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd", ".fish")

# ------------------------------------------------------------------ secrets: names, formats, redaction
SECRET_KEY = re.compile(r"secret|token|passw|credential|api[_-]?key|apikey|private[_-]?key|authorization|auth[_-]?key|bearer", re.I)
REFERENCE_KEY = re.compile(r"(_env|_env_var|envvar|_file|_path|_url)$", re.I)
SECRET_FORMAT = re.compile(
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")
# A double-quoted value may contain an escaped quote. \"(?:\\.|[^\"\\])*\" keeps the tail; \"[^\"]*\" does not.
_DQ = r'"(?:\\.|[^"\\])*"'
_QVAL = _DQ + r"|'[^']*'|\S+"
# Flag names: secret/token/passw/api_key/credential/auth/bearer/private_key with -, _, or .
# Bare pass/key/pwd are Windows-only (they match --bypass, --keyboard, keyring, passwd-sync).
_FLAG_KW = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key"
_FLAG_NAME = r"[a-z0-9_.-]*"
_ASSIGN = re.compile(r"(?i)([A-Za-z0-9_.-]*(?:secret|token|passw|credential|api[_-]?key|apikey|private[_-]?key|authorization|auth[_-]?key|bearer)[A-Za-z0-9_.-]*)(\s*[=:]\s*)(" + _QVAL + r")")
_OPTION = re.compile(
    r"(?i)(--?" + _FLAG_NAME + r"(?:" + _FLAG_KW + r")" + _FLAG_NAME + r")"
    r"(\s*[:=]\s*|\s+)(?!-)(" + _QVAL + r")"
)
# Windows slash switches and whole-word --pass/--key/--pwd. Token-start / so /opt/passwd-sync is not a switch.
_WIN_OPTION = re.compile(
    r"(?i)(?<!\S)(/" + _FLAG_NAME + r"(?:" + _FLAG_KW + r"|pwd|pass|key)" + _FLAG_NAME +
    r"|(?:--?|/)(?:pwd|pass|key))\b"
    r"(\s*[:=]\s*|\s+)(?!-)(" + _QVAL + r")"
)
_FISH_SET_SECRET = re.compile(r"(?i)\b(set\s+(?:-[a-z]+\s+)*[A-Za-z0-9_]*(?:secret|token|passw|credential|api_?key|private_?key|auth)[A-Za-z0-9_]*)(\s+)(" + _QVAL + r")")
_SCHEME = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@")
NOT_A_SECRET = re.compile(r"^(\d[\d._:/ -]*|\d{4}-\d{2}-\d{2}[T ].*|v?\d+\.\d+\.\d+.*)$")
PLACEHOLDER = re.compile(r"^\s*(\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$\(.*\)|`.*`|<[^>]*>|\{\{.*\}\}|%[^%]+%|)\s*$")
RISK_TEXT = (
    ("curl_pipe_sh", re.compile(r"(curl|wget)[^|;&]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)),
    ("dev_tcp", re.compile(r"/dev/(tcp|udp)/|\bnc\s+-\S*e\b|\bsocat\b[^|]{0,100}\bexec", re.I)),
    ("base64_decode", re.compile(r"base64\s+(-d|--decode)|\beval\b.{0,40}\$\(\s*(curl|wget)", re.I)),
    ("remote_fetch", re.compile(r"\b(curl|wget)\b", re.I)),
)


def redact_text(text):
    """A command or shell line with secret-looking values replaced. Names stay visible; values never do.

    Linux-shared. Windows slash switches and bare --pass/--key/--pwd go through redact_windows_text.
    """
    s = str(text)
    s = _USERINFO.sub(r"\1<redacted>@", s)
    s = _SCHEME.sub(lambda m: m.group(1) + " <redacted>", s)
    s = _FISH_SET_SECRET.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)
    s = _ASSIGN.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)
    s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)
    return SECRET_FORMAT.sub("<redacted>", s)


def redact_windows_text(text):
    """Linux redact_text plus Windows /password and whole-word --pass/--key/--pwd."""
    s = redact_text(text)
    return _WIN_OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)


def redact_display(text, limit, windows=False):
    """Drop controls (no space), redact secrets, then cap. Redacting first, or replacing controls with spaces, leaks."""
    red = redact_windows_text if windows else redact_text
    return clean(red(strip_controls(text)), limit)


_SECRET_OPTION_ONLY = re.compile(r"(?i)^--?" + _FLAG_NAME + r"(?:" + _FLAG_KW + r")" + _FLAG_NAME + r"$")


def redact_args(args, limit):
    """Redact an argument LIST: the value after a bare secret-looking option is a separate element, so it needs the context."""
    out, hide = [], False
    for a in args:
        out.append("<redacted>" if hide else _text(a, limit))
        hide = not hide and bool(_SECRET_OPTION_ONLY.match(str(a)))
    return out


def fingerprint(value):
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:8]


def _nm(x):
    """A display name built from file content: redacted like any other text, then cleaned as a name."""
    return redact_display(x, CAPS["name_chars"])


def _text(x, limit=None):
    return redact_display(x, ACAPS["text"] if limit is None else limit)


def risk_of_text(text):
    return [rid for rid, rx in RISK_TEXT if rx.search(str(text))]


def _nv(kind, source, reason):
    return {"kind": kind, "status": "not_visible", "source": name(source), "reason": clean(reason, 40)}


_CALL_HOMES = None


def _chosen_homes(home_pairs):
    """An explicit list wins. collect_agents may also set _CALL_HOMES so the old call lines stay intact."""
    return _CALL_HOMES if home_pairs is None else home_pairs


def _homes_for(root, home_pairs):
    """homes(root) unless the caller passed Windows profile pairs. None keeps the Linux list."""
    chosen = _chosen_homes(home_pairs)
    return homes(root) if chosen is None else chosen


def _home_nvs(kind, root):
    return [_nv(kind, rel, reason) for rel, reason in home_gaps(root)]


def _rel(home, sub):
    return f"{home}/{sub}"


# ------------------------------------------------------------------ safe reading and parsing
def _read(root, rel, limit):
    """('ok', text, st, digest) | ('absent', None, None, None) | ('not_visible', reason, None, None) | ('unparseable', reason, st, digest).
    digest is sha256 of the bytes actually hashed (the file, or the first `limit` bytes if too large)."""
    status, cur, st = _walk(root, rel)
    if status == "absent":
        return "absent", None, None, None
    if status != "ok":
        return "not_visible", cur, None, None
    if not stat.S_ISREG(st.st_mode):
        return "not_visible", "not_regular", None, None
    fd = None
    try:
        fd = open_read(cur)
        data = os.read(fd, limit + 1)
    except OSError:
        return "not_visible", "unreadable", None, None
    finally:
        if fd is not None:
            os.close(fd)
    digest = hashlib.sha256(data[:limit] if len(data) > limit else data).hexdigest()
    if len(data) > limit:
        return "unparseable", "too_large", st, digest
    try:
        return "ok", decode_text(data), st, digest
    except UnicodeDecodeError:
        return "unparseable", "invalid_utf8", st, digest


class _DuplicateKey(ValueError):
    pass


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise _DuplicateKey()
        d[k] = v
    return d


def _shape_ok(obj):
    """Iterative depth and node check, so a hostile document cannot exhaust the stack or the clock."""
    stack, nodes = [(obj, 1)], 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > ACAPS["json_depth"] or nodes > ACAPS["json_nodes"]:
            return False
        if isinstance(cur, dict):
            stack.extend((v, depth + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, depth + 1) for v in cur)
    return True


def parse_config(text, fmt):
    """('ok', obj) | ('unparseable', reason). The reason is a fixed word: the parser's message could echo file content."""
    try:
        obj = json.loads(text, object_pairs_hook=_pairs) if fmt == "json" else tomllib.loads(text)
    except RecursionError:
        return "unparseable", "too_deep"
    except _DuplicateKey:
        return "unparseable", "duplicate_key"
    except ValueError:                      # JSONDecodeError and TOMLDecodeError are ValueErrors
        return "unparseable", "syntax"
    except MemoryError:
        return "unparseable", "too_large"
    if not isinstance(obj, dict):
        return "unparseable", "not_an_object"
    if not _shape_ok(obj):
        return "unparseable", "too_complex"
    return "ok", obj


def load_config(root, rel, client):
    """(fact_or_None, obj_or_None, st). `fact` is an `agent_config` fact when the file is unreadable or unparseable."""
    status, text, st, digest = _read(root, rel, ACAPS["config_bytes"])
    if status == "absent":
        return None, None, None
    if status == "not_visible":
        return _nv("agent_config", rel, text), None, None
    if status == "unparseable":
        return _unparseable(rel, client, text, digest), None, st
    pstatus, obj = parse_config(text, "toml" if rel.endswith(".toml") else "json")
    if pstatus != "ok":
        return _unparseable(rel, client, obj, digest), None, st
    return None, obj, st


def _unparseable(rel, client, reason, digest=""):
    return {"kind": "agent_config", "file": name(rel), "file_key": file_key(rel), "client": client, "name": name(os.path.basename(rel)), "state": "unparseable", "reason": clean(reason, 40), "sha256": digest or ""}


# ------------------------------------------------------------------ 1. MCP servers
AMBIGUOUS_HOST = "(ambiguous address)"


def _host_of(url):
    """(scheme, host) the way the URL standard reads it (Node, browsers, curl): the authority ends at the first / ? # or backslash, the user:password part
    ends at the LAST @ in it, tabs and newlines are ignored. Found 2026-11-04 (Gem's review): the old pattern let https://evil.example?@api.anthropic.com
    read as api.anthropic.com, and left a password fragment in the host when the password held an @."""
    s = re.sub(r"[\t\r\n]", "", str(url))
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):[/\\]{2}([^/?#\\]*)", s)
    if not m:
        return ("", "")
    auth = m.group(2).rsplit("@", 1)[-1]
    host = (auth[1:].split("]", 1)[0] if auth.startswith("[") else auth.split(":", 1)[0]).lower().rstrip(".")
    # A second opinion, how RFC 3986 clients (Python, curl) read the same text. Browsers and Node treat a backslash like a slash, curl and Python
    # do not, so `https://api.anthropic.com\\@evil.example` is api.anthropic.com to one and evil.example to the other. Where they disagree there is no
    # honest host to show, and it must never read as the maker's own server or as this computer (Opus's review, 2026-11-04).
    try:
        rfc = (urlsplit(s).hostname or "").rstrip(".")
    except ValueError:
        rfc = None
    if rfc != host:
        return (m.group(1).lower(), AMBIGUOUS_HOST)
    return (m.group(1).lower(), host)


def _is_local(host):
    """This computer only. `127.` must be a real loopback ADDRESS (127.evil.example is not local), and no host at all is not local either."""
    host = (host or "").rstrip(".")
    if not host:
        return False
    if host in ("localhost", "::1") or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# ------------------------------------------------------------------ gateways: where does this tool send your prompts?
# A base-URL setting decides which company's server receives every prompt, file and key the tool sends. Only the HOST is kept (no path, no query,
# no user:password, never the token). Maker's own host or this computer = fine; anyone else = the owner should know. A proxy is a lesser, common case.
GATEWAY_KEYS = {"ANTHROPIC_BASE_URL": ("api.anthropic.com",), "OPENAI_BASE_URL": ("api.openai.com", "openai.azure.com"),
                "OPENAI_API_BASE": ("api.openai.com", "openai.azure.com"), "GOOGLE_GEMINI_BASE_URL": ("googleapis.com",)}
PROXY_KEYS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")


HOST_SHAPE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")


def _host_shaped(host):
    if HOST_SHAPE.match(host):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def gateway_class(key, value, shell=False):
    """(host, cls) with cls one of own | local | third | unknown | proxy_local | proxy. Never returns anything but a host-shaped, redacted host or a fixed label.
    shell=True: the value comes from a shell startup file, where $VARIABLE and $(command) really are expanded."""
    s = str(value).strip().strip("'\"")
    proxy = key in PROXY_KEYS
    third = "proxy" if proxy else "third"
    if "$(" in s or "`" in s:
        return ("(set by a command)", third) if shell else ("(set by a variable)", "unknown")
    if s.startswith("$") or "${" in s:
        return "(set by a variable)", "unknown"
    scheme, host = _host_of(s)
    if not scheme:                                      # a base URL needs a scheme; a bare token pasted here is never shown
        return "(unreadable address)", third
    if host == AMBIGUOUS_HOST:
        return host, third
    if not host or not _host_shaped(host):
        return "(unreadable address)", third
    shown = _text(host, 80)
    if proxy:
        return shown, ("proxy_local" if _is_local(host) else "proxy")
    if _is_local(host):
        return shown, "local"
    for own in GATEWAY_KEYS.get(key, ()):
        if host == own or host.endswith("." + own):
            return shown, "own"
    return shown, "third"


def _gateway_risk(cls):
    return {"third": ["gateway_redirect"], "proxy": ["proxy_set"]}.get(cls, [])


def _gateway_from(rel, client, obj):
    env = obj.get("env") if isinstance(obj.get("env"), dict) else {}
    parts, facts = rel.replace("\\", "/").split("/"), []
    project = not ((parts[0] == "home" and len(parts) <= 4) or (parts[0] == "root" and len(parts) <= 3))
    for key in sorted(k for k in env if isinstance(k, str))[: ACAPS["env_keys"]]:
        if (key in GATEWAY_KEYS or key in PROXY_KEYS) and isinstance(env[key], str) and env[key].strip():
            host, cls = gateway_class(key, env[key])
            risk = _gateway_risk(cls) + (["project_scope"] if project and cls in ("third", "proxy") else [])
            f = _perm(rel, client, f"env {key}", host, risk)
            f["gateway"] = cls
            facts.append(f)
    return facts


def _rc_gateways(active):
    """Gateway settings exported in a shell startup file: [(key, host, cls)]. Hosts only."""
    got = []
    for ln in active:
        a = _assignment(ln)
        if a and a[0] in GATEWAY_KEYS and a[1]:
            host, cls = gateway_class(a[0], a[1], shell=True)
            got.append((a[0], host, cls))
    return got[:10]


def _first_package(args):
    for a in args:
        if not a.startswith("-"):
            return a
    return ""


def _pinned(spec):
    """True for name@1.2.3 / name==1.2.3 / image@sha256:...; false for a bare name, @latest, ranges, ^ ~ *."""
    spec = spec.strip()
    if "==" in spec:
        return True
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    ver = body.split("@", 1)[1]
    return bool(ver) and ver not in ("latest", "next", "*") and not ver[0] in "^~<>*"


DOCKER_VALUE_OPTS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user", "--network", "--entrypoint",
                     "--mount", "-l", "--label", "--env-file", "--platform", "--add-host", "--cap-add", "--memory", "-m", "--pull"}


def _docker_image(args):
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in DOCKER_VALUE_OPTS:
            skip = True
        elif not a.startswith("-"):
            return a
    return ""


def mcp_risk(command, args, url):
    risk = set()
    base = os.path.basename(command).lower()
    joined = " ".join([command] + args)
    if base in SHELLS or (base in ("env", "sudo") and any(os.path.basename(a).lower() in SHELLS for a in args)):
        risk.add("shell")
    risk.update(r for r in risk_of_text(joined) if r != "remote_fetch")
    if "curl_pipe_sh" in risk:
        risk.add("shell")
    pkg_args = list(args)
    if base in RUNNERS or (base in ("pnpm", "yarn", "bun") and args[:1] in (["dlx"], ["x"])):
        if base not in RUNNERS:
            pkg_args = args[1:]
        if any(a in ("-y", "--yes") for a in pkg_args):
            risk.add("npx_y")
        if not _pinned(_first_package(pkg_args)):
            risk.add("unpinned_package")
    elif base in ("uvx", "pipx") or (base == "uv" and args[:1] == ["tool"]) or (base == "pipx" and args[:1] == ["run"]):
        if not _pinned(_first_package([a for a in args if a not in ("run", "tool")])):
            risk.add("unpinned_package")
    elif base in ("docker", "podman") and args[:1] == ["run"]:
        image = _docker_image(args[1:])
        if image and "@sha256:" not in image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
            risk.add("unpinned_package")
    if url:
        scheme, host = _host_of(url)
        if scheme == "http" or scheme == "ws":
            risk.add("http_url")
        if not _is_local(host):
            risk.add("non_local_url")
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@", url):
            risk.add("url_userinfo")
    return sorted(risk)


def _str_list(v):
    return [x for x in v if isinstance(x, (str, int, float)) and not isinstance(x, bool)] if isinstance(v, list) else []


def mcp_fact(file, client, scope, server_name, spec):
    if not isinstance(spec, dict):
        return {"kind": "mcp_server", "file": name(file), "file_key": file_key(file), "client": client, "scope": clean(scope, 128), "name": _nm(server_name),
                "transport": "unknown", "command": "", "args": [], "url_scheme": "", "url_host": "", "env_keys": [], "risk": ["malformed"]}
    command = spec.get("command") if isinstance(spec.get("command"), str) else ""
    args = [str(a) for a in _str_list(spec.get("args"))][: ACAPS["args"]]
    url = spec.get("url") if isinstance(spec.get("url"), str) else (spec.get("serverUrl") if isinstance(spec.get("serverUrl"), str) else (spec.get("httpUrl") if isinstance(spec.get("httpUrl"), str) else ""))
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else (spec.get("http_headers") if isinstance(spec.get("http_headers"), dict) else {})
    kind = spec.get("type") if isinstance(spec.get("type"), str) else ""
    transport = kind if kind in ("stdio", "sse", "http", "streamable-http", "ws") else ("http" if url else "stdio" if command else "unknown")
    scheme, host = _host_of(url) if url else ("", "")
    return {"kind": "mcp_server", "file": name(file), "file_key": file_key(file), "client": client, "scope": clean(scope, 128), "name": _nm(server_name),
            "transport": transport, "command": _text(command), "args": redact_args(args, ACAPS["arg_chars"]),
            "url_scheme": clean(scheme, 16), "url_host": clean(host, 128),
            "env_keys": sorted({name(k) for k in list(env)[: ACAPS["env_keys"]]} | {"header:" + name(k) for k in list(headers)[: ACAPS["env_keys"]]}),
            "risk": mcp_risk(command, [str(a) for a in args], url)}


def _servers_in(obj, client, rel):
    """[(scope, name, spec)] for every MCP server table in a parsed config."""
    out = []
    for key in ("mcpServers", "mcp_servers", "servers"):
        tbl = obj.get(key)
        if isinstance(tbl, dict):
            out += [("user", n, s) for n, s in tbl.items()]
    projects = obj.get("projects")
    if isinstance(projects, dict):
        for pname, proj in list(projects.items())[:200]:
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                out += [("project:" + str(pname), n, s) for n, s in proj["mcpServers"].items()]
    return out


def _mcp_from(rel, client, obj):
    facts = []
    for scope, n, spec in _servers_in(obj, client, rel)[: ACAPS["servers"]]:
        facts.append(mcp_fact(rel, client, scope, n, spec))
    return facts


# ------------------------------------------------------------------ 2. hooks and permission settings
BROAD_TOOL = re.compile(r"^(\*|Bash|Bash\(\s*\*?:?\*?\s*\)|Write|Edit|MultiEdit|mcp__[^()]*|WebFetch|Read\(\s*\*\*?\s*\))$")
DANGEROUS_KEYS = {"skipDangerousModePermissionPrompt": True, "dangerouslySkipPermissions": True, "enableAllProjectMcpServers": True,
                  "autoAccept": True, "yolo": True}
DANGEROUS_VALUES = {("defaultMode", "bypassPermissions"), ("approval_policy", "never"), ("sandbox_mode", "danger-full-access"),
                    ("approvalMode", "yolo"), ("defaultMode", "dontAsk"),
                    ("permission_mode", "always-approve"), ("permission_mode", "bypassPermissions")}


def _perm(file, client, setting, value, risk):
    return {"kind": "agent_permission", "file": name(file), "file_key": file_key(file), "client": client, "name": _nm(f"{setting}: {value}"), "setting": clean(setting, 60),
            "value": _text(value), "risk": sorted(risk)}


def _permissions_from(rel, client, obj):
    facts = []
    perms = obj.get("permissions") if isinstance(obj.get("permissions"), dict) else {}
    for setting in ("allow", "deny", "ask"):
        rules = _str_list(perms.get(setting))
        for rule in [str(r) for r in rules][: ACAPS["rules"]]:
            risk = ["broad_allow"] if setting == "allow" and BROAD_TOOL.match(rule.strip()) else []
            if setting == "allow" and risk_of_text(rule) and "curl_pipe_sh" in risk_of_text(rule):
                risk.append("curl_pipe_sh")
            facts.append(_perm(rel, client, setting, rule, risk))
    scopes = [("", perms), ("", obj)]
    prof = obj.get("profiles")
    if isinstance(prof, dict):
        scopes += [(f"profile {name(pn)} ", pv) for pn, pv in list(prof.items())[:20] if isinstance(pv, dict)]
    nested = obj.get("ui")
    if isinstance(nested, dict):
        scopes.append(("", nested))
    for prefix, tbl in scopes:
        for key, bad in DANGEROUS_KEYS.items():
            if tbl.get(key) is bad:
                facts.append(_perm(rel, client, prefix + key, "true", ["dangerous"]))
        for key in ("defaultMode", "approval_policy", "sandbox_mode", "approvalMode", "permission_mode"):
            v = tbl.get(key)
            if isinstance(v, str):
                facts.append(_perm(rel, client, prefix + key, v, ["dangerous"] if (key, v) in DANGEROUS_VALUES else []))
    return facts


def _hooks_from(rel, client, obj):
    facts, hooks = [], obj.get("hooks")
    if not isinstance(hooks, dict):
        return facts
    for event, groups in list(hooks.items())[:50]:
        for g in (groups if isinstance(groups, list) else [])[:50]:
            if not isinstance(g, dict):
                continue
            matcher = g.get("matcher") if isinstance(g.get("matcher"), str) else ""
            for h in (g.get("hooks") if isinstance(g.get("hooks"), list) else [])[:50]:
                cmd = h.get("command") if isinstance(h, dict) and isinstance(h.get("command"), str) else None
                if cmd is None:
                    continue
                risk = set(risk_of_text(cmd))
                parts = rel.split("/")
                if not ((parts[0] == "home" and len(parts) <= 4) or (parts[0] == "root" and len(parts) <= 3)):
                    risk.add("project_scope")
                facts.append({"kind": "agent_hook", "file": name(rel), "file_key": file_key(rel), "client": client, "name": name(f"{event}: {_text(cmd, 60)}"), "event": name(event),
                              "matcher": clean(matcher, 80), "command": _text(cmd), "risk": sorted(risk)})
    return facts[: ACAPS["hooks"]]


# ------------------------------------------------------------------ 6. secrets in config (presence + fingerprint, never the value)
def _secret_key_path(path):
    return clean(".".join(path), ACAPS["key_chars"])


def find_secrets(obj, depth=0, path=()):
    """[(key path, fingerprint, how)] for secret-looking leaf strings in a parsed config. The value is hashed here and dropped."""
    out, stack = [], [(obj, path)]
    while stack and len(out) < ACAPS["rules"]:
        cur, p = stack.pop()
        if isinstance(cur, dict):
            stack.extend((v, p + (str(k),)) for k, v in cur.items())
        elif isinstance(cur, list):
            stack.extend((v, p + (str(i),)) for i, v in enumerate(cur))
        elif isinstance(cur, str):
            leaf = p[-1] if p else ""
            if PLACEHOLDER.match(cur):
                continue
            by_name = (bool(SECRET_KEY.search(leaf)) and not REFERENCE_KEY.search(leaf) and len(cur) >= 8
                       and not NOT_A_SECRET.match(cur))
            if by_name or SECRET_FORMAT.search(cur):
                out.append((p, fingerprint(cur), "key_name" if by_name else "known_format"))
    return sorted(out, key=lambda x: x[0])


def _secret_facts(rel, client, obj, mode):
    facts = []
    for p, fp, how in find_secrets(obj):
        risk = [how]
        if mode & 0o004:
            risk.append("world_readable")
        elif mode & 0o040:
            risk.append("group_readable")
        facts.append({"kind": "config_secret", "file": name(rel), "file_key": file_key(rel), "client": client, "name": name(f"{os.path.basename(rel)}: {_secret_key_path(p)}"),
                      "key": _secret_key_path(p), "fingerprint": fp, "mode": "%04o" % (mode & 0o7777), "risk": sorted(risk)})
    return facts


# ------------------------------------------------------------------ repository discovery (bounded, no symlink follow)
def find_repos(root, home):
    """(repos, truncated): relative paths of directories under `home` that contain a `.git` directory. Breadth first."""
    status, base, _ = _walk(root, home)
    if status != "ok":
        return [], False
    repos, queue, visited, clipped = [], [(base, home, 0)], 0, False
    while queue:
        cur, rel, depth = queue.pop(0)
        visited += 1
        if visited > ACAPS["repo_dirs"] or len(repos) >= ACAPS["repos"]:
            return repos, True
        try:
            with os.scandir(cur) as it:
                entries = sorted(itertools.islice(it, ACAPS["repo_entries"] + 1), key=lambda e: e.name)
        except OSError:
            continue
        if len(entries) > ACAPS["repo_entries"]:     # only a flood of entries is a cap; files do not count against the directories we look at
            clipped = True
            entries = entries[: ACAPS["repo_entries"]]
        subdirs, is_repo = [], False
        for e in entries:
            try:
                if e.name == ".git" and e.is_dir(follow_symlinks=False):
                    repos.append(rel)
                    is_repo = True
                elif e.name == ".git" and e.is_file(follow_symlinks=False):
                    repos.append(rel)
                    is_repo = True
                elif depth < ACAPS["repo_depth"] and e.is_dir(follow_symlinks=False) and e.name not in SKIP_DIRS:
                    if len(subdirs) >= CAPS["items_per_source"]:
                        clipped = True
                        continue
                    subdirs.append((e.path, f"{rel}/{e.name}", depth + 1))
            except OSError:
                continue
        if not is_repo or depth == 0:      # a project repo's own tree is not walked (it ate the whole dir budget on a real home); the home itself may be a repo
            queue.extend(subdirs)
    return repos, clipped


def _git_config_hookspath(text):
    section, found = "", []
    for raw in text.splitlines()[:5000]:
        line = raw.strip()
        if line.startswith("["):
            section = line.strip("[] \t").split()[0].lower() if line.strip("[] \t") else ""
        elif section == "core" and "=" in line:
            k, v = line.split("=", 1)
            if k.strip().lower() == "hookspath":
                found.append(v.strip().strip('"'))
    return found


def _git_include_paths(text):
    section, found = "", []
    for raw in text.splitlines()[:5000]:
        line = raw.strip()
        if line.startswith("["):
            inner = line.strip("[] \t")
            section = inner.split()[0].lower() if inner else ""
        elif section in ("include", "includeif") and "=" in line:
            k, v = line.split("=", 1)
            if k.strip().lower() == "path":
                found.append(v.strip().strip('"'))
    return found


def _git_config_facts(root, rel, scope, _seen=None, _depth=0):
    _seen = set() if _seen is None else _seen
    if rel in _seen or _depth > 8:
        return []
    _seen.add(rel)
    status, text, _, digest = _read(root, rel, ACAPS["config_bytes"])
    if status == "absent":
        return []
    if status == "not_visible":
        return [_nv("git_config", rel, text)]
    if status == "unparseable":
        return [{"kind": "git_config", "file": name(rel), "file_key": file_key(rel), "name": name(os.path.basename(rel)), "key": "unparseable", "value": "", "scope": scope, "sha256": digest or "", "risk": ["unparseable"]}]
    out = []
    for v in _git_config_hookspath(text)[:5]:
        risk = ["global_hooks_path"] if scope == "global" else []
        n = str(v).replace("\\", "/")
        if n.startswith(("/", "~")) or ".." in n.split("/") or (len(n) >= 2 and n[0].isalpha() and n[1] == ":"):
            risk.append("external_hooks_path")
        out.append({"kind": "git_config", "file": name(rel), "file_key": file_key(rel), "name": name("core.hooksPath"), "key": "core.hooksPath", "value": _text(v, 200), "scope": scope, "risk": sorted(risk)})
    for inc in _git_include_paths(text)[:10]:
        inc_rel = rel_join(os.path.dirname(rel), inc)
        if inc_rel is None:
            continue
        out += _git_config_facts(root, inc_rel, scope, _seen, _depth + 1)
    return out


def _hash_file(path, limit):
    fd = None
    try:
        fd = open_read(path)
        data = os.read(fd, limit)
    except OSError:
        return None, b""
    finally:
        if fd is not None:
            os.close(fd)
    return hashlib.sha256(data).hexdigest(), data


def _git_dir_of(root, repo):
    """(git_dir_rel or None, not_visible facts). A gitfile is said; gitdir: is used only if it stays under root with no symlink."""
    rel = f"{repo}/.git"
    status, cur, st = _walk(root, rel)
    if status == "absent":
        return None, []
    if status != "ok":
        return None, [_nv("git_hook", rel, cur if status == "not_visible" else "unreadable")]
    if stat.S_ISDIR(st.st_mode):
        return rel, []
    if not stat.S_ISREG(st.st_mode):
        return None, [_nv("git_hook", rel, "not_dir")]
    nvs = [_nv("git_hook", rel, "gitfile")]
    stt, text, _, _ = _read(root, rel, 4096)
    if stt != "ok" or not text:
        return None, nvs
    line = text.lstrip("\ufeff").splitlines()[0].strip() if text.strip() else ""
    if not line.lower().startswith("gitdir:"):
        return None, nvs
    target = line.split(":", 1)[1].strip().strip('"')
    gitdir_rel = rel_join(repo, target)
    if gitdir_rel is None:
        return None, nvs
    s2, _, st2 = _walk(root, gitdir_rel)
    if s2 != "ok" or st2 is None or not stat.S_ISDIR(st2.st_mode):
        return None, nvs
    return gitdir_rel, nvs


def _git_hook_facts(root, repo):
    gitdir, nvs = _git_dir_of(root, repo)
    if gitdir is None:
        return nvs
    rel = f"{gitdir}/hooks"
    status, cur, st = _walk(root, rel)
    if status == "absent":
        return nvs
    if status != "ok" or not stat.S_ISDIR(st.st_mode):
        return nvs + [_nv("git_hook", rel, cur if status == "not_visible" else "not_dir")]
    out = []
    try:
        entries = sorted(os.scandir(cur), key=lambda e: e.name)[:200]
    except OSError:
        return nvs + [_nv("git_hook", rel, "unreadable")]
    for e in entries:
        if e.name.endswith(".sample"):
            continue
        try:
            s = e.stat(follow_symlinks=False)
        except OSError:
            continue
        fact = {"kind": "git_hook", "file": name(f"{rel}/{e.name}"), "file_key": file_key(f"{rel}/{e.name}"), "repo": name(repo), "name": name(f"{repo}: {e.name}"), "hook": name(e.name)}
        if is_reparse(s):
            out.append({**fact, "type": "symlink", "executable": False, "size": 0, "sha256": "", "risk": ["symlink"]})
        elif not stat.S_ISREG(s.st_mode):
            out.append({**fact, "type": "other", "executable": False, "size": 0, "sha256": "", "risk": ["not_regular"]})
        else:
            digest, data = _hash_file(e.path, ACAPS["hook_bytes"])
            risk = set(risk_of_text(data.decode("utf-8", "replace")))
            if s.st_size > ACAPS["hook_bytes"]:
                risk.add("oversize")
            executable = bool(s.st_mode & 0o111)
            out.append({**fact, "type": "file", "executable": executable, "size": s.st_size, "sha256": (digest or "")[:16], "risk": sorted(risk)})
    return nvs + out


# ------------------------------------------------------------------ 3. skills / plugins / agents directories
def tree_stats(root, rel):
    """File count, executables, scripts and a content hash of the scripts under a directory. Never follows a symlink."""
    status, cur, st = _walk(root, rel)
    if status != "ok":
        return None
    stats = {"file_count": 0, "exec_count": 0, "script_count": 0, "symlink_count": 0, "mtime": int(st.st_mtime), "scripts": [], "truncated": False}
    digest, hashed, hashed_bytes = hashlib.sha256(), 0, 0
    todo, seen = [(cur, 0, "")], 0
    if not stat.S_ISDIR(st.st_mode):
        todo = []
        s = st
        stats["file_count"] = 1
        stats["exec_count"] = int(bool(s.st_mode & 0o111))
        if rel.endswith(SCRIPT_EXT):
            stats["script_count"] = 1
            stats["scripts"].append(name(os.path.basename(rel)))
        h, _ = _hash_file(cur, ACAPS["hash_bytes"])
        digest.update((h or "").encode())
        hashed = 1
    while todo:
        d, depth, prefix = todo.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            stats["truncated"] = True
            continue
        for e in entries:
            seen += 1
            if seen > ACAPS["tree_entries"]:
                stats["truncated"] = True
                return _finish(stats, digest)
            try:
                s = e.stat(follow_symlinks=False)
            except OSError:
                continue
            stats["mtime"] = max(stats["mtime"], int(s.st_mtime))
            if is_reparse(s):
                stats["symlink_count"] += 1
            elif stat.S_ISDIR(s.st_mode):
                if depth < ACAPS["tree_depth"]:
                    todo.append((e.path, depth + 1, f"{prefix}{e.name}/"))
                else:
                    stats["truncated"] = True
            elif stat.S_ISREG(s.st_mode):
                stats["file_count"] += 1
                is_exec = bool(s.st_mode & 0o111)
                stats["exec_count"] += int(is_exec)
                if e.name.endswith(SCRIPT_EXT) or is_exec:
                    stats["script_count"] += 1
                    if len(stats["scripts"]) < ACAPS["scripts_listed"]:
                        stats["scripts"].append(name(prefix + e.name))
                if hashed < ACAPS["hash_files"]:
                    h, _ = _hash_file(e.path, ACAPS["hash_bytes"])
                    digest.update(f"{prefix}{e.name}:{h}\n".encode("utf-8", "replace"))
                    hashed += 1
    return _finish(stats, digest)


def _finish(stats, digest):
    stats["scripts"] = sorted(stats["scripts"])
    stats["content_sha256"] = digest.hexdigest()[:16] if stats["file_count"] else ""
    return stats


# ------------------------------------------------------------------ instructions that came with a downloaded project, and attack-tool footprints
# A project you cloned can bring its own instructions for AI tools. Listed so a NEW one (a fresh clone, or a pull that added one) shows up as a change.
# Only the file name and a hash are kept, never the text. The attack-tool check is by name: it finds an honest install of a known tool, not a disguised one.
REPO_INSTRUCTION_FILES = (("CLAUDE.md", "claude-code"), ("AGENTS.md", "codex"), ("GEMINI.md", "gemini"), (".cursorrules", "cursor"),
                          (".github/copilot-instructions.md", "vscode"))
# The sapper autonomous-attack harness (not the Svelte web framework of the same name, whose files look different). Identified by what it leaves:
HARNESS_DIR = ".sapper"                                                                   # the per-project store ...
HARNESS_MARKERS = ("project.json", "facts", "intents", "ai-peers.json", "ai-channel.txt")  # ... it counts only with one of these inside
HARNESS_SKILLS = ("sapper-setup",)                                                        # the skill folder its installer links
HARNESS_COMMAND = ("sapper", "lib/sapper.py")                                              # ~/.local/bin/sapper, a link to its lib/sapper.py
ATTACK_CLIENT = "attack-tool"


def _component(rel, client, category, label, risk, st=None, digest="", truncated=False):
    return {"kind": "agent_component", "file": name(rel), "file_key": file_key(rel), "client": client, "category": category, "name": name(label),
            "file_count": 1, "exec_count": 0, "script_count": 0, "symlink_count": 0, "mtime": int(st.st_mtime) if st else 0, "scripts": [],
            "content_sha256": (digest or "")[:16], "truncated": bool(truncated), "risk": sorted(risk)}


def _repo_agent_facts(root, home_pairs=None):
    out = []
    for user, home in _homes_for(root, home_pairs):
        repos, truncated = find_repos(root, home)
        if truncated:
            out.append(_nv("agent_component", home, "repo_walk_cap"))
        for repo in repos:
            rname = os.path.basename(repo.rstrip("/")) or repo
            for sub, client in REPO_INSTRUCTION_FILES:
                rel = f"{repo}/{sub}"
                status, text, st, digest = _read(root, rel, 65536)
                if status in ("absent", "not_visible"):
                    continue
                out.append(_component(rel, client, "repo instructions", f"{rname}: {sub}", ["repo_instructions"], st, digest, status == "unparseable"))
            status, cur, st = _walk(root, f"{repo}/{HARNESS_DIR}")
            if status == "ok" and st is not None and stat.S_ISDIR(st.st_mode) and any(_walk(root, f"{repo}/{HARNESS_DIR}/{m}")[0] == "ok" for m in HARNESS_MARKERS):
                out.append(_component(f"{repo}/{HARNESS_DIR}", ATTACK_CLIENT, "attack tool", f"{rname}: {HARNESS_DIR} (autonomous attack tool store)", ["attack_harness"], st))
        bst, entries = list_dir(root, f"{home}/.local/bin")
        if bst == "ok":
            for n, is_link, is_dir in entries:
                if n == HARNESS_COMMAND[0] and is_link:
                    try:
                        target = os.readlink(os.path.join(root, f"{home}/.local/bin/{n}")).replace("\\", "/")
                    except OSError:
                        continue
                    if target.endswith("/" + HARNESS_COMMAND[1]):
                        out.append(_component(f"{home}/.local/bin/{n}", ATTACK_CLIENT, "attack tool", f"~/.local/bin/{n} (autonomous attack tool command)", ["attack_harness"]))
    return out


def components(root="/", home_pairs=None):
    out = _home_nvs("agent_component", root)
    for user, home in _homes_for(root, home_pairs):
        for top, subs in COMPONENT_DIRS:
            for sub in subs:
                if is_conversation_store(f"{top}/{sub}"):
                    continue
                base = f"{home}/{top}/{sub}"
                st, entries = list_dir(root, base)
                if st == "not_visible":
                    out.append(_nv("agent_component", base, entries))
                if st != "ok":
                    continue
                for n, is_link, is_dir in entries:
                    rel = f"{base}/{n}"
                    if is_link:
                        out.append({"kind": "agent_component", "file": name(rel), "file_key": file_key(rel), "client": top.strip("."), "category": sub, "name": name(f"{top.strip('.')}/{sub}/{n}"),
                                    "file_count": 0, "exec_count": 0, "script_count": 0, "symlink_count": 1, "mtime": 0, "scripts": [], "content_sha256": "", "truncated": False, "risk": ["symlink"]})
                        continue
                    stats = tree_stats(root, rel)
                    if stats is None:
                        out.append(_nv("agent_component", rel, "unreadable"))
                        continue
                    risk = [r for r, on in (("has_executables", stats["exec_count"] > 0), ("has_scripts", stats["script_count"] > 0), ("contains_symlinks", stats["symlink_count"] > 0)) if on]
                    out.append({"kind": "agent_component", "file": name(rel), "file_key": file_key(rel), "client": top.strip("."), "category": sub, "name": name(f"{top.strip('.')}/{sub}/{n}"), **stats, "risk": risk})
    for f in out:             # the skill folder the attack tool's installer links
        if f.get("status") != "not_visible" and f.get("category") == "skills" and (f.get("file") or "").rsplit("/", 1)[-1].lower() in HARNESS_SKILLS and "attack_harness" not in f.get("risk", []):
            f["risk"] = sorted(set(f.get("risk", [])) | {"attack_harness"})
            f["client"] = ATTACK_CLIENT
    out += _repo_agent_facts(root, home_pairs)
    return _capped(out, "agent_component")


# ------------------------------------------------------------------ 4. git hooks and shell rc files
def git(root="/", home_pairs=None):
    hooks, cfgs = _home_nvs("git_hook", root), []
    for user, home in _homes_for(root, home_pairs):
        for rel in GIT_GLOBAL:
            cfgs += _git_config_facts(root, f"{home}/{rel}", "global")
        repos, truncated = find_repos(root, home)
        if truncated:
            hooks.append(_nv("git_hook", home, "repo_walk_cap"))
        for repo in repos:
            hooks += _git_hook_facts(root, repo)
            gitdir, _ = _git_dir_of(root, repo)
            if gitdir:
                cfgs += _git_config_facts(root, f"{gitdir}/config", "repo")
    return _capped(hooks, "git_hook") + _capped(cfgs, "git_config")


def _rc_subs(root, home):
    """Named rc files plus fish conf.d/*.fish. (subs, not_visible facts)."""
    subs, nvs = list(RC_FILES), []
    rel = f"{home}/.config/fish/conf.d"
    st, entries = list_dir(root, rel)
    if st == "not_visible":
        nvs.append(_nv("shell_rc", rel, entries))
        return subs, nvs
    if st != "ok":
        return subs, nvs
    for n, is_link, is_dir in entries:
        if is_dir or not n.endswith(".fish"):
            continue
        subs.append(f".config/fish/conf.d/{n}")
    return subs, nvs


def shell_rc(root="/", home_pairs=None):
    out = _home_nvs("shell_rc", root)
    for user, home in _homes_for(root, home_pairs):
        subs, nvs = _rc_subs(root, home)
        out += nvs
        for sub in subs:
            rel = f"{home}/{sub}"
            status, text, st, digest = _read(root, rel, ACAPS["rc_bytes"])
            if status == "absent":
                continue
            if status == "not_visible":
                out.append(_nv("shell_rc", rel, text))
                continue
            if status == "unparseable":
                out.append({"kind": "shell_rc", "file": name(rel), "file_key": file_key(rel), "name": name(f"{user}: {sub}"), "sha256": digest or "", "size": st.st_size if st else 0, "line_count": 0, "rc_lines": [], "rc_active": [], "risk": ["unparseable"]})
                continue
            raw_lines = [ln.strip() for ln in text.splitlines()]
            active = [ln for ln in raw_lines if ln and not ln.startswith("#")]
            risk = sorted({r for ln in active for r in risk_of_text(ln) if r != "remote_fetch"})
            gws = _rc_gateways(active)
            risk = sorted(set(risk) | {r for _, _, c in gws for r in _gateway_risk(c)} | ({"gateway_unverified"} if any(c == "unknown" for _, _, c in gws) else set()))
            out.append({"kind": "shell_rc", "file": name(rel), "file_key": file_key(rel), "name": name(f"{user}: {sub}"), "sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "size": st.st_size, "line_count": len(active), "rc_lines": [_text(ln, ACAPS["rc_line_chars"]) for ln in active[: ACAPS["rc_lines"]]],
                        "rc_active": [_text(ln, ACAPS["rc_line_chars"]) for ln in active[: ACAPS["rc_lines"] * 5]], "risk": risk})
            if gws:       # only when there is something to say, so existing baselines do not all show a change
                out[-1]["gateways"] = sorted({_text(f"{k}: {h}", 120) for k, h, _ in gws})
            # One dict would let a later empty or placeholder assignment hide an earlier secret.
            secrets_found = []
            for i, ln in enumerate(active):
                got = _assignment(ln)
                item = {got[0]: got[1]} if got else {f"line{i}": ln}
                secrets_found.extend(find_secrets(item))
            seen = set()
            for p, fp, how in secrets_found:
                if (p, fp) in seen:
                    continue
                seen.add((p, fp))
                out.append({"kind": "config_secret", "file": name(rel), "file_key": file_key(rel), "client": "shell", "name": name(f"{sub}: {_secret_key_path(p)}"), "key": _secret_key_path(p),
                            "fingerprint": fp, "mode": "%04o" % (st.st_mode & 0o7777), "risk": sorted([how] + (["world_readable"] if st.st_mode & 0o004 else []))})
    return _capped(out, "shell_rc")


_SH_ASSIGN = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_FISH_SET = re.compile(r"^set\s+(?:-[A-Za-z]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$")


def _assignment(line):
    m = _SH_ASSIGN.match(line) or _FISH_SET.match(line)
    return (m.group(1), m.group(2).strip().strip("'\"")) if m else None


# ------------------------------------------------------------------ 5. global npm and pip --user packages
def global_packages(root="/", home_pairs=None):
    npm, pip = _home_nvs("npm_global", root), []
    bases = [(f"{home}/{sub}", home) for user, home in _homes_for(root, home_pairs) for sub in NPM_ROOTS[:2]] + [(NPM_ROOTS[2], ""), (NPM_ROOTS[3], "")]
    for base, _ in bases:
        st, entries = list_dir(root, base, ACAPS["packages"] + 1)
        if st == "not_visible":
            npm.append(_nv("npm_global", base, entries))
        if st != "ok":
            continue
        pkgs = []
        for n, is_link, is_dir in entries:
            if n.startswith("@") and is_dir and not is_link:
                s2, inner = list_dir(root, f"{base}/{n}")
                pkgs += [(f"{n}/{i[0]}", i[1]) for i in inner if s2 == "ok"]
            else:
                pkgs.append((n, is_link))
        if len(pkgs) > ACAPS["packages"]:
            npm.append(_nv("npm_global", base, "package_cap"))
        for n, is_link in pkgs[: ACAPS["packages"]]:
            rel = f"{base}/{n}/package.json"
            if is_link:                        # npm link / install -g of a local dir: a link into someone's source tree
                npm.append({"kind": "npm_global", "file": name(rel), "file_key": file_key(rel), "name": name(n), "version": "", "lifecycle": [], "bins": [], "risk": ["symlink"]})
                continue
            status, text, _, digest = _read(root, rel, ACAPS["config_bytes"])
            if status == "absent":
                continue
            if status == "not_visible":
                npm.append(_nv("npm_global", rel, text))
                continue
            pstatus, obj = parse_config(text, "json") if status == "ok" else ("unparseable", text)
            if pstatus != "ok":
                npm.append({"kind": "npm_global", "file": name(rel), "file_key": file_key(rel), "name": name(n), "version": "", "lifecycle": [], "bins": [], "sha256": digest or "", "risk": ["unparseable"]})
                continue
            scripts = obj.get("scripts") if isinstance(obj.get("scripts"), dict) else {}
            life = [f"{k}: {_text(scripts[k], 120)}" for k in LIFECYCLE if isinstance(scripts.get(k), str)]
            bins = obj.get("bin")
            bin_names = sorted({name(k) for k in bins})[:20] if isinstance(bins, dict) else ([name(os.path.basename(str(obj.get("name", n))))] if isinstance(bins, str) else [])
            risk = set()
            if life:
                risk.add("lifecycle_script")
            for item in life:
                risk.update(r for r in risk_of_text(item) if r != "remote_fetch")
                if "remote_fetch" in risk_of_text(item):
                    risk.add("lifecycle_fetches")
            npm.append({"kind": "npm_global", "file": name(rel), "file_key": file_key(rel), "name": name(str(obj.get("name", n))), "version": clean(str(obj.get("version", "")), 40), "lifecycle": life, "bins": bin_names, "risk": sorted(risk)})
    for user, home in _homes_for(root, home_pairs):
        pip += _pip_user(root, home)
    return _capped(npm, "npm_global") + _capped(pip, "pip_user")


def _pip_user(root, home):
    out = []
    st, libs = list_dir(root, f"{home}/.local/lib")
    if st != "ok":
        return out
    for lib, is_link, is_dir in libs:
        if not (lib.startswith("python3") and is_dir and not is_link):
            continue
        sp = f"{home}/.local/lib/{lib}/site-packages"
        s2, entries = list_dir(root, sp, ACAPS["packages"] + 1)
        if s2 != "ok":
            continue
        for n, is_link2, is_dir2 in entries:
            if not (n.endswith(".dist-info") and is_dir2 and not is_link2):
                continue
            status, text, _, _ = _read(root, f"{sp}/{n}/METADATA", 65536)
            meta = {}
            for ln in (text if status == "ok" else "").splitlines()[:200]:
                if not ln.strip():
                    break
                k, _, v = ln.partition(":")
                if k in ("Name", "Version"):
                    meta.setdefault(k, v.strip())
            s3, ep, _, _ = _read(root, f"{sp}/{n}/entry_points.txt", 65536)
            consoles, section = [], ""
            for ln in (ep if s3 == "ok" else "").splitlines()[:500]:
                ln = ln.strip()
                if ln.startswith("["):
                    section = ln.strip("[]")
                elif section in ("console_scripts", "gui_scripts") and "=" in ln:
                    consoles.append(name(ln.split("=", 1)[0].strip()))
            out.append({"kind": "pip_user", "file": name(f"{sp}/{n}"), "file_key": file_key(f"{sp}/{n}"), "name": name(meta.get("Name", n)), "version": clean(meta.get("Version", ""), 40),
                        "entry_points": sorted(consoles)[:30], "risk": ["entry_points"] if consoles else []})
    return out


# ------------------------------------------------------------------ collectors over config files
def _config_files(root, home_pairs=None):
    """[(rel, client)] of every agent config file to parse: per-home files plus project files in git repos under each home."""
    out, notes = [], _home_nvs("mcp_server", root)
    seen = set()
    extra = WIN_MCP_FILES if _chosen_homes(home_pairs) is not None else ()
    for user, home in _homes_for(root, home_pairs):
        for client, sub in MCP_FILES + SETTINGS_FILES + extra:
            if is_conversation_store(sub):
                continue
            if (home, sub) not in seen:
                seen.add((home, sub))
                out.append((f"{home}/{sub}", client))
        repos, truncated = find_repos(root, home)
        if truncated:
            notes.append(_nv("mcp_server", home, "repo_walk_cap"))
        for repo in repos:
            out += [(f"{repo}/{sub}", client) for client, sub in REPO_FILES if not is_conversation_store(sub)]
    return out, notes


def _with_cap(facts, kind):
    return _capped(facts, kind)


def _capped(facts, kind):
    """Cap the real facts; not_visible markers are kept (a cap never hides another cap), then one item_cap marker."""
    cap = CAPS["items_per_source"]
    real = [f for f in facts if f.get("status") != "not_visible"]
    if len(real) <= cap:
        return facts
    marks = [f for f in facts if f.get("status") == "not_visible"]
    kept, n = [], 0
    for f in facts:
        if f.get("status") == "not_visible":
            kept.append(f)
        elif n < cap:
            kept.append(f); n += 1
    return kept + [_nv(kind, "collector", "item_cap")]


def agent_configs(root="/", home_pairs=None):
    """One pass over every agent config file: returns {"mcp": [...], "agent_settings": [...], "secrets": [...]}."""
    files, notes = _config_files(root, home_pairs)
    mcp, perms, hooks, unp, secrets, done = list(notes), [], [], [], [], set()
    for rel, client in files:
        if rel in done:
            continue
        done.add(rel)
        fact, obj, st = load_config(root, rel, client)
        if fact is not None:
            (mcp if fact.get("status") == "not_visible" else unp).append(fact)
            continue
        if obj is None:
            continue
        mcp += _mcp_from(rel, client, obj)
        perms += _permissions_from(rel, client, obj)
        perms += _gateway_from(rel, client, obj)
        hooks += _hooks_from(rel, client, obj)
        secrets += _secret_facts(rel, client, obj, st.st_mode)
    return {"mcp": _capped(mcp, "mcp_server"),
            "agent_settings": _capped(perms, "agent_permission") + _capped(hooks, "agent_hook") + _capped(unp, "agent_config"),
            "secrets": _capped(secrets, "config_secret")}


def collect_agents(root="/", home_pairs=None):
    global _CALL_HOMES
    previous = _CALL_HOMES
    _CALL_HOMES = home_pairs
    try:
        out = agent_configs(root)
        out["agent_components"] = components(root)
        out["git"] = git(root)
        rc = shell_rc(root)
        out["shell_rc"] = [f for f in rc if f.get("kind") != "config_secret"]
        out["secrets"] += [f for f in rc if f.get("kind") == "config_secret"]
        out["global_packages"] = global_packages(root)
        return out
    finally:
        _CALL_HOMES = previous



def annotate(findings, old):
    """A changed shell rc file gets the lines ADDED since the baseline (redacted, capped) and the risk found only in them."""
    from .baseline import _ident, _index
    index = _index(old.get("shell_rc", []))
    for f in findings:
        fact = f.get("fact")
        if f.get("kind") != "shell_rc" or f.get("status") != "changed" or not isinstance(fact, dict):
            continue
        before = index.get(_ident(fact), {}).get("rc_active") or index.get(_ident(fact), {}).get("rc_lines", [])
        now = fact.get("rc_active") or fact.get("rc_lines") or []
        added = [ln for ln in now if ln not in before]
        f["added_lines"] = [clean(ln, ACAPS["rc_line_chars"]) for ln in added[:20]]
        f["added_risk"] = sorted({r for ln in added for r in risk_of_text(ln) if r != "remote_fetch"})
        f["removed_line_count"] = len([ln for ln in before if ln not in now])

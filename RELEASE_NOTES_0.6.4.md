# Creakboard 0.6.4 (2026-11-04)

Three new things the AI agents view can tell you, and one bug fixed that they turned up.

- **Where each AI tool sends your requests.** Claude Code and similar tools let a setting (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, and so on, in the
  tool's settings file or your shell startup file) choose which company's server receives every prompt, file and key the tool sends. Creakboard now
  reads those settings and shows the HOST on the tool's card: the maker's own server, this computer, or someone else's, in which case the card is loud
  (SENDS TO ANOTHER SERVER) and a new one after your baseline is a finding. A setting in a project you downloaded counts for more. A proxy is a smaller
  flag. Only the host is kept: no path, no query, no password, never the token.
- **Instructions that came with projects you downloaded.** CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules and Copilot instruction files inside projects
  on your computer are listed by name (one summary line per card), so a new one after your baseline shows up. The text is never kept, only a hash.
- **Attack-tool footprints.** The per-project folder, the command and the skill folder of the sapper automatic attack tool are flagged (an alert, and
  ATTACK TOOL FOUND on its own card). It goes by what the tool leaves: it finds an honest install, not a disguised one.
- **Bug fixed: web addresses were read differently from the way browsers and Node read them.** (Found by Gem's code review of this release.)
  Creakboard treated any address starting with `127.` as this computer (`127.evil.example` passed as local), read
  `https://evil.example?@api.anthropic.com` as `api.anthropic.com` (browsers and Node connect to evil.example), and could leave a piece of a
  password in a shown address when the password held an `@`. All three also hid the "connects to another computer" flag on MCP servers. Addresses
  are now read the way the URL standard reads them: the address part ends at the first `/`, `?`, `#` or backslash, the password part ends at the
  last `@`, tabs and newlines are ignored, a trailing dot is dropped, and no host at all is not "this computer".
- First-party gateways are not alarms: Azure OpenAI (`*.openai.azure.com`) and Google's own endpoints (`*.googleapis.com`, Vertex) count as the
  maker's own. A setting that is a shell variable (`$SOMETHING`) is shown as "set by a variable" and not judged. In your shell startup file only the
  base-URL settings are read, not proxies, so a proxy export that was already there does not make the file look changed.
- The attack-tool check no longer goes by the bare name: it needs the tool's own files inside `.sapper` (so the Svelte web framework of a similar
  name is left alone), a `sapper` command that really links to the tool's `lib/sapper.py`, or its `sapper-setup` skill folder. It has its own card.
- **Addresses that read differently to different programs are never "the maker's own server".** (Found in the final review.) Node and browsers treat a
  backslash like a slash; curl and Python do not, so `https://api.anthropic.com\\@evil.example` is one host to one and another to the other. Creakboard now
  reads every address both ways and, when they disagree, shows "(ambiguous address)" and treats it as another server (for MCP servers, as "connects to
  another computer"). An address must have a scheme and a real host name; anything else (including a key pasted into a base-URL variable by mistake) is
  shown as "(unreadable address)", never as itself.
- **Shell startup files:** a base URL set from a `$VARIABLE` is a watch item ("an address Creakboard can't read from the file"); one set from a command
  (`$(...)` or backticks) is an alert.

Not done yet: spotting an agent swarm running in tmux (needs a process scan), and Codex-style per-provider URLs in `config.toml`. On Windows these checks
read the same settings files; the Windows PC run is still the real check.
Upgrading from 0.6.3: a computer with none of the new settings shows no changes. A computer with project instruction files shows one low-level new
item per file (below the watch line, no alert) until you take a new baseline.
Includes everything in 0.6.3 (secrets in service and cron lines are redacted from `scan --json` / `report --json`).

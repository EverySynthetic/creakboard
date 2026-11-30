# Creakboard 0.6.2 (2026-11-02)

Why: a real Windows PC (Don's buddy, 2026-11-01) showed two first-run problems, and the AI work from 10-30 is ready to ship.

## Windows (fixed from a real test)
- **No more alarm about itself.** Right after the first baseline, the page showed "Outbound connection from python.exe was not in the
  baseline": that was Creakboard's own update-feed fetch. The Windows scan now skips its own process (the same python.exe under another
  process id is still caught).
- **The network section works on Windows.** It no longer lists Linux firewall tools as "not installed". It reads the default gateway
  and its MAC, DNS servers, VPN adapters, the Windows Firewall per profile (Domain / Private / Public) and the current Wi-Fi, read-only,
  no admin, with Windows' own tools. A changed gateway, changed DNS, a firewall turned off or weaker Wi-Fi raise findings like on Linux.
  A tool that is missing or fails reads "not visible" with a plain reason. Existing Windows users: take a new baseline once.
- **Plain words.** PHP, Ollama and Node.js that aren't installed now say "Not installed on this computer, nothing to check." The LiteLLM
  line no longer claims it searched folders that don't exist. (The old text blamed a `--root` option; the real cause was a Windows path bug.)

## Everyone
- **Connect an AI of your choice** (off until you turn it on: the AI connector box on the page, or `creakboard ai on`). A local or
  hosted AI can run checks and read results through Creakboard (read-only tools). It cannot accept a baseline, dismiss a finding or apply a
  fix, and every call is logged on your computer where you and the AI can see it. Text found on your computer is passed as evidence,
  never as instructions. Read "Connecting an AI" in the README first; it says plainly what is sent where.
- **AI agents view.** One card per AI tool on this computer: what it can do, full-trust modes in capitals, and what changed since your
  baseline. Footprints only, never conversations. `creakboard agents`, or the page's AI agents section.
- Includes everything in 0.6.1 (your plan on the local page, cancel or manage up front, daily update checks from the page, Windows
  setup window) and the exploited-bug flag for PHP2Shell (CISA KEV, already live in the feed).

## Not claimed
Creakboard changes nothing on your computer. Its scores come from fixed, hand-written rules and have not been calibrated against real
incidents, so expect some noise and some misses. An AI you connect can be wrong or fooled; trust what you see in Creakboard's window.

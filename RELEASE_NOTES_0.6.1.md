# Creakboard 0.6.1 (2026-10-30)

Why: Don installed 0.6.0 from the site and found nowhere to pay, and asked that Windows go straight to a window
("Windows people don't understand and are actively afraid of a cli"). He also asked that the install itself explain
the paid tiers, bold, all caps.

## Everyone
- **Your plan, on the local page** (`creakboard ui`; on Windows, the Start-menu shortcut). Free shows the plans in bold
  capitals and a Subscribe button; paste the key from the email and press Add key; a switch for daily update checks;
  Manage or cancel (Stripe portal) once subscribed. The page itself still holds no web address: the buttons ask the
  local server to open one of two fixed addresses (`ui.OPEN_URLS`), nothing a request can change.
- Adding a key on the page turns daily update checks on (a key does nothing without them) and fetches the paid feed
  at once. The page says so.
- The page's check now fetches the signed feed when update checks are on (at most daily, forced once after a key is
  added). Before, only `creakboard run` fetched it, so a page-only user (every Windows user) never got new checks.
- `creakboard ui --exit-when-idle MINUTES`: stops by itself once the page has been closed that long. The open page asks
  every 60 s; only requests with the page's token count; never while a check runs.
- Linux installer (published separately on 2026-10-30, same wheel 0.6.0): closing block explains free and paid, bold
  capitals on a terminal.

- Cancel, loud and up front (Don): the plan card shows "Cancel or manage subscription" as the main button once
  subscribed, with "one click, no questions"; on the free plan it is there too ("Already subscribed?").
- Site page (also published for 0.6.0): subscribe strip in the first screen with "Cancel or manage"; a cancel box in
  Price; "How do I cancel?" first in the FAQ and open; a footer link.

## Windows (read-only beta)
- Merged with the paid tier (0.6.0 on Linux). The licence file check works on Windows (no uid or mode bits there:
  regular file, not a reparse point, size limit).
- `tripwire`, `logbook` and `service` say "Linux only for now" instead of failing.
- **CreakboardSetup.exe opens a setup window; no console at any point.** PowerShell starts with `CREATE_NO_WINDOW` and
  `-WindowStyle Hidden`. The window explains the plans, finds Python 3.11+ or installs Python 3.12 for this user
  (winget first; else python.org's installer, run only when `Get-AuthenticodeSignature` is `Valid` and the signer is
  the Python Software Foundation), writes the Start-menu shortcuts (Creakboard, Uninstall Creakboard) and, if ticked, a
  desktop icon, sets update checks as ticked, and offers "Open Creakboard".
- The Creakboard shortcut runs `pythonw.exe` (no console) with `ui --exit-when-idle 10`. Output goes to
  `%LOCALAPPDATA%\Creakboard\ui.log`.
- Uninstall from the Start menu asks in a window, and asks separately whether to delete the baseline, reports and key.
- The page names the Windows installer for updates, not the Linux `curl` line.

## Verification (2026-10-30, Frosty; branch win-gui)
- `python3 -I -m unittest discover -s tests -p "test_*.py"`: 1280 tests OK.
- Every `tests/mutation_*.py`: results recorded in claude_home/creakboard_launch_2026-10-22/WIN_GUI_0.6.1_VERIFY.md.
  New guards, each shown failing when removed: windows_key_file_check, linux_only_commands_refused_on_windows,
  open_only_fixed_addresses, page_gets_only_the_masked_key, key_turns_update_checks_on, key_forces_one_feed_fetch,
  bad_key_is_reported_not_accepted, windows_update_words, idle_exit_waits_for_a_running_check,
  idle_counts_only_allowed_requests.
- Real local page from this tree (`ui --no-browser` in a throwaway state): free plan by default; a pasted test key was
  stored and shown masked as "Shop plan"; a bad key got the plain-words refusal; headless Chromium screenshot reviewed.
- `python3 -I packaging/windows/build.py`: CreakboardSetup.exe built (MinGW-w64), unsigned.
- **NOT verified: no PowerShell on Frosty, so install.ps1 / uninstall.ps1 have not run anywhere yet.** Before any
  Windows user gets this: signed build, then a real Windows 10/11 standard-user run: no console flash; with and without
  Python already installed; shortcuts work; page opens; Add key; Uninstall (both answers).

# Creakboard 0.6.5 (2026-11-04)

A fixes release, for Windows and Linux. It repairs things we got wrong in 0.6.3 and 0.6.4; they were found on a clean Windows 11 test machine the day 0.6.4 shipped.

- **The page was missing three sections on every computer, since 0.6.3.** A single missing `>` in the page's HTML made the browser swallow the next tag, and the part of the page that draws Network (with the radios), Advisories and Fixes never ran. Creakboard was still scanning and still alerting underneath; the page just did not show those sections. If you installed 0.6.3 or 0.6.4, update. A new test now parses the page and checks that every place the script writes into actually exists.
- **Windows: no more console windows.** "Open Creakboard" no longer opens a Windows Terminal window, and scans no longer flash console windows in front of the page. Every helper program Creakboard starts now runs with no window.
- **The page no longer sticks on "Taking a new baseline".** The AI agents view was being rebuilt inside the page's own request, which took minutes on Windows; a background worker builds it now, and the page retries quietly if a request does not answer within a minute.
- **Windows setup:** the plans text scrolls instead of being cut off mid-sentence. Creakboard now appears in Settings > Installed apps (for your account, no administrator) and is removed from there when you uninstall.
- **AI agents view:** a plain Windows scheduled task (such as QueueReporting) no longer shows up as an "AI agent" on a computer with no AI tool, and a changed item no longer reads "changed Changed".
- Also in this release: everything from 0.6.4 (where each AI tool sends your requests, instruction files from downloaded projects, attack-tool footprints, and the web-address parsing fixes). See RELEASE_NOTES_0.6.4.md.

Checks: 1,422 tests; 19 mutation scripts, every guard shown to fail when its protected line is broken; the Windows installer was run on a clean Windows 11 machine.

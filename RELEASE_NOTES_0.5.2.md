# Creakboard 0.5.2 (2026-10-22)

Update: run the install line again, `curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh`.

- **New: the poisoned LiteLLM releases** (built by Grok). Finds LiteLLM 1.107.0, 1.82.7 and 1.82.8 (GitHub malware advisory
  GHSA-92x9-889m-jgmw) in the site-packages folders it can read, the `cook.pth` file the malware leaves, a `sitecustomize.py`
  beside them, and the poisoned Docker image digest when image metadata is readable. `creakboard fix` can quarantine
  `cook.pth` with a backup and an undo and prints the vendor's pin (`litellm==1.106.2`); it never runs pip or docker.
- Everything in 0.5.1: the Fedora/RHEL scan crash, the PHP drop-in written only where PHP reads it, Fedora PHP compared
  upstream, Fedora 42 added to the tested systems.
- The advisory table's serial is 2026102201, so copies with update checks on pick up the new data within a day.

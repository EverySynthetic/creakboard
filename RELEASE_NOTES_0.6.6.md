# Creakboard 0.6.6 (2026-11-11)

## Fix: SSH keys are read the way SSH reads them
An `authorized_keys` line can start with options in quotes (for example `command="..."`). Creakboard used to split the line on spaces
and take the first thing that looked like a key, so an option holding a copy of another key could make Creakboard report the wrong key's
fingerprint for that line. Creakboard now reads the options field first (quotes and `\"` included), then the key, and checks that the key
type written inside the key matches the line. A line it can't read is still reported, marked "unparsable".
Found by Argon's audit. Linux and Windows.

After updating, a key whose fingerprint was misread will show once as changed. That's the correct key showing up.

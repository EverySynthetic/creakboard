# Creakboard 0.6.0

Update: run the install line again, `curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh`.

## Tripwires (opt-in)

Leave something only an intruder would touch, and write down every touch. `creakboard tripwire plant` writes three fake
files (an SSH key, AWS credentials, an old password list). None of them is real, and each carries a random token so a copy
that turns up somewhere else can be recognised as yours. `creakboard service install --tripwires` starts a watcher. On a
touch it names the processes holding the file open, snapshots running processes and connections, appends a line to a
hash-chained logbook, and, if you set up ntfy, pushes the logbook number and hash to your phone.

Every report and the local page check the tripwires read-only. A touch nobody marked OK, a missing or changed bait, a
broken logbook chain or a silent watcher goes at the top of the report as `TRIPWIRES:` and makes `report`/`run` exit 4.
`creakboard logbook verify` checks the chain; `creakboard logbook export` makes a zip of the evidence with a page on what
to do and who to call. Creakboard never strikes back, blocks or deletes anything.

Limits: without root it cannot always say which process read the file; indexers, backups and antivirus can touch a
bait (mark those with `creakboard tripwire ok N`); someone with your account can stop the watcher, which shows up as a gap.

## `creakboard service install | remove | status`

One command writes the hourly check (and, with `--tripwires`, the watcher) as user units with your command's path filled
in, and enables them. `remove` deletes only the files it wrote, never a unit you wrote yourself, and keeps your baseline,
reports and logbook.

## Subscriptions (opening soon)

The program stays free and open source. A subscription will buy new threat data the day it is checked instead of 30 days
later; holes being actively exploited stay free the same day. Until subscriptions open, everyone gets every update the
same day, as before.

This version already understands a key: `creakboard licence add | status | remove`, and for the Shop plan,
`creakboard licence seat --label "..."` for 7-day repair seats on customer machines. With a key stored, the update check
also sends the key and a random install id (made once on this machine, not a hardware fingerprint) to Every Synthetic's
licence server, and nowhere else. Without a key, nothing changes: the update check sends nothing but the request itself.
Both feeds are signed by the same offline key and checked by the same code.

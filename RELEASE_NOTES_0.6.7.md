# Creakboard 0.6.7 (2026-11-12)

On top of 0.6.6. The authorized_keys parser from 0.6.6 is unchanged.

## SSH keys: where they came from
Each SSH key Creakboard finds is labelled `made_here` (matches this user's `~/.ssh/*.pub`), `other_user`
(matches another local user's `.pub`), `on_your_list` (`creakboard keys add`), or `not_recognized`.
A match never hides a finding and never clears a forced `command=`.

- First time Creakboard sees a key is saved (`ssh_first_seen.json`) on `run`, `baseline`, and `report` / Check now.
  The first run says "Creakboard has seen this key since it started watching on …". Keys that show up later say
  "Creakboard first saw this key on …". An empty baseline still starts the watch clock.
- `creakboard keys add` refuses private-key filenames before opening them.
- `made_here` is only this user's `~/.ssh`. Another local user's `.pub` gets its own sentence.

Also in this release: everything from 0.6.6 (authorized_keys lines are read the way OpenSSH reads them).
See RELEASE_NOTES_0.6.6.md.

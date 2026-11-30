# Creakboard 0.5.3 (2026-10-22)

Update: run the install line again, `curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh`.

Fixes from an independent adversarial audit by Argon (12 findings; each now has a passing test):

- **No false "patched by your distribution":** a Debian/Ubuntu changelog is read from the stanza of the installed version
  down, so a newer phpX.Y-common changelog cannot vouch for an older phpX.Y-fpm; a CVE counts as fixed only in an entry
  that doesn't say "not fixed", "remains vulnerable", "revert", "partial fix" or similar; one patched PHP package can no
  longer hide another that couldn't be checked; every line of multi-arch dpkg output is read.
- **Separate copies are checked:** an Ollama or PHP under /usr/local is checked even when the package manager has a newer
  one, and a copy that can't be read is reported instead of dropped.
- **Secrets stay out of reports:** API keys, private keys and bearer tokens in service files, cron, scripts and command
  lines are redacted from evidence the same way as in AI-tool settings; shell startup files can no longer hide a secret
  behind a later empty assignment or an escaped quote, and a value on the line after a continuation backslash is masked.
- **`creakboard fix`:** commenting out a planted auto_prepend_file now works on the Debian/Ubuntu layout; undoing a package
  update keeps the full distribution version, so it works on Debian, Ubuntu, Arch and Fedora; when a distro changelog can't
  confirm the installed PHP, `fix` still offers the package update, without claiming the package is affected.
- **Update channel:** a signed threat table can only name paths inside the PHP, web and Ollama folders it is meant for, so
  even a stolen signing key could not aim `fix` at other files; a corrupt update state file no longer stops the check.
- **Version checks:** the check on a recorded package version is exact and instant on any input, and accepts Red Hat
  style releases such as `1.el9_4`.
- **Local page:** its own listening socket is recognised even in a process with thousands of open files.

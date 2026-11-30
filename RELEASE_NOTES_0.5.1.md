# Creakboard 0.5.1 (2026-10-22)

Update: run the install line again, `curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh`.

- **Fedora, Red Hat, Alma and Rocky:** a scan no longer crashes when `/etc/ssh/sshd_config.d` is readable only by root, as
  these systems ship it. The folder is reported as "could not see", never as empty.
- **PHP workaround in `creakboard fix`:** the `session.upload_progress.enabled = Off` drop-in is written only for Arch's PHP
  package, the one layout where PHP is known to read `/etc/php/conf.d`. Elsewhere (Debian, Ubuntu, Fedora, the official PHP
  Docker images, PHP you built) the remedy tells you how to find the folder your PHP reads (`php --ini`) instead of writing a
  file PHP would ignore while the re-check reported a pass.
- **Fedora PHP:** a Fedora package (release tag like `1.fc42`) is compared with the upstream fixed versions, because Fedora ships
  upstream releases. Red Hat, Alma and Rocky backport fixes into old numbers and stay "check your vendor's notice" until the
  RPM changelog is read.
- Tested on Arch, Ubuntu 24.04, Debian 12 and Fedora 42.

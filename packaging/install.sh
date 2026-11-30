#!/bin/sh
# Creakboard installer for Linux.  Usage:  curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh
#
# What this does, all of it, as your normal user (it never asks for sudo):
#   1. checks for Linux and Python 3.11 or newer;
#   2. downloads one file, the Creakboard wheel, from everysynthetic.org, and checks its sha256 against the value below;
#   3. unpacks it to ~/.local/share/creakboard/app/<version>/ (no pip, no virtualenv, no other packages: Creakboard uses only
#      Python's standard library);
#   4. writes the launcher ~/.local/bin/creakboard.
# It does not take a baseline, start a timer, open a port or change any setting. Run it again to update.
# Uninstall: rm -rf ~/.local/share/creakboard/app ~/.local/bin/creakboard
# (Creakboard's own records live in ~/.local/share/creakboard and ~/.config/creakboard; delete those too if you want them gone.)
set -eu

VERSION="@VERSION@"
WHEEL="@WHEEL@"
SHA256="@SHA256@"
BASE_URL="${CREAKBOARD_BASE_URL:-https://everysynthetic.org/creakboard}"
PROTO='=https'
# A mirror or a local test copy may be named with CREAKBOARD_BASE_URL; the sha256 below still has to match.
[ -z "${CREAKBOARD_BASE_URL:-}" ] || PROTO='=https,http,file'

say() { printf '%s\n' "$*"; }
die() { printf 'creakboard install: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Creakboard runs on Linux only for now (macOS is planned)."
[ "$(id -u)" != "0" ] || die "please run this as your normal user, not root. Creakboard's checks need no root."

PY=""
for cand in python3 python3.14 python3.13 python3.12 python3.11; do
  p=$(command -v "$cand" 2>/dev/null) || continue
  if "$p" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then PY=$p; break; fi
done
[ -n "$PY" ] || die "Python 3.11 or newer is needed. Install it with your package manager (for example: sudo apt install python3), then run this again."

DATA="${XDG_DATA_HOME:-$HOME/.local/share}/creakboard"
APP="$DATA/app/$VERSION"
BIN="$HOME/.local/bin"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

say "Creakboard $VERSION: downloading $WHEEL"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto "$PROTO" --tlsv1.2 -o "$TMP/$WHEEL" "$BASE_URL/$WHEEL" || die "download failed"
elif command -v wget >/dev/null 2>&1; then
  wget -q $( [ "$PROTO" = '=https' ] && echo --https-only ) -O "$TMP/$WHEEL" "$BASE_URL/$WHEEL" || die "download failed"
else
  die "curl or wget is needed"
fi

GOT=$("$PY" -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$TMP/$WHEEL")
[ "$GOT" = "$SHA256" ] || die "the download does not match the published checksum (got $GOT). Nothing was installed."

mkdir -p "$TMP/unpacked"
"$PY" -I - "$TMP/$WHEEL" "$TMP/unpacked" <<'PY'
import os, sys, zipfile
wheel, dest = sys.argv[1], os.path.realpath(sys.argv[2])
with zipfile.ZipFile(wheel) as z:
    for name in z.namelist():
        target = os.path.realpath(os.path.join(dest, name))
        if not (target == dest or target.startswith(dest + os.sep)):
            sys.exit("unsafe path in the wheel: " + name)
    z.extractall(dest)
if not os.path.isfile(os.path.join(dest, "sentinel_watch", "scan.py")):
    sys.exit("the wheel does not contain the Creakboard program")
PY

mkdir -p "$DATA/app" "$BIN"
chmod 700 "$DATA"
rm -rf "$APP.new"
mv "$TMP/unpacked" "$APP.new"
rm -rf "$APP"
mv "$APP.new" "$APP"

cat > "$TMP/creakboard" <<EOF
#!/bin/sh
# Creakboard $VERSION launcher, written by install.sh. -I: ignore PYTHONPATH and the user site, run only the installed copy.
exec "$PY" -I -c 'import sys; sys.argv[0] = "creakboard"; sys.path.insert(0, sys.argv.pop(1)); from sentinel_watch.scan import main; sys.exit(main())' "$APP" "\$@"
EOF
chmod 755 "$TMP/creakboard"
mv "$TMP/creakboard" "$BIN/creakboard"

# Daily update checks: asked once, on a terminal. Yes is the default; with no terminal to ask, they stay off.
CFG="$HOME/.config/creakboard/config.json"
if [ -f "$CFG" ] && "$PY" -I -c 'import json, sys; sys.exit(0 if "update_check" in json.load(open(sys.argv[1])) else 1)' "$CFG" 2>/dev/null; then
  UPD=keep
elif [ -n "${CREAKBOARD_UPDATE_CHECK:-}" ]; then
  case "$CREAKBOARD_UPDATE_CHECK" in [nN0]*|off|false) UPD=off ;; *) UPD=on ;; esac
elif (: < /dev/tty) 2>/dev/null && (: > /dev/tty) 2>/dev/null; then
  printf '\nCheck everysynthetic.org once a day for new threat checks and Creakboard updates?\n' > /dev/tty
  printf 'It fetches one signed file and sends nothing about you (our web host sees your IP address). [Y/n] ' > /dev/tty
  ans=""; read -r ans < /dev/tty || ans=""
  case "$ans" in [nN]*) UPD=off ;; *) UPD=on ;; esac
else
  UPD=unset
fi

for old in "$DATA"/app/*; do
  [ "$old" = "$APP" ] || rm -rf "$old"
done

say ""
say "Installed Creakboard $VERSION to $APP"
say "Command: $BIN/creakboard"
case ":$PATH:" in *":$BIN:"*) ;; *) say "Note: $BIN is not on your PATH. Add it, or run $BIN/creakboard directly." ;; esac
case "$UPD" in
  on|off) "$BIN/creakboard" updates "$UPD" ;;
  keep) say "Update checks: unchanged ($("$BIN/creakboard" updates status | tail -1 | sed 's/^ *setting: //'))" ;;
  *) say "Daily update checks are off (there was no terminal to ask). Turn them on with: creakboard updates on" ;;
esac
say ""
say "Next steps:"
say "  creakboard --agents baseline     record how this computer looks right now (look at the first report before you trust it)"
say "  creakboard report                what changed since then, plus the PHP, Ollama, Node.js and LiteLLM checks"
say "  creakboard ui                    the same report as a page on this computer only"
say "  creakboard fix                   remedies it knows, applied one at a time only when you say yes"
say "  creakboard service install       run the check every hour (add --tripwires for the bait-file watcher)"
say ""
# Don, 2026-10-30: the install itself explains the paid tiers, bold, all caps.
if [ -t 1 ]; then B=$(printf '\033[1m'); N=$(printf '\033[0m'); else B=""; N=""; fi
say "${B}HOW FREE AND PAID WORK${N}"
say "${B}  FREE, FOREVER: THE WHOLE PROGRAM. CHECKS FOR HOLES BEING ACTIVELY EXPLOITED REACH YOU THE SAME DAY.${N}"
say "${B}  EVERY OTHER NEW CHECK REACHES THE FREE FEED 30 DAYS AFTER SUBSCRIBERS GET IT.${N}"
say "${B}  PERSONAL: \$5 A MONTH OR \$50 A YEAR, ONE MACHINE. EVERY NEW CHECK THE DAY IT'S VERIFIED, PLUS EMAIL SUPPORT.${N}"
say "${B}  SHOP: \$15 A MONTH, UP TO 10 OF YOUR SHOP'S MACHINES, PLUS 7-DAY REPAIR SEATS FOR CUSTOMER MACHINES.${N}"
say "${B}  SUBSCRIBE: https://everysynthetic.org/creakboard   YOUR KEY ARRIVES BY EMAIL. ADD IT WITH:${N}"
say "${B}    creakboard licence add CB1-...   THEN   creakboard update-check${N}"
say "${B}  CANCEL ANY TIME: YOU KEEP PAID UPDATES TO THE END OF THE PERIOD YOU PAID FOR, AND THE PROGRAM KEEPS WORKING EITHER WAY.${N}"
say ""
say "Creakboard reports changes and known problems. It cannot prove a computer was not broken into, and it does not replace updates."

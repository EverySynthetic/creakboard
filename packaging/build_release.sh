#!/bin/sh
# Build what everysynthetic.org/creakboard/ serves: the wheel, install.sh with the wheel's name and sha256 filled in, and
# SHA256SUMS. Output: dist/site/creakboard/. Builds offline (pip --no-build-isolation --no-index uses the setuptools already installed).
# Nothing is uploaded or published from here.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(python3 -I -c 'import re; print(re.search(r"^version = \"([^\"]+)\"", open("pyproject.toml").read(), re.M).group(1))')
INIT=$(python3 -I -c 'import re; print(re.search(r"__version__ = \"([^\"]+)\"", open("src/sentinel_watch/__init__.py").read()).group(1))')
[ "$VERSION" = "$INIT" ] || { echo "pyproject version $VERSION != __version__ $INIT" >&2; exit 1; }
rm -rf build dist src/*.egg-info
python3 -m pip wheel . --no-deps --no-build-isolation --no-index -q -w dist
WHEEL="creakboard-$VERSION-py3-none-any.whl"
[ -f "dist/$WHEEL" ] || { echo "dist/$WHEEL was not built" >&2; exit 1; }
python3 -I - "dist/$WHEEL" <<'PY'
import sys, zipfile
names = set(zipfile.ZipFile(sys.argv[1]).namelist())
for need in ("sentinel_watch/scan.py", "sentinel_watch/advisories.json", "sentinel_watch/relay_ports.json", "sentinel_watch/ui.py", "sentinel_watch/fix.py"):
    assert need in names, f"missing from the wheel: {need}"
PY
SHA=$(sha256sum "dist/$WHEEL" | cut -d' ' -f1)
OUT=dist/site/creakboard
mkdir -p "$OUT"
cp "dist/$WHEEL" "$OUT/"
sed -e "s/@VERSION@/$VERSION/" -e "s/@WHEEL@/$WHEEL/" -e "s/@SHA256@/$SHA/" packaging/install.sh > "$OUT/install.sh"
grep -q "@" "$OUT/install.sh" && grep -n '@[A-Z0-9]*@' "$OUT/install.sh" && { echo "unfilled placeholder in install.sh" >&2; exit 1; }
python3 -I packaging/fill_page.py packaging/site/index.html "$OUT/index.html"
cp packaging/site/creakboard_preview.png "$OUT/creakboard_preview.png"
if [ -r "$HOME/.config/creakboard-signing/feed_ed25519.key" ]; then
  python3 packaging/make_feed.py --out "$OUT/feed" --notes "${CREAKBOARD_NOTES:-}"
else
  echo "no signing key here: dist/site/creakboard/feed/ was not built (installed copies keep their last verified feed)" >&2
fi
(cd "$OUT" && sha256sum "$WHEEL" install.sh > SHA256SUMS)
echo "built $OUT:"
cat "$OUT/SHA256SUMS"

#!/bin/sh
# Copy a release's Windows installer into a checkout of the gh-pages branch and
# rewrite its index page. The Microsoft Store needs a download address that does
# not redirect, which GitHub release links always do; GitHub Pages does not.
#   publish-installer.sh <dist dir> <pages checkout> <version, without the v>
set -eu
dist=$1 pages=$2 version=$3
name="pqc-gui-v$version-x86_64-windows-setup.exe"

test -f "$dist/$name" || { echo "no $name in $dist" >&2; exit 1; }
mkdir -p "$pages/downloads/$version"
cp "$dist/$name" "$pages/downloads/$version/$name"
touch "$pages/.nojekyll"

# one line per published version, newest first
items=$(cd "$pages/downloads" && ls | sort -t. -k1,1nr -k2,2nr -k3,3nr | while read -r v; do
  f="pqc-gui-v$v-x86_64-windows-setup.exe"
  [ -f "$v/$f" ] && printf '<li><a href="downloads/%s/%s">pqc %s for Windows (x64)</a></li>\n' "$v" "$f" "$v"
done)

cat > "$pages/index.html" <<HTML
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>pqc downloads</title></head>
<body>
<h1>pqc downloads</h1>
<p>Installers are published here with each release. Everything else (source code, other platforms, checksums) is on the <a href="https://github.com/eljake/pqc/releases">project's releases page</a>.</p>
<ul>
$items
</ul>
</body></html>
HTML
echo "Published $name"

#!/bin/sh
# Install pqc-gui for the current user (or, with PREFIX=/usr/local, for everyone):
#   ./install.sh            puts it in ~/.local
#   ./install.sh --remove   takes it out again
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-$HOME/.local}
id=io.github.eljake.pqc
bin=$prefix/bin/pqc-gui
desktop=$prefix/share/applications/$id.desktop
icon=$prefix/share/icons/hicolor/512x512/apps/$id.png

if [ "${1:-}" = "--remove" ]; then
  rm -f "$bin" "$desktop" "$icon"
  echo "Removed pqc-gui from $prefix"
  exit 0
fi

mkdir -p "$prefix/bin" "$prefix/share/applications" "$(dirname "$icon")"
install -m 755 "$here/pqc-gui" "$bin"
install -m 644 "$here/$id.png" "$icon"
# the menu entry must name the program by its full path: ~/.local/bin is not
# always on the search path of the desktop
sed "s|^Exec=.*|Exec=$bin|" "$here/$id.desktop" > "$desktop"
chmod 644 "$desktop"
echo "Installed pqc-gui in $prefix"
echo "Start it from your application menu (it may take a moment to appear), or run: $bin"

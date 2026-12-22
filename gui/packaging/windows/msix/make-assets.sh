#!/bin/sh
# Make the tile and logo pictures of the Microsoft Store package from
# ../../../assets/icon.svg. Needs rsvg-convert. Run it after changing the icon
# and commit the results.
set -eu
cd "$(dirname "$0")"
icon=$(cd ../../../assets && pwd)/icon.svg
out=Assets

render() { rsvg-convert -w "$1" -h "$1" "$icon" -o "$out/$2"; }

render 44 Square44x44Logo.png
render 150 Square150x150Logo.png
render 50 StoreLogo.png

# the wide tile: the icon in the middle of a transparent 310 x 150 picture
# (the 150 x 150 picture is embedded, so the wrapper needs no other file)
wrapper=$(mktemp "${TMPDIR:-/tmp}/wide.XXXXXX")
data=$(base64 < "$out/Square150x150Logo.png" | tr -d '\n')
cat > "$wrapper" <<SVG
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="310" height="150" viewBox="0 0 310 150">
  <image xlink:href="data:image/png;base64,$data" x="80" y="0" width="150" height="150"/>
</svg>
SVG
rsvg-convert "$wrapper" -o "$out/Wide310x150Logo.png"
rm -f "$wrapper"
ls -l "$out"

#!/bin/sh
# Make every icon file from icon.svg. Needs rsvg-convert, and iconutil (macOS) for
# the .icns. Run it after changing the SVG and commit the results.
set -eu
cd "$(dirname "$0")"

render() { rsvg-convert -w "$1" -h "$1" icon.svg -o "$2"; }

# the window icon, and the icon of the Linux package
render 256 icon-256.png
render 512 icon-512.png

# macOS: an icon set made into an .icns
rm -rf icon.iconset && mkdir icon.iconset
for s in 16 32 128 256 512; do
  render "$s" "icon.iconset/icon_${s}x${s}.png"
  render "$((s * 2))" "icon.iconset/icon_${s}x${s}@2x.png"
done
iconutil -c icns icon.iconset -o icon.icns
rm -rf icon.iconset

# Windows: an .ico holding PNG images of several sizes
for s in 16 24 32 48 64 128 256; do render "$s" "/tmp/pqc-icon-$s.png"; done
python3 - <<'PY'
import struct
sizes = [16, 24, 32, 48, 64, 128, 256]
images = [open(f"/tmp/pqc-icon-{s}.png", "rb").read() for s in sizes]
out = struct.pack("<HHH", 0, 1, len(sizes))
offset = 6 + 16 * len(sizes)
for s, data in zip(sizes, images):
    out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
open("icon.ico", "wb").write(out + b"".join(images))
PY
rm -f /tmp/pqc-icon-*.png
ls -l icon.svg icon-256.png icon-512.png icon.icns icon.ico

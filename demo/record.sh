#!/bin/sh
# Records assets/hero.gif from the real tool. Needs vhs, ttyd, ffmpeg, gifsicle, psql and `uv sync`.
set -eu
cd "$(dirname "$0")/.."
mkdir -p tmp assets
vhs demo/hero.tape >/dev/null
ffmpeg -v error -y -i tmp/hero.mp4 -vf "fps=12,split[a][b];[a]palettegen=max_colors=48[p];[b][p]paletteuse=dither=none" tmp/hero.gif
# Open on the last picture, because some pages show only the first frame of a GIF.
gifsicle -U tmp/hero.gif -d150 '#-1' --same-delay '#0--2' -d450 '#-1' -o tmp/hero-2.gif
gifsicle -O3 --lossy=60 tmp/hero-2.gif -o assets/hero.gif
echo "assets/hero.gif: $(($(wc -c <assets/hero.gif) / 1024)) KB"

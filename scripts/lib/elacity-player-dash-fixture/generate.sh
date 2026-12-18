#!/bin/sh
# Rebuild this test-only item with FFmpeg 9.0.1 (libx264 and AAC).
# Both tracks are synthetic. Pass an empty output directory and compare
# the manifest and fragments here before replacing the fixture.
set -eu
cd "${1:?supply an empty output directory}"
test -z "$(ls -A)" || { echo 'Output directory must be empty' >&2; exit 1; }
exec ffmpeg -nostdin -n -hide_banner -loglevel error \
  -f lavfi -i testsrc=size=320x240:rate=25 \
  -f lavfi -i sine=frequency=440:sample_rate=48000 \
  -t 3 -map 0:v -map 1:a \
  -c:v libx264 -threads:v 1 -profile:v high -level 4.0 -pix_fmt yuv420p \
  -g 25 -keyint_min 25 -sc_threshold 0 \
  -c:a aac -b:a 64k -ac 2 \
  -f dash -seg_duration 1 -use_template 1 -use_timeline 0 \
  -init_seg_name 'init-$RepresentationID$.m4s' \
  -media_seg_name 'chunk-$RepresentationID$-$Number%05d$.m4s' \
  -adaptation_sets 'id=0,streams=v id=1,streams=a' item.mpd

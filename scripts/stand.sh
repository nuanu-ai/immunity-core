#!/bin/sh
# Runs the hard-conditions stand (tests/hard.rs) on the release build, one case at a time,
# and prints the figures written under target/stand/ as one table.
#
# Set IMMUNITY_STAND=small for a quick run that finishes in seconds. Any arguments are passed
# through to the test binary as filters (for example, `scripts/stand.sh event_storm`).
set -eu
cd "$(dirname "$0")/.."
. ./scripts/rust-path.sh
. ./scripts/prerequisites.sh
rust_prerequisites

stand_dir="${CARGO_TARGET_DIR:-target}/stand"
mkdir -p "$stand_dir"
if [ $# -eq 0 ]; then
  for f in killed_at_any_moment event_storm log_left_unread lock_under_check; do
    rm -f "$stand_dir/$f.jsonl"
  done
fi

cargo test --release --test hard -- --ignored --test-threads=1 "$@"

# Print all present JSONL files in fixed case order as one aligned table.
files=
for f in killed_at_any_moment event_storm log_left_unread lock_under_check; do
  if [ -f "$stand_dir/$f.jsonl" ]; then
    files="$files $stand_dir/$f.jsonl"
  fi
done

if [ -z "$files" ]; then
  echo "stand: no figure files found under $stand_dir" >&2
  exit 1
fi

# shellcheck disable=SC2086
/usr/bin/jq -r '
  def fmt_ms:
    if . == null then "-"
    elif . >= 1000 then (((. / 100.0) | round) / 10.0 | tostring) + "s"
    else (. | tostring) + "ms"
    end;
  def fmt_mib:
    if . == null then "-"
    else (((. / 104857.6) | round) / 10.0 | tostring) + "M"
    end;
  [
    .case,
    .item,
    (.wall_ms | fmt_ms),
    ((.user_ms | fmt_ms) + "/" + (.sys_ms | fmt_ms)),
    (.peak_footprint_bytes | fmt_mib),
    ((.disk_read_bytes | fmt_mib) + "/" + (.disk_write_bytes | fmt_mib)),
    (if .store_bytes == null then "-" else (.store_bytes | fmt_mib) + "+" + ((.wal_bytes // 0) | fmt_mib) end),
    (.note // "")
  ] | @tsv
' $files | /usr/bin/awk -F '\t' '
  BEGIN {
    n = 1
    h[1]="CASE"; h[2]="ITEM"; h[3]="WALL"; h[4]="CPU(u/s)"; h[5]="PEAK_MEM"; h[6]="IO(r/w)"; h[7]="STORE(db+wal)"; h[8]="DETAIL"
    for (c = 1; c <= 8; c++) { row[1, c] = h[c]; w[c] = length(h[c]) }
  }
  {
    n++
    for (c = 1; c <= 8; c++) {
      row[n, c] = $c
      if (c < 8 && length($c) > w[c]) w[c] = length($c)
    }
  }
  END {
    for (r = 1; r <= n; r++) {
      for (c = 1; c <= 7; c++) {
        printf "%-*s  ", w[c], row[r, c]
      }
      printf "%s\n", row[r, 8]
      if (r == 1) {
        for (c = 1; c <= 7; c++) {
          for (k = 0; k < w[c]; k++) printf "-"
          printf "  "
        }
        print "------"
      }
    }
  }
'

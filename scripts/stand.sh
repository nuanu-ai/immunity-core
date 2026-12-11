#!/bin/sh
# Runs the hard-conditions stand (tests/hard.rs) on the release build, one case at a time,
# and prints the figures written under target/stand/ as one table.
#
# Set IMMUNITY_STAND=small for a quick run that finishes in seconds. Any arguments are passed
# through to the test binary as filters (for example, `scripts/stand.sh event_storm`).
#
# A case that fails still leaves its figures: the table is printed for every case that wrote
# any, then the failed cases are named and the script exits with the test binary's status.
set -eu
cd "$(dirname "$0")/.."
. ./scripts/rust-path.sh
. ./scripts/prerequisites.sh
rust_prerequisites

stand_dir="${CARGO_TARGET_DIR:-target}/stand"
mkdir -p "$stand_dir"
if [ $# -eq 0 ]; then
  for f in killed_at_any_moment event_storm log_left_unread lock_under_check sensor_under_load large_mac evaluator_under_check; do
    rm -f "$stand_dir/$f.jsonl"
  done
fi

# The test binary's output is kept to name the failed cases, and its status in a file, since a
# pipeline's status is its last command's.
output="$stand_dir/output.txt"
status_file="$stand_dir/status.txt"
rm -f "$status_file"
{ cargo test --release --test hard -- --ignored --test-threads=1 "$@" 2>&1 ||
  echo "$?" >"$status_file"; } | tee "$output"
status=0
[ ! -f "$status_file" ] || status=$(cat "$status_file")

# Print all present JSONL files in fixed case order as one aligned table.
files=
for f in killed_at_any_moment event_storm log_left_unread lock_under_check sensor_under_load large_mac evaluator_under_check; do
  if [ -f "$stand_dir/$f.jsonl" ]; then
    files="$files $stand_dir/$f.jsonl"
  fi
done

if [ -z "$files" ]; then
  echo "stand: no figure files found under $stand_dir" >&2
  [ "$status" -eq 0 ] || exit "$status"
  exit 1
fi

# A case's lines of each second (kind "second") stay in its file and out of the table.
# shellcheck disable=SC2086
/usr/bin/jq -r '
  select(.kind != "second") |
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

if [ "$status" -ne 0 ]; then
  failed=$(/usr/bin/sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$output" | /usr/bin/tr '\n' ' ')
  echo "stand: failed: ${failed:-the test binary, exit $status}" >&2
  exit "$status"
fi

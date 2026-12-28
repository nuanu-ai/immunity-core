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
stand_dir=$(cd "$stand_dir" && pwd -P)
# A filter can match no case. A previous run's figures must never count as this run's.
run=$(mktemp -d "$stand_dir/run.XXXXXXXX")
trap 'rm -rf "$run"' EXIT
export IMMUNITY_STAND_OUTPUT="$run"

# The test binary's output is kept to name the failed cases, and its status in a file, since a
# pipeline's status is its last command's.
output="$run/output.txt"
status_file="$run/status.txt"
# The feature sql-profile builds in the query profile of queries_on_a_large_store. Its trace is
# registered only when IMMUNITY_SQL_PROFILE is set, which only that case does, so every other
# case runs as without it. The feature rule-profile builds in the rule profile of rule_cost the
# same way, counted only when IMMUNITY_RULE_PROFILE is set.
{ cargo test --release --features sql-profile,rule-profile --test hard -- --ignored --test-threads=1 "$@" 2>&1 ||
  echo "$?" >"$status_file"; } | tee "$output"
cp "$output" "$stand_dir/output.txt"
status=0
[ ! -f "$status_file" ] || status=$(cat "$status_file")

# Show only this run in case order. Keep the last figures of unselected cases on disk.
filters=$#
set --
for f in killed_at_any_moment event_storm log_left_unread lock_under_check sensor_under_load sensor_under_load_utility large_mac evaluator_under_check first_check_with_sessions status_on_a_large_store watcher_on_a_large_store queries_on_a_large_store rule_cost many_applications; do
  if [ -f "$run/$f.jsonl" ]; then
    set -- "$@" "$run/$f.jsonl"
  elif [ "$filters" -eq 0 ]; then
    rm -f "$stand_dir/$f.jsonl"
  fi
done

if [ "$#" -eq 0 ]; then
  echo "stand: this run produced no figures" >&2
  [ "$status" -eq 0 ] || exit "$status"
  exit 1
fi

# Keep jq's exit status even when awk can print a header from empty input.
# A statement of queries_on_a_large_store is in that case's own table, printed by the case, and
# a rule of rule_cost stays in its file.
/usr/bin/jq -er '
  select(.kind != "second" and .kind != "statement" and .kind != "rule") |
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
' "$@" > "$run/table.tsv" || {
  [ "$status" -ne 0 ] || status=1
}
mv "$@" "$stand_dir/"

/usr/bin/awk -F '\t' '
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
' "$run/table.tsv"

if [ "$status" -ne 0 ]; then
  failed=$(/usr/bin/sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$output" | /usr/bin/tr '\n' ' ')
  echo "stand: failed: ${failed:-the test binary, exit $status}" >&2
  exit "$status"
fi

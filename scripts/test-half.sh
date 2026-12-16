#!/bin/sh
# Prints the arguments of `cargo test` that run one share of the test binaries, given as
# N/M (1/2 is the first of two). `./check tests N/M` runs them, and the check on GitHub runs
# the halves side by side.
#
# The binaries are read from the tree, so a new test file is in a share without being named
# anywhere: every file in tests/*.rs, then the unit tests of the programs (`--bins`). The
# package has no library, so these are all that `cargo test` runs. They are dealt to the
# shares by weight, so that the shares take about the same time: heaviest first, each to the
# share with the least so far, the lowest-numbered among equals. The weight of a binary is the
# seconds on its line in scripts/test-times.txt, and one second when it has none. A line that
# is not well formed, or names a binary that is not there, fails with status 2 and prints no
# argument. A share is printed in name order, `--bins` last.
set -eu
cd "$(dirname "$0")/.."
case "${1-}" in
  [1-9]/[1-9]) ;;
  *)
    echo "usage: $0 N/M, a share N of M, both from 1 to 9" >&2
    exit 2
    ;;
esac
n=${1%/*}
m=${1#*/}
if [ "$n" -gt "$m" ]; then
  echo "$0: share $1 does not exist" >&2
  exit 2
fi
times=scripts/test-times.txt
if [ ! -r "$times" ]; then
  echo "$times: cannot be read, and it holds the weights of the test binaries" >&2
  exit 2
fi
# The targets come first, from stdin, then the weights from the file.
{
  for f in tests/*.rs; do basename "$f" .rs; done | LC_ALL=C sort
  echo --bins
} | LC_ALL=C awk -v n="$n" -v m="$m" -v times="$times" '
  FILENAME == "-" { target[++count] = $0; known[$0] = 1; next }
  /^[ \t]*(#|$)/ { next }
  {
    if (NF != 2 || $1 !~ /^[1-9][0-9]*$/) {
      fault = "is not `<whole seconds> <target>`, seconds from 1 up"
    } else if (!($2 in known)) {
      fault = "names " $2 ", which is not a test binary here"
    } else if ($2 in weight) {
      fault = "names " $2 " a second time"
    } else {
      weight[$2] = $1 + 0
      next
    }
    printf "%s:%d: %s\n", times, FNR, fault > "/dev/stderr"
    bad = 1
    exit
  }
  END {
    if (bad) exit 2
    # Heaviest first, equal weights in the order they came: by name, `--bins` last.
    for (i = 1; i <= count; i++) {
      t = target[i]
      j = i - 1
      while (j >= 1 && wt(order[j]) < wt(t)) {
        order[j + 1] = order[j]
        j--
      }
      order[j + 1] = t
    }
    for (s = 1; s <= m; s++) sum[s] = 0
    for (i = 1; i <= count; i++) {
      low = 1
      for (s = 2; s <= m; s++) if (sum[s] < sum[low]) low = s
      sum[low] += wt(order[i])
      share[order[i]] = low
    }
    for (i = 1; i <= count; i++) {
      t = target[i]
      if (share[t] != n) continue
      if (t == "--bins") print "--bins"
      else print "--test " t
    }
  }
  function wt(t) { return (t in weight) ? weight[t] : 1 }
' - "$times"

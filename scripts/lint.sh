#!/bin/sh
# Rules of CLAUDE.md that a plain grep over the repository's own files can hold. Run by
# `./check lint`. Each failure names the rule and where it is broken; a file it cannot read
# fails too, so no rule passes because its file went missing.
cd "$(dirname "$0")/.." || exit 2
failed=0
fail() {
  echo "lint: $*" >&2
  failed=1
}
# grep's own status: 0 found, 1 not found, anything else could not read.
absent() {
  why=$1
  shift
  /usr/bin/grep -H "$@"
  case $? in
    0) fail "$why" ;;
    1) ;;
    *) fail "could not read what this rule is checked on: $why" ;;
  esac
}

# Nothing tailored to one machine: the collector's scripts name no home folder.
absent "a home folder in the collector's scripts" -rnF -e /Users/ -e '~/' scripts/event-level scripts/collector
# The probe only reads a server. It runs no command inside a container.
absent "a command run inside a container in the probe" -nF ' exec ' scripts/probe.sh
# Every commit runs the tests: the two halves of the check on GitHub name the test binaries
# and --bins, so a library target's unit tests would run in neither.
absent "a library target, whose tests neither half of ./check runs" -nF '[lib]' Cargo.toml
[ ! -e src/lib.rs ] || fail "src/lib.rs, a library target whose tests neither half of ./check runs"

# The pages are drawn from what the commands answer: no file that draws a page reads the store or
# takes the state the status is built from. Left out, as in the rule below, is a test module: a
# test may make a store to build the messages a page is drawn from.
pages=$(git -c core.quotePath=false ls-files src/view.rs src/happens.rs src/not_read_here.rs \
  src/pages.rs 'src/pages/*.rs') ||
  fail "could not list the files that draw a page, which are checked for the store"
if [ -n "$pages" ]; then
  if store=$(printf '%s\n' "$pages" | /usr/bin/tr '\n' '\0' | /usr/bin/xargs -0 /usr/bin/awk '
    skip { if ($0 ~ /^}/) skip = 0; next }
    test { test = 0; if ($0 ~ /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/) { skip = 1; next } }
    /^#\[cfg\(test\)\]$/ { test = 1 }
    /rusqlite|status::State/ { print FILENAME ":" FNR ": " $0 }'); then
    [ -z "$store" ] || fail "the store, or the status's state, in a file that draws a page: $store"
  else
    fail "could not read the files that draw a page, which are checked for the store"
  fi
fi

# Every file the core reads is opened one way, by src/open.rs. Left out: the store (SQLite and
# its locks), the install (service.rs), tests (a test module, or a `#[cfg(test)]` module, which
# rustfmt closes at the first column), and src/event_log/files.rs, whose readers of what the collector
# and its installer write (the log read by offset, the record of what is collected, the notes
# of what was removed) are not yet moved and are their own change.
# The collector and its filter are programs of their own that share no module with the core, and
# what the filter opens is a named pipe, which src/open.rs refuses.
sources=$(git -c core.quotePath=false ls-files 'src/*.rs') ||
  fail "could not list the sources, whose reads of files are checked"
if reads=$(printf '%s\n' "$sources" | /usr/bin/grep -vxE \
  'src/(open|store|service|event_log/files|bin/immunity-collector|bin/filter/connections)\.rs|src/.*/tests(\.rs|/.*)' | /usr/bin/tr '\n' '\0' |
  /usr/bin/xargs -0 /usr/bin/awk '
  skip { if ($0 ~ /^}/) skip = 0; next }
  test { test = 0; if ($0 ~ /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/) { skip = 1; next } }
  /^#\[cfg\(test\)\]$/ { test = 1 }
  /File::open|fs::read\(|fs::read_to_string|\.read\(true\)/ { print FILENAME ":" FNR ": " $0 }'); then
  [ -z "$reads" ] || fail "a read of a file outside src/open.rs: $reads"
else
  fail "could not read the sources, whose reads of files are checked"
fi

# Every tool the core starts and waits for goes through src/tools.rs, with a time limit and output
# caps, staying in its caller's process group. Left out: src/background.rs (the long-lived hourly
# full check, which has its own process group, awake time limit and lifetime pipe) and tests.
# The collector is a program of its own that shares no module with the core.
if tools=$(printf '%s\n' "$sources" | /usr/bin/grep -vxE \
  'src/(tools|background|bin/immunity-collector)\.rs|src/.*/tests(\.rs|/.*)' | /usr/bin/tr '\n' '\0' |
  /usr/bin/xargs -0 /usr/bin/awk '
  skip { if ($0 ~ /^}/) skip = 0; next }
  test { test = 0; if ($0 ~ /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/) { skip = 1; next } }
  /^#\[cfg\(test\)\]$/ { test = 1 }
  /Command::new/ { print FILENAME ":" FNR ": " $0 }'); then
  [ -z "$tools" ] || fail "Command::new outside src/tools.rs and src/background.rs: $tools"
else
  fail "could not read the sources, whose tool starts are checked"
fi

# Every write to the store goes through one of its two ways in src/store.rs: `store::write`, which
# checks the store and takes the run lock, or `store::write_held`, for a step of the watcher, which
# holds the lock across its steps. Only a connection that can write writes, so the rule is held on
# where one is opened, in the same files and with the same tests left out as the rule above. Left
# out by name: the full check (`run`) and the watcher's reading (`read_held`), which hold the lock
# and open the store themselves, and the watcher's evaluator (`connect` in src/evaluator.rs), which
# takes the run lock for each write and opens the store under it. A `use` of those functions, which
# would hide them under another name, is refused anywhere.
if writes=$(printf '%s\n' "$sources" | /usr/bin/grep -vxE \
  'src/store\.rs|src/.*/tests(\.rs|/.*)' | /usr/bin/tr '\n' '\0' |
  /usr/bin/xargs -0 /usr/bin/awk '
  FNR == 1 { fn = "" }
  skip { if ($0 ~ /^}/) skip = 0; next }
  test { test = 0; if ($0 ~ /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/) { skip = 1; next } }
  /^#\[cfg\(test\)\]$/ { test = 1 }
  match($0, /^ *(pub(\([a-z]+\))? )?fn [a-z0-9_]+/) {
    fn = substr($0, RSTART, RLENGTH); sub(/.* /, "", fn) }
  /store::(open|open_or_make)\(|Connection::open/ &&
    FILENAME ":" fn !~ /^src\/(check\.rs:run|watch\.rs:read_held|evaluator\.rs:connect)$/ ||
    /store::write_held\(/ && FILENAME ":" fn !~ /^src\/watch\.rs:(sample|mark)$/ ||
    /^ *use crate::store::.*(open|write_held)/ {
    print FILENAME ":" FNR ": " $0 }'); then
  [ -z "$writes" ] || fail "a write to the store outside store::write and store::write_held: $writes"
else
  fail "could not read the sources, whose writes to the store are checked"
fi

# The modules under src/ are in layers, lowest first, and a module uses its own layer and the
# layers below (scripts/layers.txt). A module is a file or a folder directly under src/; what
# main.rs itself defines is the module `main`. Read is every `crate::` path outside a comment:
# a line that begins with `//`, or with `-- `, which is a comment of the SQL a string holds (a
# line of Rust that began so would be a double negation, which rustfmt rewrites and the compiler
# warns of),
# and every chain of `super::` that reaches the crate (as many as the file is deep under src/,
# and one more inside a module written in the file), with the tests left out as in the rules
# above, and the line after a `#[cfg(test)]`. A use of a layer above is refused unless the file
# lists the pair with the number of places it stands at, as the uses that existed when the rule
# was made are. A listed pair at more places than its number is refused, and one at fewer, or no
# longer in the code, is refused until its line says so: the list and its numbers only shrink.
# A module in no layer and a layer naming no module are refused too. The programs under src/bin,
# the collector's filter, are programs of their own that share no module with the core, so they
# are in no layer.
if upward=$(printf '%s\n' "$sources" | /usr/bin/grep -vE '^src/(.*/tests(\.rs|/.*)|bin/.*)$' |
  /usr/bin/tr '\n' '\0' | /usr/bin/xargs -0 /usr/bin/awk -v map=scripts/layers.txt '
  function use(what) { uses++; user[uses] = from; used[uses] = what; at[uses] = FILENAME ":" FNR }
  # The names a `crate::{...}` group starts its paths with; it may run over several lines.
  function group(text,   i, c) {
    for (i = 1; i <= length(text) && depth > 0; i++) {
      c = substr(text, i, 1)
      if (c ~ /[A-Za-z0-9_]/) { if (depth == 1 && first) word = word c; continue }
      if (word != "") { use(word); word = ""; first = 0 }
      if (c == ",") first = 1
      if (c == "{") depth++
      if (c == "}") depth--
    }
  }
  FILENAME == map {
    if ($0 ~ /^(#|[[:space:]]*$)/) next
    if ($1 == "layer" && $2 ~ /^[a-z]+:$/) {
      if (!($2 in level)) level[$2] = ++top
      for (i = 3; i <= NF; i++) {
        if ($i in layer) print map ":" FNR ": " $i " is named in a layer twice"
        layer[$i] = level[$2]; of[$i] = substr($2, 1, length($2) - 1)
      }
      next
    }
    if ($1 == "up" && NF == 4 && $4 ~ /^[1-9][0-9]*$/) {
      listed[$2 " " $3] = FNR; places[$2 " " $3] = $4
      next
    }
    print map ":" FNR ": neither a layer nor a listed use: " $0
    next
  }
  FNR == 1 {
    from = FILENAME; sub(/^src\//, "", from); deep = split(from, part, "/")
    sub(/(\.rs|\/.*)$/, "", from); module[from] = 1
  }
  skip { if ($0 ~ /^}/) skip = 0; next }
  test { test = 0; if ($0 ~ /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/) skip = 1; next }
  /^[[:space:]]*#\[cfg\(test\)\]$/ { test = 1; next }
  /^[[:space:]]*(\/\/|-- )/ { next }
  /^(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{$/ { inner = 1 }
  /^}/ { inner = 0 }
  {
    line = $0
    if (depth > 0) { group(line); next }
    while (match(line, /(crate::|(super::)+)(\{|[A-Za-z0-9_]+)/)) {
      path = substr(line, RSTART, RLENGTH); what = path; sub(/^.*::/, "", what)
      line = substr(line, RSTART + RLENGTH)
      if (path !~ /^crate::/ && length(path) - length(what) != 7 * (deep + inner)) continue
      if (what == "{") { depth = 1; first = 1; word = ""; group(line); break }
      use(what)
    }
  }
  END {
    for (m in module) if (!(m in layer)) print "src/" m " is in no layer of " map ": put it in one"
    for (m in layer) if (!(m in module))
      print map ": " m " is in a layer and is no module under src/: take it off"
    for (i = 1; i <= uses; i++) {
      a = user[i]; b = (used[i] in module) ? used[i] : "main"
      if (!(a in layer) || !(b in layer) || layer[b] <= layer[a]) continue
      p = a " " b; where[p] = where[p] " " at[i]
      if (found[p]++ || (p in listed)) continue
      print at[i] ": " a " (" of[a] ") uses " b " (" of[b] "), of a layer above its own"
    }
    for (p in listed) {
      if (!(p in found))
        print map ":" listed[p] ": the use of " p " is listed and is no longer in the code," \
          " or is not of a layer above: take it off"
      else if (found[p] > places[p])
        print map ":" listed[p] ": " p " is listed at " places[p] " places and stands at " \
          found[p] ", one of them new:" where[p]
      else if (found[p] < places[p])
        print map ":" listed[p] ": " p " is listed at " places[p] " places and stands at " \
          found[p] ": lower the number"
    }
  }' scripts/layers.txt); then
  [ -z "$upward" ] || fail "the layers of scripts/layers.txt are not kept: $upward"
else
  fail "could not read scripts/layers.txt or the sources, whose layers are checked"
fi

# The rules in the header of the check's workflow. Comments may name what is refused.
# A pull request from a fork never runs with the base repository's token and secrets.
absent "pull_request_target in a workflow" -rnE '^[^#]*pull_request_target' .github/workflows
# The cache's key is exact, so no run restores a cache saved under another lockfile.
absent "restore-keys in a workflow" -rnE '^[^#]*restore-keys' .github/workflows
# actions/cache restores and saves in every run; only its restore and save parts are used, so
# saving can be limited to main.
absent "actions/cache, which saves in every run, in a workflow" -rnE '^[^#]*actions/cache@' \
  .github/workflows
# The rules below read the workflows as text, so no text may stand for other text: no YAML
# escape or line joined by a backslash, no quoted key, no tab.
absent "a backslash in a workflow" -rnF '\' .github/workflows
absent "a quoted uses key in a workflow" -rnE "[\"']uses[\"']" .github/workflows
absent "a tab in a workflow" -rnF "$(printf '\t')" .github/workflows
# Every action is pinned by a full commit hash. A local action has none, so it is refused too.
# One reference is by branch: the check's own steps for the project's Mac, in this repository,
# at main, which is the one ref the Mac's runner group admits that file at.
own_mac='\.github/workflows/check\.yml:[0-9]+:    uses: nuanu-ai/immunity-core/\.github/workflows/check-mac\.yml@main'
if uses=$(/usr/bin/grep -rnE '^[^#]*uses[[:space:]]*:' .github/workflows); then
  unpinned=$(printf '%s\n' "$uses" |
    /usr/bin/grep -vE '^[^:]+:[0-9]+: *(- )?uses: [^@ ]+@[0-9a-f]{40}( #.*)?$' |
    /usr/bin/grep -vxE "$own_mac")
  [ -z "$unpinned" ] || fail "an action not pinned by a full commit hash: $unpinned"
else
  fail "could not read the workflows, or none names an action"
fi
# Only a run for a push to main saves the cache. Its one step must be exactly this text, so
# whoever changes it changes this file in the same commit. A line indented deeper after it
# would belong to the step, so the next line that is not empty is indented less.
save_step=$(
  cat <<'STEP'
      - name: Save what main compiled
        if: github.event_name == 'push' && steps.cache.outputs.cache-hit != 'true'
        uses: actions/cache/save@caa296126883cff596d87d8935842f9db880ef25 # v5.1.0
        with:
          path: ${{ env.CACHED }}
          key: ${{ steps.cache.outputs.cache-primary-key }}
STEP
)
saves=$(/usr/bin/grep -rnoF cache/save .github/workflows)
if [ "$(printf '%s\n' "$saves" | /usr/bin/grep -c .)" -ne 1 ]; then
  fail "cache/save is not named exactly once in .github/workflows: ${saves:-nowhere}"
else
  file=${saves%%:*}
  at=${saves#*:}
  first=$((${at%%:*} - 2))
  [ "$first" -ge 1 ] && [ "$(/usr/bin/sed -n "$first,$((first + 5))p" "$file")" = "$save_step" ] &&
    ! /usr/bin/sed -n "$((first + 6)),\$p" "$file" | /usr/bin/grep -v '^ *$' | /usr/bin/head -1 |
    /usr/bin/grep -q '^       ' ||
    fail "$file: the step that saves the cache is not the one scripts/lint.sh holds"
fi

# No file is longer than one read of a file returns to an agent in the tools this project is
# built with, so an agent working on a file sees all of it. Counted is every file git holds as
# text, except Cargo.lock, the code generated from the schema, the samples of the contract's
# messages, which a test writes from the core's own answers and no one edits, and what lies
# under a folder holding a NOTICE, which is copied from another project. The files longer than that today are
# listed; the list only shrinks, and a file on it is split when it is next reworked.
ceiling=2000
longer_today=$(/bin/cat scripts/long-files.txt 2>/dev/null) || fail "could not read scripts/long-files.txt"
if held=$(git -c core.quotePath=false ls-files --eol); then
  counted=$(printf '%s\n' "$held" | /usr/bin/awk -F '\t' '
    $1 !~ /^i\/-text/ { file[++n] = $2 }
    $2 ~ /\/NOTICE$/ { copied[substr($2, 1, length($2) - 6)] = 1 }
    END { for (i = 1; i <= n; i++) { keep = 1; for (d in copied) if (index(file[i], d) == 1) keep = 0
      if (keep) print file[i] } }')
  over=
  while IFS= read -r f; do
    case $f in Cargo.lock | contract/src/immunity.v1.rs | contract/samples/*.json) continue ;; esac
    lines=$(/usr/bin/wc -l <"$f") || { fail "could not read $f to count its lines"; continue; }
    [ $((lines)) -le "$ceiling" ] && continue
    over="$over$f
"
    printf '%s\n' "$longer_today" | /usr/bin/grep -qxF -e "$f" ||
      fail "$f is longer than $ceiling lines, more than one read shows an agent: split it"
  done <<EOF
$counted
EOF
  while IFS= read -r f; do
    [ -z "$f" ] || printf '%s' "$over" | /usr/bin/grep -qxF -e "$f" || fail "$f is on the list" \
      "of files longer than $ceiling lines in scripts/long-files.txt but is not, or is gone: take it off"
  done <<EOF
$longer_today
EOF
else
  fail "could not list the files git holds, whose length is checked"
fi

exit "$failed"

# The event level's filter, run by Apple's jq as root (collect.sh). One line of eslogger in,
# one line out that keeps only what the reader uses: this is a list of what is kept, not of
# what is removed. How far behind the events the log may fall before the filter lets create and
# rename go unread, and before it ends its run, is at the end of this file.
#
# A program start (exec) keeps eslogger's own names and nesting: the numbers that count
# losses, the time, its image, arguments, working directory, ids, signer and parent image.
# The environment and file descriptors above all never reach a disk. A field eslogger no
# longer gives is written as null, and the reader takes a missing field it needs as a change
# of format.
#
# Who a process is, beside its pid: the pid's version from its audit token and its start time,
# for the process a program start creates (event.exec.target), for the process that acted
# (process) in a program start and in a file event, and the pid and pid version of the
# parent (event.exec.target.parent_audit_token) and of the process responsible for the one
# started (responsible_audit_token). The users and groups of an audit token (euid, egid, ruid,
# rgid) are kept for the process started and the process that acted, and the process group
# (group_id) of the one started. A program start also keeps the script it names
# (event.exec.script.path) and the code-signing flags of the program started; of the process
# that acted, in a program start and in a file event, the signer is kept: signing_id, team_id,
# is_platform_binary and codesigning_flags.
#
# Every value kept has one of four shapes, each through one helper below: a text, a whole
# number the reader holds exactly (0 to 2^53 - 1), true or false, or a list of texts. A value
# of any other shape is written as null, so nothing else is ever carried under these names. An
# audit token is an object, of which the named numbers are kept, or the eight numbers of
# audit_token_t, kept as they are; `token` is the one definition for every token kept.
#
# A file event (create, rename, deleteextattr, gatekeeper_user_override) keeps less than a
# program start: schema_version, seq_num and time, the path of the program that did it
# (process.executable.path) and who it is, and of the event only its path and what names it.
# For create and rename, eslogger gives a destination as an existing file, `existing_file.path`,
# or as a new path, `new_path.dir.path` and `new_path.filename`, which are joined here, with a
# rename's `source`. For deleteextattr, it keeps `target` as a path and `extattr` as a text.
# For gatekeeper_user_override, Endpoint Security's header gives `file` as a union: a path as
# text, or a file with a path. No public sample of eslogger's JSON for this event is known to
# this project, so the shape is taken from the header's union and not from a sample: it accepts
# a non-empty text under `file`, or an object with `path` that `path_of` accepts, and keeps
# `sha256` only when it arrives as a text, keeping nothing else of the event. A file event
# whose shape this does not know, or whose path eslogger marks as truncated, is written as its
# kind with nothing in it, the numbers kept, so the reader counts it as an unreadable file
# event and never as nothing.
#
# jq runs with --raw-input. A line it cannot read as JSON (a lone UTF-16 surrogate such as
# \ud800, a raw control character), a line that is not an object or has no event, and one it
# cannot shape for any other reason, is written as the marker {"unreadable":true}: the reader
# counts it as a line that could not be read, apart from what the kernel dropped, and the
# stream goes on. Nothing here decides which event matters: it only keeps fields.
def text: if type == "string" then . else null end;
def whole: if type == "number" and . >= 0 and . <= 9007199254740991 and . == floor
    then . + 0 else null end;
def flag: if type == "boolean" then . else null end;
def texts: if type == "array" and all(.[]; type == "string") then . else null end;
# A value under a path, or null when a step on the way is not an object.
def at(f): try f catch null;
def path_of: if type == "object" and (.path | type) == "string" and .path_truncated != true
    then .path else error("not a path") end;
def destination:
    if (.existing_file | type) == "object" then .existing_file | path_of
    elif (.new_path | type) == "object" and (.new_path.filename | type) == "string"
        and (.new_path.filename | length) > 0
        then (.new_path.dir | path_of) as $dir
        | if ($dir | endswith("/")) then $dir else $dir + "/" end + .new_path.filename
    else error("no destination") end;
def attr: text | if . != null and length > 0 then . else error("no extattr") end;
# Shape taken from Endpoint Security's header union for es_event_gatekeeper_user_override_t,
# not from a sample: either a path as text, or an es_file_t object with `path`.
def override_file:
    if (text | . != null and length > 0) then text else path_of end;
def token: if type == "object" then {pid: (.pid | whole), pidversion: (.pidversion | whole)}
    elif type == "array" and length == 8 and all(.[]; whole != null) then map(whole)
    else null end;
# A token with its users and groups.
def owned: if type == "object"
    then token + {euid: (.euid | whole), egid: (.egid | whole), ruid: (.ruid | whole),
        rgid: (.rgid | whole)}
    else token end;
# Who a process is, when it started, and who signed it.
def who: {audit_token: (at(.audit_token) | owned), start_time: (at(.start_time) | text),
    signing_id: (at(.signing_id) | text), team_id: (at(.team_id) | text),
    is_platform_binary: (at(.is_platform_binary) | flag),
    codesigning_flags: (at(.codesigning_flags) | whole)};
def marker: {unreadable: true};
# The line kept of one message read. The kind is the event's one key. A message that is not an
# object, or whose event is not an object with a key, has no kind as text: taking it, or making
# a key of it below, fails, and `one` or `read` writes the marker.
def kept:
  . as $m
  | ($m.event | keys_unsorted[0]) as $kind
  | if $kind == "create" or $kind == "rename" or $kind == "deleteextattr"
        or $kind == "gatekeeper_user_override" then
        {schema_version: ($m.schema_version | whole), seq_num: ($m.seq_num | whole),
          time: ($m.time | text)}
        + (try (
            {process: ({executable: {path: ($m.process.executable | path_of)}}
               + ($m.process | who)),
             event: {($kind): ($m.event[$kind] |
               if $kind == "create" then
                 {destination: (.destination | destination)}
               elif $kind == "rename" then
                 {destination: (.destination | destination), source: (.source | path_of)}
               elif $kind == "deleteextattr" then
                 {target: (.target | path_of), extattr: (.extattr | attr)}
               else
                 {file: (.file | override_file)}
                 + if (.sha256 | text) != null then {sha256: (.sha256 | text)} else {} end
               end)}}
          ) catch {event: {($kind): {}}})
      else
        {schema_version: ($m.schema_version | whole), version: ($m.version | whole),
          seq_num: ($m.seq_num | whole), global_seq_num: ($m.global_seq_num | whole),
          time: ($m.time | text)}
        + if $kind == "exec" then
            {process: ({executable: {path: (at($m.process.executable.path) | text)}}
               + (at($m.process) | who)),
             event: {exec: (at($m.event.exec) | {
               args: (at(.args) | texts),
               cwd: {path: (at(.cwd.path) | text)},
               script: (at(.script)
                 | if type == "object" then (try {path: path_of} catch null) else null end),
               target: (at(.target) | {
                 executable: {path: (at(.executable.path) | text)},
                 audit_token: (at(.audit_token) | owned),
                 start_time: (at(.start_time) | text),
                 parent_audit_token: (at(.parent_audit_token) | token),
                 responsible_audit_token: (at(.responsible_audit_token) | token),
                 group_id: (at(.group_id) | whole),
                 ppid: (at(.ppid) | whole),
                 signing_id: (at(.signing_id) | text),
                 team_id: (at(.team_id) | text),
                 is_platform_binary: (at(.is_platform_binary) | flag),
                 codesigning_flags: (at(.codesigning_flags) | whole)})})}}
          else {event: {($kind): {}}} end
    end;
# One line of eslogger, read: what is written for it.
def one: try (fromjson | kept) catch marker;
# One line of eslogger, read with its `time` as eslogger gave it, null when the line is the
# marker.
def read: try (fromjson | [kept, .time]) catch [marker, null];
# A whole number read from a line's raw text right after its key $key (which carries its opening
# quote and colon, so `"seq_num":` never matches `"global_seq_num":` and cannot stand inside a
# valid JSON string, where quotes are escaped), ending at `,` or `}`. Returns null when the key
# is absent or its value is not a plain whole number in `whole`'s range.
def whole_text($key):
  split($key)
  | if length < 2 then null
    else (.[1][0:18]) as $s
      | ($s | split(",")[0] | split("}")[0]) as $d
      | if ($d | length) < ($s | length) then
          (try ($d | tonumber | whole) catch null) as $n
          | if $n != null and ($n | tostring) == $d then $n else null end
        else null end
    end;
# A create or rename line let go unread while the filter is behind: returns [short_line, seq_num]
# when both numbers can be read from the raw text, or null so the caller falls back to `one`.
# Checking `contains` for schema_version 1 and the expected next seq_num avoids splitting the
# line in the common case, staying exact because quotes inside valid JSON strings are escaped.
def let_go($kind; $next):
  (if contains("\"schema_version\":1,") then 1 else whole_text("\"schema_version\":") end) as $sv
  | (if $next <= 9007199254740991 and contains("\"seq_num\":" + ($next | tostring) + ",") then
       $next
     else whole_text("\"seq_num\":") end) as $sn
  | if $sv != null and $sn != null then
      [{schema_version: $sv, seq_num: $sn, event: {($kind): {}}}, $sn]
    else null end;
# How many seconds a line's `time` is behind the clock, from eslogger's form in UTC
# (2026-10-04T00:00:02.910230074Z, with nine digits after the seconds, or any other number of
# them, or none), to the second: a time ahead of the clock gives a number below zero. Only that
# form is taken, from the start of the text to its end (\A and \z: jq's `$` would also match
# before a last newline). jq's strptime takes no fraction, so the time is cut after its seconds,
# and it takes days that do not exist, such as February 31, as days of the next month, so the
# time is taken only when the seconds it gives are written back as the same text. A time in any
# other form, or one jq cannot read, gives null.
def behind:
  if type == "string"
    and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z\\z")
  then .[0:19] as $second
    | try ($second | strptime("%Y-%m-%dT%H:%M:%S") | mktime) catch null
    | if . != null and todate == $second + "Z" then now - . else null end
  else null end;
# How far behind the log may fall. eslogger never waits for its reader and drops nothing: what
# the filter has not taken it holds in its own memory, with no bound, and on a Mac too busy to
# give the filter its share it was seen to hold gigabytes while the log fell many minutes behind.
# So the filter bounds the delay itself, with one number collect.sh gives it: $bound (BEHIND).
# The bound holds while the times the filter looks at are ones it can read and the clock does
# not step: a time it cannot read changes nothing, and a line dated ahead of the clock, as after
# the clock is set back, is not late. jq runs once over the whole stream (--null-input, every line
# through `inputs`) and keeps between lines whether the last look was over half or all of the
# bound, whether it is letting file events go, how many lines have passed since the last look,
# and the last seq_num let go for create and rename.
#
# Every fiftieth line (the first line among them) is always read and written whole, and its time
# is compared with the clock. A delay is then seen at most fifty lines late.
#
# Two looks in a row more than half the bound behind ($bound / 2) turn letting go on; one look
# at or under half the bound turns it off; a look whose time gives no delay (null) changes
# nothing. While letting go, a non-fiftieth line whose text holds `"event":{"create":{` or
# `"event":{"rename":{` is not read as JSON and is written as the short unreadable file event
# `{"schema_version":N,"seq_num":N,"event":{"<kind>":{}}}` with both numbers taken from its text
# (falling back to `one` when either cannot be read as a whole number), so the reader advances
# that kind's numbering, counts one unreadable file event and opens uncertainty at once while
# program starts, deleteextattr and gatekeeper_user_override are still read whole.
#
# A look whose time is more than $bound seconds behind the clock is a late look. A look at or
# under the bound, or ahead of the clock, clears the late look. When two looks in a row are late,
# the filter writes the line it read at the second one and ends in silence (halt): an end of this
# kind is the bound at work and no failure of the scripts, and a line on the error stream would
# have the core call the level failing until the next run wrote. collect.sh then asks launchd to
# stop eslogger, and what eslogger held goes with it; launchd starts the filter again, which
# starts a new eslogger. The reader counts the new run as a loss of unknown size for program
# starts and for file events, and that count is the record of the end. Requiring two looks in a
# row keeps one old line among fresh ones, as after a Mac wakes from sleep, from letting events
# go or ending the run.
($bound / 2) as $half
| foreach inputs as $line ({late: false, half: false, letting: false, since: 49, c: 0, r: 0, out: null};
    if .since < 49 then
      if .letting then
        if ($line | contains("\"event\":{\"create\":{")) then
          (.c + 1) as $next
          | ($line | let_go("create"; $next)) as $g
          | if $g != null then
              {late, half, letting, since: (.since + 1), c: $g[1], r, out: $g[0]}
            else
              {late, half, letting, since: (.since + 1), c, r, out: ($line | one)}
            end
        elif ($line | contains("\"event\":{\"rename\":{")) then
          (.r + 1) as $next
          | ($line | let_go("rename"; $next)) as $g
          | if $g != null then
              {late, half, letting, since: (.since + 1), c, r: $g[1], out: $g[0]}
            else
              {late, half, letting, since: (.since + 1), c, r, out: ($line | one)}
            end
        else
          {late, half, letting, since: (.since + 1), c, r, out: ($line | one)}
        end
      else
        {late, half, letting, since: (.since + 1), c, r, out: ($line | one)}
      end
    else
      ($line | read) as [$out, $time]
      | ($time | behind) as $behind
      | if $behind == null then
          {late, half, letting, since: 0, c, r, out: $out}
        elif $behind > $bound then
          {late: true, half: true, letting: .half, since: 0, c, r, out: $out, ends: .late}
        elif $behind > $half then
          {late: false, half: true, letting: .half, since: 0, c, r, out: $out}
        else
          {late: false, half: false, letting: false, since: 0, c, r, out: $out}
        end
    end;
    .out,
    (if .ends then halt else empty end))

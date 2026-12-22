# The event level's filter, run by launchd as root (ai.nuanu.immunity.core.event-filter):
#   /bin/sh collect.sh <folder of the installed scripts> <events FIFO> <log folder>
# eslogger writes every program start, and every file created or renamed, into the FIFO
# (ai.nuanu.immunity.core.eslogger). The core's own program immunity-filter keeps of each line
# only what the reader uses, so a program's environment and file descriptors never reach a disk,
# and Apple's rotatelogs appends that to the log. rotatelogs starts a new file at the hour and
# when the file reaches SEGMENT_MIB, and each time it starts one it runs rotated.sh, which runs
# tidy.sh: the log is brought under its cap at every new file, not only every minute.
#
# A file is named by when this run of the filter began and when the file was started, both in
# UTC to the second: exec-<run>-<start>.jsonl. rotatelogs names the first file of a run, and
# each file it starts at the hour, by the start of the hour, and a file it starts at the size by
# the current second. The run comes first so that a run started again never reopens a file of
# an earlier run: names sort in the order files were written, as long as the clock is not set
# back. Two files started within the same second have one name, and rotatelogs appends to it.
# Files named exec-<YYYYMMDDTHH>.jsonl were written by an earlier collector and are read and
# deleted as these are.
#
# rotatelogs moves to the next file without closing the pipe, so eslogger is never restarted
# to rotate and its sequence numbers go on counting what the kernel dropped. Its circular mode
# (-n) is not used: it empties a file and reuses its name and inode, and a reader holding a
# position in that file could not tell. Old files are deleted by tidy.sh.
#
# Only programs macOS ships and the core's own immunity-filter run here, by absolute path, from
# files the installer copied into a folder only root can write. It collects, and acts on two
# things of its own and nothing else: its pipe, at the path it is given, and the sensor's job,
# SENSOR, which it starts and stops.
#
# launchd does not start eslogger by itself: its job has neither RunAtLoad nor KeepAlive. This
# script starts it, once its pipe is there and the script holds it open, and asks launchd to
# stop it whenever this script ends: an eslogger with no reader was seen to keep its output in
# memory without bound, and tidy-job.sh asks again every minute when it finds eslogger
# running with the filter gone. launchd opens the job's StandardOutPath
# when it starts eslogger. Where nothing is there it makes an ordinary file, and eslogger would
# write its whole messages into it, environments included, with no cap; a pipe there it leaves a
# pipe. What it does with a job started onto a pipe nobody reads was seen two ways: in one trial
# the job did not run and launchctl kickstart said 0 all the same, and on another Mac an
# eslogger started so ran and grew. The script rests on neither: it holds the pipe open before
# it asks for a start, and only the job's state tells whether it started.
#
# So at its start the script makes the pipe where nothing is there, and refuses anything else
# that is not a pipe (an ordinary file, a link, a folder, a device), changing nothing. Then the
# shell opens the pipe for reading and writing. An open for reading alone waits for a writer,
# and no writer comes before this script asks for one; an open of a FIFO for both never
# waits. From then a reader is on the pipe: launchd can start eslogger, and an
# eslogger left from an earlier run, as when the filter was killed without a chance to stop it,
# has a reader again. While the job does not run, the script asks launchd to start it, without
# -k, and looks again at once; when the job does not run yet, it waits a second and looks again
# before another try, so every start follows a look that found the job not running. An eslogger
# that runs already is left alone; no start is asked for.
# When the job has not started after TRIES, the script says so and exits, unless it said the
# same last and no log file was written since; launchd starts it again no sooner than its
# ThrottleInterval. Once the job runs, the script opens a reading end of its own, which
# returns at once while its first end is open, and closes that first end, so that the end of
# eslogger is the end of the pipe. immunity-filter into rotatelogs then reads that end in the
# background while the script waits for it, so a stop signal wakes wait at once. Every end of this
# script (a stop signal, the pipeline ending, or a refusal at the start) asks launchd to stop
# SENSOR with `launchctl kill SIGTERM`. If SENSOR still runs after GRACE seconds, it asks launchd
# again with `launchctl kill SIGKILL` and writes one line on stderr (`scripts.err`) with what both
# requests returned. It then waits for the pipeline to end by itself, sending no signal to a pid.
# If the second request is refused too, the script stays in wait with immunity-filter reading
# until launchd ends the job at its exit timeout. The script never writes into the pipe. An
# eslogger that ended between the look and the read leaves no writer, immunity-filter reads the
# end at once, and the script ends.
# Beside eslogger's pipe the script makes another, connections.fifo, for a program that gives
# connections as events (docs/event-level.md): with the same mode, and refused as the first is when
# anything else is there, but the recording then goes on without it. immunity-filter opens it.
# When eslogger stops, the pipe ends and so does this script, with the exit status of rotatelogs;
# launchd starts it again, no sooner than its ThrottleInterval, and it starts eslogger again.
# Apple's launchd.plist(5) prefers starting a job on demand to watching the file system; this is
# that demand.
umask 077
# The label of the sensor's job, the eslogger job in the installer's LABELS.
SENSOR=ai.nuanu.immunity.core.eslogger
# How many times it asks launchd to start eslogger, a second apart, before it gives up. A job
# launchd has just started may not show as running yet, and a start can fail; a later try finds
# the first one running, since a start asked of a running job changes nothing, or starts it. A
# start that has not taken after a few seconds will not by waiting, and the filter's next start
# tries again.
TRIES=3
# How many times stop() sleeps a second and looks again for eslogger to exit on SIGTERM before
# asking launchd for SIGKILL. An eslogger that obeys SIGTERM ends at once. launchd gives a job
# 20 seconds to exit after its own signal where the job's file sets no ExitTimeOut
# (launchd.plist(5)), and the filter's sets none, so five sleeps and six looks leave the second
# request room while this script still runs, unless launchctl itself is slow to answer.
GRACE=5
# The most a log file holds before rotatelogs starts the next one, in MiB: 128 MiB, about ten
# minutes of a building Mac's writing. The log can pass its cap by about this much.
SEGMENT_MIB=128
# The most memory eslogger may hold, in MiB (immunity-filter's --bound). eslogger keeps what the
# filter has not taken in its own memory, with no limit, so the filter asks macOS for eslogger's
# footprint at every fiftieth line. Over half of HELD_MIB, immunity-filter lets create and rename
# lines go: it reads each line and writes only its kind and numbers as an unreadable file event,
# while still writing program starts, deleteextattr and gatekeeper_user_override whole, until a
# look finds eslogger at or under half. Over HELD_MIB, immunity-filter writes the line it looked
# at and ends in silence, since this is no failure. The pipeline then ends as it does when
# immunity-filter fails, so this script asks launchd to stop eslogger, what eslogger held goes
# with it, and launchd starts the filter again after its ThrottleInterval with a new eslogger.
# What eslogger held and what happened before the new eslogger started are not seen, and the
# reader counts the new run as one loss of unknown size for program starts and for file events.
# 1 GiB is an eighth of the memory of a Mac with 8 GB, and a flood of two minutes measured on a
# virtual machine with 8 GB had eslogger hold about half of that; the bound of 30 seconds behind
# the clock that this replaced let eslogger reach 888 MB there before it acted.
HELD_MIB=1024
# Whether the sensor's job runs, by the line `state = running` in what `launchctl print` says
# of it, as install and uninstall ask launchctl print about a job. The pid of its line
# `pid = <digits>` is left in `pid`, empty when there is none. That is launchd's own text: when
# it cannot be read, or reads otherwise, the job counts as not running.
running() {
    pid=$(/bin/launchctl print "system/$SENSOR" 2>/dev/null | /usr/bin/awk '
        /^[[:space:]]*state = running$/ { up = 1 }
        /^[[:space:]]*pid = [0-9]+$/ && pid == "" { pid = $3 }
        END { if (!up) exit 1; print pid }')
}
# Whether the sensor's job runs and launchd names its pid, which the filter needs to bound what
# it holds. A job that never gets there fails the filter with 66 after TRIES, said, never quietly.
# A stop asks `running` alone: a job that runs is waited for and stopped whatever launchd names.
ready() {
    running && [ -n "$pid" ]
}
# Every end of this script asks launchd to stop the sensor's job with SIGTERM, then checks
# whether the job still runs at once and once a second for up to GRACE seconds, stopping as soon
# as it does not run. If it still runs after five seconds, stop() asks launchd for SIGKILL,
# writes one line on stderr (scripts.err) with what both requests returned, and then waits for
# the pipeline to end on EOF, sending no signal to a pid. If the second request is refused too,
# the script stays in wait with immunity-filter reading until launchd ends the job at its exit
# timeout, which is the limit of what this script can do.
stop() {
    trap '' HUP INT TERM
    first_said=$(/bin/launchctl kill SIGTERM "system/$SENSOR" 2>&1)
    first_code=$?
    waited=0
    while running; do
        if [ "$waited" -ge "$GRACE" ]; then
            second_said=$(/bin/launchctl kill SIGKILL "system/$SENSOR" 2>&1)
            second_code=$?
            first_said=$(printf '%s' "$first_said" | /usr/bin/tr '\n' ' ')
            second_said=$(printf '%s' "$second_said" | /usr/bin/tr '\n' ' ')
            echo "collect.sh: eslogger's job system/$SENSOR did not stop on SIGTERM; launchctl kill SIGTERM returned $first_code${first_said:+: $first_said}; asked for SIGKILL, returned $second_code${second_said:+: $second_said}" >&2
            break
        fi
        /bin/sleep 1
        waited=$((waited + 1))
    done
    wait 2>/dev/null
}
trap stop EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if [ "$#" -ne 3 ]; then
    echo "collect.sh: usage: collect.sh <folder of the installed scripts> <events FIFO> <log folder>" >&2
    exit 64
fi
lib=$1
fifo=$2
log=$3
if [ -L "$fifo" ] || { [ -e "$fifo" ] && [ ! -p "$fifo" ]; }; then
    echo "collect.sh: $fifo is not a FIFO; install the event level again" >&2
    exit 66
elif [ ! -e "$fifo" ]; then
    echo "collect.sh: nothing is at $fifo, where eslogger's pipe belongs; making the pipe" >&2
    /usr/bin/mkfifo -m 600 -- "$fifo" || {
        echo "collect.sh: $fifo could not be made a FIFO; install the event level again" >&2
        exit 66
    }
fi
if [ ! -d "$log" ]; then
    echo "collect.sh: $log is not a folder; install the event level again" >&2
    exit 66
fi
case "$fifo" in
    */*) connections=${fifo%/*}/connections.fifo ;;
    *) connections=./connections.fifo ;;
esac
if [ -L "$connections" ] || { [ -e "$connections" ] && [ ! -p "$connections" ]; }; then
    echo "collect.sh: $connections is not a FIFO, so no connections are taken" >&2
    connections=
elif [ ! -e "$connections" ]; then
    /usr/bin/mkfifo -m 600 -- "$connections" || connections=
fi
run=$(/bin/date -u +%Y%m%dT%H%M%S) || exit 70
exec 3<>"$fifo" || {
    echo "collect.sh: $fifo could not be opened; install the event level again" >&2
    exit 66
}
tried=0
while ! ready; do
    if [ "$tried" -ge "$TRIES" ]; then
        line=$(
            echo "collect.sh: eslogger's job system/$SENSOR did not start after $TRIES tries; launchctl kickstart last returned $code: $(printf '%s' "$said" | /usr/bin/tr '\n' ' '); the next start of the filter tries again; if this goes on, install the event level again"
        )
        # launchd appends what this script prints to scripts.err in the log folder and starts it
        # again every ThrottleInterval, so an eslogger that is refused at every start, as without
        # Full Disk Access, would add this line every few seconds. It is left out when it is the
        # last line there already and no log file was written since: the line already there says
        # it, the core reads it the same, and eslogger.err holds what eslogger said at each start.
        # A different line, or the same one after the collector ran, is written.
        newest=$(/bin/ls -1t -- "$log/scripts.err" "$log"/exec-*.jsonl 2>/dev/null | /usr/bin/head -n 1)
        last=$(/usr/bin/tail -n 1 -- "$log/scripts.err" 2>/dev/null)
        if [ "$newest" != "$log/scripts.err" ] || [ "$last" != "$line" ]; then
            echo "$line" >&2
        fi
        exit 66
    fi
    said=$(/bin/launchctl kickstart "system/$SENSOR" 2>&1)
    code=$?
    tried=$((tried + 1))
    # An eslogger with no reader was seen to keep its output in memory without bound, so the
    # first look after a start comes at once and reading begins as soon as the job runs. The
    # wait comes before the next look, never between a look and a start: an eslogger that came
    # up in that second would record the start.
    ready || /bin/sleep 1
done
# A reading end alone, opened while the first end still makes the open return at once; then
# the first end is closed, so that eslogger's end is the pipe's. The pipeline runs in the
# background so a stop signal wakes wait at once and runs the trap.
exec 4<"$fifo" 3>&-
"$lib/immunity-filter" --sensor "$pid" --bound "$HELD_MIB" ${connections:+--connections "$connections"} <&4 |
    /usr/sbin/rotatelogs -p "$lib/rotated.sh" "$log/exec-$run-%Y%m%dT%H%M%S.jsonl" 3600 "${SEGMENT_MIB}M" &
wait "$!"

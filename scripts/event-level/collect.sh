# The event level's filter, run by launchd as root (ai.nuanu.immunity.core.event-filter):
#   /bin/sh collect.sh <folder of the installed scripts> <events FIFO> <log folder>
# eslogger writes every program start, and every file created or renamed, into the FIFO
# (ai.nuanu.immunity.core.eslogger). Apple's jq keeps of each line only what the reader uses
# (filter.jq), so a program's environment and file descriptors never reach a disk, and Apple's
# rotatelogs appends that to the log. rotatelogs starts a new file at the hour and when the
# file reaches SEGMENT_MIB, and each time it starts one it runs rotated.sh, which runs tidy.sh:
# the log is brought under its cap at every new file, not only every ten minutes.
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
# Only programs macOS ships run here, by absolute path, from files the installer copied into
# a folder only root can write. It collects, and acts on two things of its own and nothing
# else: its pipe, at the path it is given, and the sensor's job, SENSOR, which it starts.
#
# launchd does not start eslogger by itself: its job has neither RunAtLoad nor KeepAlive. This
# script starts it, once its pipe is there and the script holds it open. launchd opens the
# job's StandardOutPath when it starts eslogger. Where nothing is there it makes an ordinary
# file, and eslogger would write its whole messages into it, environments included, with no
# cap; a pipe there it leaves a pipe. It does not wait for a reader on that pipe: a job started
# with none is gone at once, and launchctl kickstart says 0 all the same, so only the job's
# state tells whether it started.
#
# So at its start the script makes the pipe where nothing is there, and refuses anything else
# that is not a pipe (an ordinary file, a link, a folder, a device), changing nothing. Then the
# shell opens the pipe for reading and writing. An open for reading alone waits for a writer,
# and launchd starts no job without a reader, so neither would ever come; an open of a FIFO for
# both never waits. From then a reader is on the pipe: launchd can start eslogger, and an
# eslogger left from an earlier run writes on with no broken pipe. While the job does not run,
# the script asks launchd to start it, without -k, and looks again at once; when the job does
# not run yet, it waits a second and looks again before another try, so every start follows a
# look that found the job not running. An eslogger that runs already is left alone; no start is
# asked for.
# When the job has not started after TRIES, the script says so and exits; launchd starts it
# again no sooner than its ThrottleInterval. Once the job runs, the script opens a reading end
# of its own, which returns at once while its first end is open, and closes that first end, so
# that the end of eslogger is the end of the pipe. jq into rotatelogs then reads that end, in
# the foreground. The script never writes into the pipe. No state can make it wait for good: an
# eslogger that ended between the look and the read leaves no writer, jq reads the end at once,
# and the script ends. When eslogger stops, the pipe ends and so does this script, with the exit
# status of rotatelogs; launchd starts it again, no sooner than its ThrottleInterval, and it
# starts eslogger again. Apple's launchd.plist(5) prefers starting a job on demand to watching
# the file system; this is that demand.
umask 077
# The label of the sensor's job, the eslogger job in the installer's LABELS.
SENSOR=ai.nuanu.immunity.core.eslogger
# How many times it asks launchd to start eslogger, a second apart, before it gives up. A job
# launchd has just started may not show as running yet, and a start can fail; a later try finds
# the first one running, since a start asked of a running job changes nothing, or starts it. A
# start that has not taken after a few seconds will not by waiting, and the filter's next start
# tries again.
TRIES=3
# The most a log file holds before rotatelogs starts the next one, in MiB: 128 MiB, about ten
# minutes of a building Mac's writing. The log can pass its cap by about this much.
SEGMENT_MIB=128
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
run=$(/bin/date -u +%Y%m%dT%H%M%S) || exit 70
exec 3<>"$fifo" || {
    echo "collect.sh: $fifo could not be opened; install the event level again" >&2
    exit 66
}
# Whether the sensor's job runs, by the line `state = running` in what `launchctl print` says
# of it, as install and uninstall ask launchctl print about a job. That is launchd's own text:
# when it cannot be read, or reads otherwise, the job counts as not running, and after TRIES the
# filter fails with 66 and says so, never quietly.
running() {
    /bin/launchctl print "system/$SENSOR" 2>/dev/null | /usr/bin/grep -q '^[[:space:]]*state = running$'
}
tried=0
while ! running; do
    if [ "$tried" -ge "$TRIES" ]; then
        echo "collect.sh: eslogger's job system/$SENSOR did not start after $TRIES tries; launchctl kickstart last returned $code: $(printf '%s' "$said" | /usr/bin/tr '\n' ' '); the next start of the filter tries again; if this goes on, install the event level again" >&2
        exit 66
    fi
    said=$(/bin/launchctl kickstart "system/$SENSOR" 2>&1)
    code=$?
    tried=$((tried + 1))
    # The pipe holds little and eslogger waits while it is full, so the first look after a
    # start comes at once. The wait comes before the next look, never between a look and a
    # start: an eslogger that came up in that second would record the start.
    running || /bin/sleep 1
done
# A reading end alone, opened while the first end still makes the open return at once; then
# the first end is closed, so that eslogger's end is the pipe's.
exec 4<"$fifo" 3>&-
/usr/bin/jq --raw-input --compact-output --unbuffered -f "$lib/filter.jq" <&4 |
    /usr/sbin/rotatelogs -p "$lib/rotated.sh" "$log/exec-$run-%Y%m%dT%H%M%S.jsonl" 3600 "${SEGMENT_MIB}M"

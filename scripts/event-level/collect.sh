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
# else: its pipe, at the path it is given, and the sensor's job, SENSOR. Where launchd finds no
# pipe at the sensor's StandardOutPath it makes an ordinary file, and eslogger writes its whole
# messages into it, environments included, with no cap. So when an ordinary file is at that
# path, this script moves it aside to the same path with ".aside" added, makes the pipe, has
# launchd start eslogger again, and only once that start succeeded removes the file aside;
# eslogger lets go of the file, and its space is freed, only when it is started again. The pipe
# comes first: in the other order launchd can make the ordinary file again. With nothing at the
# path it does the same without a file to move. A file aside with the pipe in place is a repair
# an earlier run did not finish, and eslogger is started again for it. Any failure on the way
# moves a file aside back to the path, or where there is none removes the pipe, and exits, so
# the next start, no sooner than its ThrottleInterval, finds the file or nothing and tries
# again; a failure before the pipe is made leaves the path as it was found. So the file is never
# removed before eslogger has let go of it, a failure leaves it at its path, and no pipe is left
# without a writer for later starts to wait on. A daemon makes its own runtime pipe at start and trusts nothing an earlier run
# left, as systemd's RuntimeDirectory does. A folder, a link or a device at the path, or
# anything but an ordinary file aside, is refused and left as it is. The usual start, a pipe and
# nothing aside, changes nothing.
# When eslogger stops, the pipe ends and so does this script; launchd starts it again, no
# sooner than its ThrottleInterval.
umask 077
# The label of the sensor's job, the eslogger job in the installer's LABELS.
SENSOR=ai.nuanu.immunity.core.eslogger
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
# Where an ordinary file found at the pipe's path waits until eslogger has been started again.
aside=$fifo.aside
if [ -L "$fifo" ]; then
    found=
elif [ -p "$fifo" ]; then
    found=pipe
elif [ -f "$fifo" ]; then
    found="an ordinary file"
elif [ -e "$fifo" ]; then
    found=
else
    found=nothing
fi
if [ -L "$aside" ] || { [ -e "$aside" ] && [ ! -f "$aside" ]; }; then
    echo "collect.sh: $aside is not an ordinary file; install the event level again" >&2
    exit 66
fi
case $found in
'')
    echo "collect.sh: $fifo is not a FIFO; install the event level again" >&2
    exit 66
    ;;
pipe)
    [ ! -f "$aside" ] ||
        echo "collect.sh: an ordinary file is aside at $aside, from a repair that did not finish; starting eslogger again" >&2
    ;;
*)
    echo "collect.sh: $found is at $fifo, where eslogger's pipe belongs; making the pipe again and starting eslogger again" >&2
    if [ -f "$fifo" ]; then
        /bin/mv -f -- "$fifo" "$aside" || {
            echo "collect.sh: $fifo could not be moved aside to $aside; install the event level again" >&2
            exit 66
        }
    fi
    /usr/bin/mkfifo -m 600 -- "$fifo" || {
        [ ! -f "$aside" ] || /bin/mv -f -- "$aside" "$fifo"
        echo "collect.sh: $fifo could not be made a FIFO; install the event level again" >&2
        exit 66
    }
    ;;
esac
if [ "$found" != pipe ] || [ -f "$aside" ]; then
    said=$(/bin/launchctl kickstart -k "system/$SENSOR" 2>&1) || {
        echo "collect.sh: launchctl kickstart -k system/$SENSOR returned $?: $(printf '%s' "$said" | /usr/bin/tr '\n' ' '); the pipe is removed and a file aside put back, so that the next start tries again; if this goes on, install the event level again" >&2
        if [ -f "$aside" ]; then
            /bin/mv -f -- "$aside" "$fifo"
        else
            /bin/rm -f -- "$fifo"
        fi
        exit 66
    }
    /bin/rm -f -- "$aside"
fi
if [ ! -d "$log" ]; then
    echo "collect.sh: $log is not a folder; install the event level again" >&2
    exit 66
fi
run=$(/bin/date -u +%Y%m%dT%H%M%S) || exit 70
/usr/bin/jq --raw-input --compact-output --unbuffered -f "$lib/filter.jq" <"$fifo" |
    /usr/sbin/rotatelogs -p "$lib/rotated.sh" "$log/exec-$run-%Y%m%dT%H%M%S.jsonl" 3600 "${SEGMENT_MIB}M"

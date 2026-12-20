# The event level's cleanup job, run by launchd as root every minute
# (ai.nuanu.immunity.core.event-tidy) through immunity-log-cleanup:
#   /bin/sh tidy-job.sh <log folder> <most bytes of log>
#
# First it checks whether eslogger's job (SENSOR) runs while the filter's job (FILTER) does not.
# collect.sh asks launchd to stop eslogger whenever the filter ends, and this job asks again every
# minute when it finds eslogger running with the filter gone (for example after the filter
# was killed with SIGKILL or a stop request failed). An eslogger with nothing reading its pipe was
# seen to keep its output in memory without bound.
#
# Each job's state is read from `launchctl print system/<label>`, as recording.sh reads it: the
# job is absent only when `launchctl print` answers that it has no such service (status 113); if
# it succeeds with a `state = <words>` line, the job runs only when that value is `running`; any
# other failure, and a success with no such line, leaves the state not known. SENSOR is stopped
# only when SENSOR is known to run and FILTER is known not to, with `launchctl kill SIGTERM`
# (never `kickstart -k`, never `bootout`, never a signal to a pid found by the script), writing
# one line to stderr (`scripts.err`), which Immunity Core shows as the scripts' error file. When
# either state is not known, nothing is stopped and one line on stderr says which state could not
# be read.
#
# An eslogger running without the filter can be seen after a filter was killed, if a stop request
# failed, or for a moment while launchd starts the filter again. Stopping eslogger then costs one
# restart of the collection, which the filter makes by itself, so there is no second look and no
# wait.
#
# The check tries the shared switch lock without waiting and is skipped when install, uninstall
# or the recording switch holds it, so it never interferes with a stop or start under way.
# The lock is released before `exec` hands over to tidy.sh; deleting old files never holds it.
# The check runs before tidy.sh so the stop of an orphaned eslogger is asked for first and any
# line written to stderr reaches scripts.err before tidy.sh trims it. A failure of the check never stops tidy.sh
# from running, and tidy.sh failing cannot undo the check. Then `exec` hands over to tidy.sh in
# the same process so signals from launchd reach tidy.sh and its lock cleanup directly. rotated.sh
# calls tidy.sh directly at each new log file, since the filter is running at that call.
umask 077
# The labels of the sensor's and filter's jobs, as in the installer's LABELS and collect.sh's SENSOR.
SENSOR=ai.nuanu.immunity.core.eslogger
FILTER=ai.nuanu.immunity.core.event-filter
tab=$(printf '\t')
# Reads a job's state from `launchctl print system/<label>`:
#   0  running (`launchctl print` succeeded with `state = running`)
#   1  not running (`launchctl print` answered 113, no such service, or succeeded with another
#      `state = <words>`)
#   2  not known (`launchctl print` failed otherwise, or succeeded with no valid
#      `state = <words>` line of the job's own, or with two)
job_state() {
    out=$(/bin/launchctl print "system/$1" 2>/dev/null)
    case $? in
    0) ;;
    113) return 1 ;;
    *) return 2 ;;
    esac
    seen=0
    val=
    depth=0
    while IFS= read -r line; do
        line=${line#"${line%%[!" $tab"]*}"}
        case $line in
        *' = {') depth=$((depth + 1)) ;;
        '}') depth=$((depth - 1)) ;;
        'state = '*)
            # The job's own state is the line of the first level. A block inside has a state of
            # its own: macOS 26 prints `state = active` in the job's two coalitions.
            [ "$depth" -eq 1 ] || continue
            if [ "$seen" -ne 0 ]; then
                return 2
            fi
            seen=1
            val=${line#'state = '}
            ;;
        esac
    done <<EOF
$out
EOF
    case $val in
    running) return 0 ;;
    *[!'abcdefghijklmnopqrstuvwxyz ']*) return 2 ;;
    [abcdefghijklmnopqrstuvwxyz]*[abcdefghijklmnopqrstuvwxyz]) return 1 ;;
    *) return 2 ;;
    esac
}
orphan_check() {
    job_state "$SENSOR"
    case $? in
    1) return 0 ;;
    2)
        echo "tidy-job.sh: could not read the state of system/$SENSOR; left it as it is" >&2
        return 0
        ;;
    esac
    job_state "$FILTER"
    case $? in
    1)
        if said=$(/bin/launchctl kill SIGTERM "system/$SENSOR" 2>&1); then
            echo "tidy-job.sh: eslogger's job system/$SENSOR was running without system/$FILTER; asked launchd to stop it" >&2
        else
            code=$?
            echo "tidy-job.sh: eslogger's job system/$SENSOR was running without system/$FILTER; launchctl kill returned $code: $(printf '%s' "$said" | /usr/bin/tr '\n' ' ')" >&2
        fi
        ;;
    2)
        echo "tidy-job.sh: could not read the state of system/$FILTER; leaving system/$SENSOR alone" >&2
        ;;
    esac
}
lib=${0%/*}
run="$lib/run"
lock="$run/switch.lock"
if [ -d "$run" ] && [ ! -L "$run" ]; then
    (
        # Only the opening is kept quiet: stderr stays open for the check's own lines.
        { exec 9>>"$lock"; } 2>/dev/null || exit 0
        /usr/bin/lockf -s -t 0 9 || exit 0
        orphan_check
    )
else
    orphan_check
fi
exec /bin/sh "$lib/tidy.sh" "$@"

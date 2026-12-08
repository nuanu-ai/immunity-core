# The event level's ten-minute job, run by launchd as root (ai.nuanu.immunity.core.event-tidy)
# through immunity-log-cleanup:
#   /bin/sh tidy-job.sh <log folder> <most bytes of log>
#
# First it checks whether eslogger's job (SENSOR) runs while the filter's job (FILTER) does not.
# collect.sh asks launchd to stop eslogger whenever the filter ends, and this job asks again every
# ten minutes when it finds eslogger running with the filter gone (for example after the filter
# was killed with SIGKILL or a stop request failed). An eslogger with nothing reading its pipe was
# seen to keep its output in memory without bound.
#
# Each job's state is read from `launchctl print system/<label>`: if `launchctl print` fails,
# launchd does not have the job so it does not run; if it succeeds with a `state = <words>` line,
# the job runs only when that value is `running`; if it succeeds with no such line, the state is
# not known. When `job_state "$FILTER"` runs, `launchctl print` has just answered for SENSOR, so a
# failure for FILTER is taken as the job being absent; a wrong stop there costs one restart of the
# collection, which the filter makes by itself. SENSOR is stopped only when SENSOR is known to run
# and FILTER is known not to, with `launchctl kill SIGTERM` (never `kickstart -k`, never `bootout`,
# never a signal to a pid found by the script), writing one line to stderr (`scripts.err`), which
# Immunity Core shows as the scripts' error file. When SENSOR runs and FILTER's state is not known,
# SENSOR is left alone and one line on stderr says the filter's state could not be read.
#
# An eslogger running without the filter can be seen after a filter was killed, if a stop request
# failed, or for a moment while launchd starts the filter again. Stopping eslogger then costs one
# restart of the collection, which the filter makes by itself, so there is no second look and no
# wait.
#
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
#   1  not running (`launchctl print` failed, or succeeded with another `state = <words>`)
#   2  not known (`launchctl print` succeeded with no valid `state = <words>` line)
job_state() {
    if ! out=$(/bin/launchctl print "system/$1" 2>/dev/null); then
        return 1
    fi
    seen=0
    val=
    while IFS= read -r line; do
        line=${line#"${line%%[!" $tab"]*}"}
        case $line in
        'state = '*)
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
if job_state "$SENSOR"; then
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
fi
lib=${0%/*}
exec /bin/sh "$lib/tidy.sh" "$@"

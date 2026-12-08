# The event level's ten-minute job, run by launchd as root (ai.nuanu.immunity.core.event-tidy)
# through immunity-log-cleanup:
#   /bin/sh tidy-job.sh <log folder> <most bytes of log>
#
# First it checks whether eslogger's job (SENSOR) runs while the filter's job (FILTER) does not.
# collect.sh asks launchd to stop eslogger whenever the filter ends normally, by a signal, or on a
# refusal at start, so this catches a filter that was killed without a chance to run its shell (for
# example SIGKILL) and stayed down. An eslogger with nothing reading its pipe was seen to keep its
# output in memory without bound.
#
# Whether a job runs is read as collect.sh reads it: the line `state = running` in what
# `launchctl print system/<label>` prints. A job that is not loaded, or whose state cannot be
# read, counts as not running. When SENSOR runs and FILTER does not, this script asks launchd to
# stop SENSOR with `launchctl kill SIGTERM` (never `kickstart -k`, never `bootout`, never a signal
# to a pid found by the script) and writes one line to stderr (`scripts.err`), which Immunity Core
# shows as the scripts' error file.
#
# launchd starts the filter again no sooner than its 10-second ThrottleInterval after it ends.
# Because collect.sh stops eslogger at every end of the filter where its shell runs, seeing
# eslogger running without the filter in that window happens only after a filter that was killed.
# Stopping eslogger there is harmless because the filter starts it again when launchd restarts the
# filter, so there is no second look and no wait.
#
# The check runs before tidy.sh so an orphaned eslogger is stopped at once and any line written to
# stderr reaches scripts.err before tidy.sh trims it. A failure of the check never stops tidy.sh
# from running, and tidy.sh failing cannot undo the check. Then `exec` hands over to tidy.sh in
# the same process so signals from launchd reach tidy.sh and its lock cleanup directly. rotated.sh
# calls tidy.sh directly at each new log file, since the filter is running at that call.
umask 077
# The labels of the sensor's and filter's jobs, as in the installer's LABELS and collect.sh's SENSOR.
SENSOR=ai.nuanu.immunity.core.eslogger
FILTER=ai.nuanu.immunity.core.event-filter
running() {
    /bin/launchctl print "system/$1" 2>/dev/null | /usr/bin/grep -q '^[[:space:]]*state = running$'
}
if running "$SENSOR" && ! running "$FILTER"; then
    if said=$(/bin/launchctl kill SIGTERM "system/$SENSOR" 2>&1); then
        echo "tidy-job.sh: eslogger's job system/$SENSOR was running without system/$FILTER; asked launchd to stop it" >&2
    else
        code=$?
        echo "tidy-job.sh: eslogger's job system/$SENSOR was running without system/$FILTER; launchctl kill returned $code: $(printf '%s' "$said" | /usr/bin/tr '\n' ' ')" >&2
    fi
fi
lib=${0%/*}
exec /bin/sh "$lib/tidy.sh" "$@"

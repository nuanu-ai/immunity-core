# Shared recording control for the event level, used by install, uninstall and the recording
# switch (switch.zsh). One implementation of asking launchd whether it has a job, of stopping one
# (and waiting until launchd confirms it gone) and of loading one (and confirming it loaded), and
# of moving the two recording property lists between /Library/LaunchDaemons and the root-only
# off folder.
#
# The functions do the work and return a status; they never print progress for a person and
# never set a caller's variables. Their locals are named rec_*. A failure writes one line
# beginning `recording:` on stderr with what launchd or the file system said. The statuses:
#   0   done: the job was stopped or loaded, or a file was removed, and that is confirmed
#   10  already so: the job was absent or loaded already, or there was nothing to remove
#   1   failed or not known: launchd did not confirm the state asked for
#
# When sourced by install or uninstall (RECORDING_LIB=1), defines functions and numbers only.
# When run by switch.zsh (`/bin/sh recording.sh switch-off|switch-on`) under the shared lock,
# executes the requested switch and exits with a code switch.zsh maps to its one-word reply:
#   0   stopped (switch-off): launchd confirmed neither recording job is loaded, or started
#       (switch-on): launchd confirmed both recording jobs loaded
#   10  nothing was recording (switch-off: already off, or paused by the person)
#   11  left paused (switch-on: paused by the person with uninstall --keep-log)
#   12  already recording (switch-on): launchd already had both recording jobs
#   13  no collector (neither cleanup job nor recording jobs or property lists exist)
#   1   failed (diagnostic written to stderr, which switch.zsh sends to scripts.err)
#
# State is held solely by where the two recording property lists sit:
#   recording:            both in DAEMONS, none in OFF, TIDY in DAEMONS
#   off by immunity off:  none in DAEMONS, both in OFF, TIDY in DAEMONS
#   paused by the person: none in DAEMONS, none in OFF, TIDY in DAEMONS
#   removed:              none in DAEMONS, none in OFF, TIDY absent
# A switch cut short (a crash or a restart between its steps) leaves one list in each folder;
# the same request run again finishes it. Files are moved with mv on one volume so modification
# time stays unchanged (`collects` and the reader compare mtime). No copy is kept anywhere.

: "${LIB:=/Library/Application Support/ai.nuanu.immunity.core/event-level}"
: "${DAEMONS:=/Library/LaunchDaemons}"
: "${OFF:=$LIB/off}"
# Our bound, in seconds, for one job to leave launchd, counted from just before the stop request:
# launchd sends SIGTERM and later SIGKILL after an exit time-out launchd.plist(5) calls
# system-defined, and these jobs set none. A job still there after this is a failed stop.
: "${STOP_WITHIN:=30}"
# Our bound, in seconds, for the rest of a switch request: the moves and the two loads.
: "${STEPS_WITHIN:=5}"
# The longest a switch request holds the shared lock: two stops and the rest. install and
# uninstall wait this long for the lock, and `immunity on` and `immunity off` (SWITCH_TIMEOUT in
# src/service.rs) wait this long plus switch.zsh's own wait for the lock.
HOLDS_WITHIN=$((2 * STOP_WITHIN + STEPS_WITHIN))

SENSOR_LABEL=ai.nuanu.immunity.core.eslogger
FILTER_LABEL=ai.nuanu.immunity.core.event-filter
TIDY_LABEL=ai.nuanu.immunity.core.event-tidy
SWITCH_LABEL=ai.nuanu.immunity.core.event-switch

# Whether launchd has the job system/<label>: 0 loaded, 1 absent, 2 not known. Absent only on
# `launchctl print`'s own exit status for a service it could not find, 113; any other failure
# (launchctl could not be run, or failed otherwise) is not known, never absent.
job_state() {
    /bin/launchctl print "system/$1" >/dev/null 2>&1
    case $? in
    0) return 0 ;;
    113) return 1 ;;
    *) return 2 ;;
    esac
}

# Whether launchd confirmed that it has neither recording job: 0 confirmed, 1 it has one or
# could not say for one (a line on stderr says which).
recording_absent() {
    for rec_label in "$FILTER_LABEL" "$SENSOR_LABEL"; do
        job_state "$rec_label"
        case $? in
        1) ;;
        0)
            echo "recording: launchd has system/$rec_label" >&2
            return 1
            ;;
        *)
            echo "recording: launchctl print system/$rec_label did not say whether launchd has it" >&2
            return 1
            ;;
        esac
    done
    return 0
}

# Unloads one launch daemon and waits until launchd confirms it no longer has it, within
# STOP_WITHIN seconds of elapsed time: 0 stopped, 10 absent already, 1 failed or not known.
stop_job() {
    rec_label=$1
    job_state "$rec_label"
    case $? in
    1) return 10 ;;
    2)
        echo "recording: launchctl print system/$rec_label did not say whether launchd has it" >&2
        return 1
        ;;
    esac
    rec_start=$(/bin/date +%s) || return 1
    rec_said=$(/bin/launchctl bootout "system/$rec_label" 2>&1)
    rec_code=$?
    while :; do
        job_state "$rec_label"
        case $? in
        1) return 0 ;;
        2)
            echo "recording: launchctl print system/$rec_label did not say whether the job stopped" >&2
            return 1
            ;;
        esac
        if [ "$rec_code" -ne 0 ]; then
            echo "recording: launchctl bootout system/$rec_label failed ($rec_code): $(printf '%s' "$rec_said" | /usr/bin/tr '\n' ' ')" >&2
            return 1
        fi
        rec_now=$(/bin/date +%s) || return 1
        if [ $((rec_now - rec_start)) -ge "$STOP_WITHIN" ]; then
            echo "recording: launchd still had system/$rec_label $STOP_WITHIN seconds after it was told to stop" >&2
            return 1
        fi
        /bin/sleep 0.5
    done
}

# Stops the recording daemons in order: filter first, wait, then sensor, wait. The sensor must
# never run without the filter reading its pipe (collect.sh). 0 when it stopped either, 10 when
# both were absent already, 1 when launchd did not confirm both absent.
stop_recording() {
    rec_stopped=10
    stop_job "$FILTER_LABEL"
    case $? in
    0) rec_stopped=0 ;;
    10) ;;
    *) return 1 ;;
    esac
    stop_job "$SENSOR_LABEL"
    case $? in
    0) return 0 ;;
    10) return "$rec_stopped" ;;
    *) return 1 ;;
    esac
}

# Loads one launch daemon from its property list and confirms launchd has it: 0 loaded, 10
# loaded already, 1 failed or not known. Never starts eslogger directly: loading the filter
# starts it once the FIFO has a reader.
load_job() {
    rec_label=$1
    job_state "$rec_label"
    case $? in
    0) return 10 ;;
    2)
        echo "recording: launchctl print system/$rec_label did not say whether launchd has it" >&2
        return 1
        ;;
    esac
    rec_said=$(/bin/launchctl bootstrap system "$2" 2>&1)
    rec_code=$?
    job_state "$rec_label"
    case $? in
    0) return 0 ;;
    1) rec_state="launchd does not have it" ;;
    *) rec_state="launchctl print did not say whether launchd has it" ;;
    esac
    echo "recording: launchctl bootstrap system $2 returned $rec_code: $(printf '%s' "$rec_said" | /usr/bin/tr '\n' ' '); $rec_state" >&2
    return 1
}

# Empties the off folder of the two recording property lists, used by install and
# uninstall --keep-log: 0 when it removed one, 10 when there was none, 1 when one could not be
# removed.
empty_off() {
    rec_removed=10
    for rec_label in "$FILTER_LABEL" "$SENSOR_LABEL"; do
        rec_p="$OFF/$rec_label.plist"
        if [ -e "$rec_p" ] || [ -L "$rec_p" ]; then
            /bin/rm -f "$rec_p" || return 1
            rec_removed=0
        fi
    done
    return "$rec_removed"
}

# Validates the shared preconditions for switch_off and switch_on:
#   0  whole collector with recording property lists present (recording, off, or mid-transition)
#   10 paused by the person (tidy present, no recording plists anywhere, no recording jobs loaded)
#   13 no collector (nothing installed)
#   1  broken, symlinked, incomplete or not known state (diagnostic already written to stderr)
check_collector_state() {
    fd="$DAEMONS/$FILTER_LABEL.plist"
    sd="$DAEMONS/$SENSOR_LABEL.plist"
    td="$DAEMONS/$TIDY_LABEL.plist"
    fo="$OFF/$FILTER_LABEL.plist"
    so="$OFF/$SENSOR_LABEL.plist"

    if [ ! -d "$OFF" ] || [ -L "$OFF" ]; then
        if [ ! -e "$td" ] && [ ! -L "$td" ] &&
            [ ! -e "$fd" ] && [ ! -L "$fd" ] &&
            [ ! -e "$sd" ] && [ ! -L "$sd" ] &&
            recording_absent; then
            return 13
        fi
        echo "recording: $OFF is missing or not a folder" >&2
        return 1
    fi
    for p in "$fd" "$sd" "$td" "$fo" "$so"; do
        if [ -L "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ]; }; then
            echo "recording: $p is not a regular file" >&2
            return 1
        fi
    done
    if [ ! -f "$td" ]; then
        if [ ! -f "$fd" ] && [ ! -f "$sd" ] && [ ! -f "$fo" ] && [ ! -f "$so" ] &&
            recording_absent; then
            return 13
        fi
        echo "recording: $td is missing; collector is not whole" >&2
        return 1
    fi
    if { [ -f "$fd" ] && [ -f "$fo" ]; } || { [ -f "$sd" ] && [ -f "$so" ]; }; then
        echo "recording: duplicate property list in $DAEMONS and $OFF" >&2
        return 1
    fi
    if [ ! -f "$fd" ] && [ ! -f "$fo" ] && [ ! -f "$sd" ] && [ ! -f "$so" ]; then
        if ! recording_absent; then
            echo "recording: no recording property list is in place, and launchd did not confirm both recording jobs absent" >&2
            return 1
        fi
        return 10
    fi
    if { [ ! -f "$fd" ] && [ ! -f "$fo" ]; } || { [ ! -f "$sd" ] && [ ! -f "$so" ]; }; then
        echo "recording: a recording property list is missing; collector is not whole" >&2
        return 1
    fi
    return 0
}

# Moves one property list from one folder to the other with mv -n and checks it arrived.
move_list() {
    /bin/mv -n "$1" "$2" || {
        echo "recording: could not move $1 to $2" >&2
        return 1
    }
    [ ! -e "$1" ] && [ -f "$2" ] || {
        echo "recording: $1 did not move to $2" >&2
        return 1
    }
}

# Stops the recording. Complete only when launchd confirmed both recording jobs absent; when it
# did not, the property lists not yet moved stay where they are and the request fails.
switch_off() {
    check_collector_state
    case $? in
    0) ;;
    10) return 10 ;;
    13) return 13 ;;
    *) return 1 ;;
    esac

    changed=0
    # 1. Move the filter plist to the off folder first so a restart cannot start it.
    if [ -f "$fd" ]; then
        move_list "$fd" "$fo" || return 1
        changed=1
    fi
    # 2. Unload the filter and wait until launchd confirms it gone; 3. the same for eslogger.
    for label in "$FILTER_LABEL" "$SENSOR_LABEL"; do
        stop_job "$label"
        case $? in
        0) changed=1 ;;
        10) ;;
        *) return 1 ;;
        esac
    done
    # 4. Move eslogger's plist last so the core never reads paused before both jobs stopped.
    if [ -f "$sd" ]; then
        move_list "$sd" "$so" || return 1
        changed=1
    fi
    if [ "$changed" -eq 1 ]; then
        return 0
    fi
    return 10
}

# Starts the recording. Complete only when launchd confirmed both recording jobs loaded.
switch_on() {
    check_collector_state
    case $? in
    0) ;;
    10) return 11 ;;
    13) return 13 ;;
    *) return 1 ;;
    esac

    changed=0
    # 1. Sensor first: move back if in off, then load if launchd does not have it. 2. Filter
    # next, the same.
    for job in sensor filter; do
        if [ "$job" = sensor ]; then
            from=$so to=$sd label=$SENSOR_LABEL
        else
            from=$fo to=$fd label=$FILTER_LABEL
        fi
        if [ -f "$from" ]; then
            move_list "$from" "$to" || return 1
            changed=1
        fi
        load_job "$label" "$to"
        case $? in
        0) changed=1 ;;
        10) ;;
        *) return 1 ;;
        esac
    done
    if [ "$changed" -eq 1 ]; then
        return 0
    fi
    return 12
}

if [ "${RECORDING_LIB:-0}" != 1 ]; then
    case "${1-}" in
    switch-off) switch_off; exit $? ;;
    switch-on) switch_on; exit $? ;;
    *)
        echo "recording: usage: recording.sh switch-off|switch-on" >&2
        exit 64
        ;;
    esac
fi

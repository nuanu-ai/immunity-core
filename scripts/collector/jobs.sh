# Shared by install, uninstall and the collector's handoff. Only root writes here.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
TOP='/Library/Application Support/ai.nuanu.immunity.core'
LIB="$TOP/event-level"
DAEMONS=/Library/LaunchDaemons
APP="$TOP/Immunity Events.app"
LABEL=ai.nuanu.immunity.core.collector
PLIST="$DAEMONS/$LABEL.plist"
FILTER=ai.nuanu.immunity.core.event-filter
SENSOR=ai.nuanu.immunity.core.eslogger
TIDY=ai.nuanu.immunity.core.event-tidy
SWITCH=ai.nuanu.immunity.core.event-switch
left=
restore=
taking_over=

fail() {
    echo "$*${left:+. $left}" >&2
    for job in $restore; do
        /bin/launchctl print "system/$job" >/dev/null 2>&1 && continue
        /bin/launchctl bootstrap system "$DAEMONS/$job.plist"
        /bin/launchctl print "system/$job" >/dev/null 2>&1 ||
            echo "Cannot confirm reloading $job" >&2
    done
    exit 1
}

step() {
    "$@" || fail "Failed at $*"
}

trusted() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(/usr/bin/stat -f %u "$1")" = 0 ] &&
        mode=$(/usr/bin/stat -f %Lp "$1") && [ $((0$mode & 022)) = 0 ] &&
        acl=$(/bin/ls -led "$1") || fail "Unsafe folder $1"
    if printf '%s\n' "$acl" | /usr/bin/sed 1d | /usr/bin/grep -Eq ' allow .*(write|add_file|add_subdirectory|delete|append|chown)'; then
        fail "Unsafe permissions on $1"
    fi
}

# Always in this order. The outer lock survives removal of TOP. A switch may
# hold the inner one for two 30-second stops plus five seconds (recording.sh).
lock() {
    [ "$(/usr/bin/id -u)" = 0 ] || fail "Run this command as root"
    for d in / /Library '/Library/Application Support' "$DAEMONS"; do trusted "$d"; done
    exec 8>>"$TOP.collector.lock"
    /usr/bin/lockf -s -t "$1" 8 || fail "Collector busy, try again"
    for d in "$TOP" "$LIB" "$LIB/run" "$LIB/off" "$LIB/log" "$LIB/switch"; do
        if [ -e "$d" ] || [ -L "$d" ]; then trusted "$d"; fi
    done
    if [ -f "$LIB/run/switch.lock" ]; then
        exec 9<"$LIB/run/switch.lock"
        /usr/bin/lockf -s -t "$1" 9 || fail "Recording switch busy, try again"
    elif [ -e "$DAEMONS/$TIDY.plist" ]; then
        fail "Missing earlier switch lock"
    fi
}

loaded() {
    /bin/launchctl print "system/$1" >/dev/null 2>&1
    case $? in
        0) return 0 ;;
        113) return 1 ;;
        *) fail "launchd did not give the state of $1" ;;
    esac
}

stop() {
    loaded "$1" || return 0
    start=$(/bin/date +%s) || fail "Cannot time the stop"
    # A failed confirmation can follow a successful bootout. Reverse the
    # stops on failure so the sensor loads before the filter.
    if [ -n "$taking_over" ]; then restore="$1 $restore"; fi
    code=0
    /bin/launchctl bootout "system/$1" || code=$?
    while loaded "$1"; do
        now=$(/bin/date +%s) || fail "Cannot time the stop"
        [ "$code" = 0 ] && [ $((now - start)) -lt 30 ] || fail "launchd still has $1"
        step /bin/sleep 0.5
    done
}

# A split switch is neither on nor off. A missing tidy plist after a
# handoff began cannot be a pause. It goes before either recording plist.
earlier_state() {
    state=on
    if [ -f "$DAEMONS/$TIDY.plist" ]; then
        state=paused
        for label in "$FILTER" "$SENSOR"; do
            if [ -f "$LIB/off/$label.plist" ]; then
                [ ! -e "$DAEMONS/$label.plist" ] || fail "Duplicate plist for $label"
                place=off
            elif [ -f "$DAEMONS/$label.plist" ]; then place=on
            else place=paused
            fi
            if [ "$label" = "$SENSOR" ] && [ "$state" != "$place" ]; then
                fail "Incomplete recording switch, finish immunity on or off first"
            fi
            state=$place
        done
    fi
}

stop_earlier() {
    for label in "$SWITCH" "$TIDY" "$FILTER" "$SENSOR"; do stop "$label"; done
}

remove_lists() {
    for label in "$TIDY" "$SWITCH" "$FILTER" "$SENSOR"; do
        step /bin/rm -f "$DAEMONS/$label.plist"
        restore=
    done
}

remove_earlier() {
    stop_earlier
    remove_lists
    for f in collect.sh recording.sh switch.zsh tidy.sh tidy-job.sh rotated.sh \
        immunity-event-filter immunity-event-switch immunity-log-cleanup immunity-filter uninstall; do
        step /bin/rm -f "$LIB/$f"
    done
    if [ -S "$LIB/switch/sock" ]; then step /bin/rm -f "$LIB/switch/sock"; fi
    step /bin/rm -rf "$LIB/off"
    # The FIFO and old lock go last. A restart with run/ still here retries.
    step /bin/rm -rf "$LIB/run"
}

handover() {
    # Never queue behind an uninstall waiting for this daemon to exit.
    lock 0
    earlier_state
    [ "$state" = on ] || fail "Earlier recording is $state"
    printf x >"$TOP/collector.probe" || fail "Cannot write beside the log"
    step /bin/rm -f "$TOP/collector.probe"
    if [ "$1" = ready ]; then
        taking_over=yes
        remove_earlier
    fi
}

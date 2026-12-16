# The event level's recording switch handler, run by launchd as root
# (ai.nuanu.immunity.core.event-switch) through immunity-event-switch (`/bin/zsh -f`) with an
# accepted Unix socket connection on standard input and output.
#
# Reads the first byte of the connection within a time bound using zsh/system's sysread, and acts
# on it: `0` stops recording, `1` starts it. Whatever follows that byte is never read. Any other
# first byte, end of file before it, a timeout or an error is refused before asking for the lock.
# Nothing read from the connection reaches any path, label, argument or environment variable.
#
# Runs recording.sh under /usr/bin/lockf with stdin from /dev/null and stdout/stderr appended to
# scripts.err, completely cut off from the connection. A sender closing the socket does not stop a
# request under way; the short reply word is written only after lockf releases the lock.

umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset CDPATH
IFS=$' \t\n'
cd / || exit 1
trap '' HUP PIPE

LIB='/Library/Application Support/ai.nuanu.immunity.core/event-level'
DAEMONS=/Library/LaunchDaemons
RUN="$LIB/run"
LOG="$LIB/log"
LOCK="$RUN/switch.lock"
READ_TIMEOUT=5
# How long a request waits for the shared lock that install, uninstall or another request holds;
# past it the reply is `busy` and nothing was done. SWITCH_LOCK_WAIT_SECS in src/service.rs.
LOCK_WAIT=10

zmodload zsh/system || {
    print -r -- 'failed' 2>/dev/null || true
    exit 1
}

req=''
n=0
sysread -s 1 -t "$READ_TIMEOUT" -c n req
rc=$?

if [[ "$rc" -ne 0 || "$n" -ne 1 ]]; then
    print -r -- 'refused' 2>/dev/null || true
    exit 64
fi

case "$req" in
    0) op=switch-off ;;
    1) op=switch-on ;;
    *)
        print -r -- 'refused' 2>/dev/null || true
        exit 64
        ;;
esac

if [[ ! -d "$RUN" || -L "$RUN" ]]; then
    if [[ ! -e "$DAEMONS/ai.nuanu.immunity.core.event-tidy.plist" &&
          ! -L "$DAEMONS/ai.nuanu.immunity.core.event-tidy.plist" &&
          ! -e "$DAEMONS/ai.nuanu.immunity.core.eslogger.plist" &&
          ! -L "$DAEMONS/ai.nuanu.immunity.core.eslogger.plist" &&
          ! -e "$DAEMONS/ai.nuanu.immunity.core.event-filter.plist" &&
          ! -L "$DAEMONS/ai.nuanu.immunity.core.event-filter.plist" ]]; then
        print -r -- 'no_collector' 2>/dev/null || true
        exit 0
    fi
    print -r -- 'failed' 2>/dev/null || true
    exit 1
fi

if [[ -d "$LOG" && ! -L "$LOG" ]]; then
    errfile="$LOG/scripts.err"
else
    errfile=/dev/null
fi

/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    /usr/bin/lockf -s -t "$LOCK_WAIT" -k "$LOCK" \
    /bin/sh "$LIB/recording.sh" "$op" </dev/null >>"$errfile" 2>&1
code=$?

case "$op:$code" in
    switch-off:0)  reply=stopped ;;
    switch-on:0)   reply=started ;;
    switch-off:10) reply=not_recording ;;
    switch-on:11)  reply=left_paused ;;
    switch-on:12)  reply=already_recording ;;
    *:13)          reply=no_collector ;;
    *:75)          reply=busy ;;
    *)             reply=failed ;;
esac

print -r -- "$reply" 2>/dev/null || true
exit 0

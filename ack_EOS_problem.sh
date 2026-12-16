#!/bin/bash
# Acknowledge EOS WARNING/CRITICAL states without changing check results.
set -u
HOST_NAME="${1:-}"
SERVICE_DESC="${2:-}"
SERVICE_STATE="${3:-}"
STATE_TYPE="${4:-}"
COMMAND_FILE="/opt/nagios/var/rw/nagios.cmd"

case "$HOST_NAME" in
    EOS_DEFENDER) ;;
    *) exit 0 ;;
esac

case "$SERVICE_STATE" in
    1|2) ;;
    *) exit 0 ;;
esac

# The event handler runs only when the service changes state. Recognize the
# current problem, sticky until recovery, without emitting notifications.
case "$STATE_TYPE" in
    HARD|1) ;;
    SOFT|0) exit 0 ;;
    *) exit 0 ;;
esac

NOW=$(date +%s)
echo "[$NOW] ACKNOWLEDGE_SVC_PROBLEM;$HOST_NAME;$SERVICE_DESC;1;0;0;nagios-eos;Reconhecido automaticamente para manter EOS fora de Services Unhandled" > "$COMMAND_FILE"
exit 0

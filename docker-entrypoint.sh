#!/bin/sh
set -e

# RADIUS_LOG_LEVEL: debug -> freeradius -X (full debug trace, foreground)
#                   info  -> freeradius -f -l stdout (default)
if [ "${RADIUS_LOG_LEVEL}" = "debug" ]; then
    exec freeradius -X
fi

exec freeradius -f -l stdout

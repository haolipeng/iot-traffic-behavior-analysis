#!/bin/sh
# Site policy loads the installed protocol log scripts.
for arg in "$@"; do
    if [ "$arg" = "local" ]; then
        exec zeek "$@"
    fi
done
exec zeek "$@" local

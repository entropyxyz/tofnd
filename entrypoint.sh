#!/bin/bash

set -e

OK=0
ERR=1

# Take the password out of the environment as early as possible.
#
# An exported variable is readable through /proc/<pid>/environ by anything that can inspect this
# container or its processes, is inherited by every child process, and shows up in `docker inspect`
# output for the container. Copying it into a plain shell variable and unsetting the exported one keeps
# it out of tofnd's environment; it is handed to tofnd on stdin instead, which is what tofnd expects.
TOFND_PASSWORD="${PASSWORD:-}"
unset PASSWORD

# Write the password to stdout, for piping into tofnd.
#
# `printf` is used rather than `echo` so that a password beginning with `-` or containing a backslash
# is passed through unchanged, and the expansion is quoted so that a password containing whitespace or
# a glob character is not split or expanded.
emit_password() {
    printf '%s\n' "${TOFND_PASSWORD}"
}

# create: create a new mnemonic and export it to $EXPORT_PATH
create_mnemonic() {
    echo "Creating mnemonic ..."

    # check if mnemonic path exists
    if [ -f "$TOFND_HOME/kvstore/kv/db" ]; then
        echo "Skipping create because a kv-store was found at $TOFND_HOME"
        return $ERR
    fi

    (emit_password | tofnd ${ARGS} -m create) && echo "... ok" && return $OK
    return $ERR
}

# import: import a mnemonic from $IMPORT_PATH
import_mnemonic() {
    echo "Importing mnemonic ..."

    if [ -f "$TOFND_HOME/kvstore/kv/db" ]; then
        echo "Skipping import because a kv-store already exists at $TOFND_HOME"
        return $ERR
    fi

    if [ ! -f "$IMPORT_PATH" ]; then \
        echo "No import file found at $IMPORT_PATH"
        return $ERR
    fi

    if [ -n "${NOPASSWORD}" ]; then \
        echo "No password"
        (cat "$IMPORT_PATH" | tofnd ${ARGS} -m import) || return $ERR
    else
        echo "With password"
        ((emit_password && cat "$IMPORT_PATH") | tofnd ${ARGS} -m import) || return $ERR
    fi

    echo "... ok"
    return $OK
}

# export: export the mnemonic to $EXPORT_PATH
export_mnemonic() {
    echo "Exporting mnemonic ..."
    emit_password | tofnd ${ARGS} -m export || return $ERR
    echo "... ok"
    return $OK
}

# gather user's args
ARGS=""

# set tofnd root. TOFND_HOME can be set to a different path by the user.
TOFND_HOME=${TOFND_HOME:-"./.tofnd"}
IMPORT_PATH=$TOFND_HOME/import
EXPORT_PATH=$TOFND_HOME/export

echo "Using tofnd root:" $TOFND_HOME

# add '--no-password' and '--unsafe' flags to args if enabled
#
# These used to be written as `ARGS=${NOPASSWORD:+"${ARGS} --no-password"}`, which *assigns* the
# expansion: when the guard variable is unset the expansion is empty, so the assignment cleared ARGS
# instead of leaving it alone. With NOPASSWORD set and UNSAFE unset, the second line therefore discarded
# the `--no-password` that the first had just added, and tofnd stopped for an interactive password
# prompt that nothing in the container answers.
if [ -n "${NOPASSWORD}" ]; then
    ARGS="${ARGS} --no-password"
fi
if [ -n "${UNSAFE}" ]; then
    ARGS="${ARGS} --unsafe"
fi

# check mnemonic arg
if [ -n "${MNEMONIC_CMD}" ]; then \

    case ${MNEMONIC_CMD} in
        # auto: try to set up tofnd and then spin up tofnd with the existing mnemonic.
        # Order of set up: 1) import mnemonic, 2) create mnemonic.
        # If 2) then move the mnemonic to $IMPORT_PATH so that tofnd will not complain
        auto)
            echo "Trying import" && import_mnemonic \
            || (echo "... skipping. Trying to create" && create_mnemonic && mv "$EXPORT_PATH" "$IMPORT_PATH") \
            || echo "... skipping"
            ;;

        existing)
            ;;

        create)
            create_mnemonic || exit $ERR
            exit $OK
            ;;

        import)
            import_mnemonic || exit $ERR
            exit $OK
            ;;

        export)
            export_mnemonic || exit $ERR
            exit $OK
            ;;

        *)
            echo "Unknown command: ${MNEMONIC_CMD}"
            exit $ERR
            ;;
    esac

    echo "Using existing mnemonic ..."
    ARGS="${ARGS} -m existing"
fi

# execute tofnd daemon
#
# This used to be `exec echo ${PASSWORD} | tofnd ${ARGS} "$@"`. In a pipeline `exec` applies only to the
# left-hand subshell, so it replaced that subshell with `echo` and left tofnd running as a *child* of
# this script. tofnd was therefore not PID 1: the SIGTERM sent by `docker stop` went to bash, which does
# not forward it, so tofnd was killed by the follow-up SIGKILL instead of shutting down cleanly - with an
# encrypted sled database open. Redirecting from a process substitution keeps the password on stdin while
# letting tofnd actually replace this shell, so it receives signals directly.
exec tofnd ${ARGS} "$@" < <(emit_password)

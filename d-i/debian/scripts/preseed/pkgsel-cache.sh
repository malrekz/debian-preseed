#!/bin/sh
# Called only from the native include waypoint. Any uncertainty leaves
# the original RET value and native APT transaction untouched.
set -eu
[ "$#" -eq 1 ] || exit 1
runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
. "$runtime/bootstrap/source.sh"
. "$runtime/bootstrap/di.env"
. "$runtime/bootstrap/common-lib.sh"
installer_load_context_if_present || exit 1
installer_load_data_env "$DIR_INSTALLER_ENV/host.env" || exit 1
installer_deployment_pkgsel_noop "$1"

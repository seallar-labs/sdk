#!/bin/sh
# Companion launcher for the invitation-only sandbox quickstart.
set -eu
umask 077
case "${SBX-}" in /*) ;; *) echo 'Set SBX to the absolute private workspace path.' >&2; exit 2 ;; esac
root=$(CDPATH='' cd -P "$(dirname "$0")" && pwd)
app="$root/examples/spring-boot/target/seallar-spring-boot-example-0.1.0.jar"
export SEALLAR_PILOT_ENVIRONMENT=sandbox SEALLAR_PILOT_AUTH=pq-mtls
if [ "${1-}" != "--help" ]; then
  SEALLAR_PILOT_CLIENT_ID=$(cat "$SBX/client-id.txt")
  SEALLAR_PILOT_PQ_SERVER_LEAF_SHA256=$(cat "$SBX/server.sha256")
  SEALLAR_PILOT_PQ_CLIENT_LEAF_SHA256=$(cat "$SBX/client.sha256")
  export SEALLAR_PILOT_CLIENT_ID SEALLAR_PILOT_PQ_SERVER_LEAF_SHA256 SEALLAR_PILOT_PQ_CLIENT_LEAF_SHA256
  export SEALLAR_PILOT_CLIENT_SECRET_FILE="$SBX/secret.txt"
  export SEALLAR_PILOT_PINNED_KEY_FILE="$SBX/public-key.base64"
  export SEALLAR_PILOT_STATE_DIR="$SBX/state"
  export SEALLAR_PILOT_PQ_HELPER="$SBX/bin/pq-transport"
  export SEALLAR_PILOT_PQ_ENROLLMENT_DIR="$SBX/pq"
fi
exec java -jar "$app" "$@"

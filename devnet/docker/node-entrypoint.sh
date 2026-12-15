#!/bin/sh
# Starts a devnet node in the published node image: the logosctl daemon, with the blockchain_module
# from the Logos catalog, started on the devnet's own config and deployment. Exits with the daemon;
# SIGTERM stops it cleanly. Modelled on LEZ's logosctl sequencer entrypoint.
set -eu

CONFIG=${CONFIG:-/config/config.yaml}
DEPLOYMENT=${DEPLOYMENT:-/config/deployment.yaml}

# A daemon that was killed leaves its state behind, and the next one would take it for itself.
rm -f "$LOGOSCTL_CONFIG_DIR/daemon/state.json"

logosctl daemon start &
daemon=$!
trap 'logosctl daemon stop >/dev/null || true; wait $daemon; exit' TERM INT

until logosctl daemon status >/dev/null 2>&1; do
    kill -0 $daemon 2>/dev/null || { echo "The logosctl daemon exited" >&2; exit 1; }
    sleep 1
done

logosctl module load blockchain_module >/dev/null
started=$(logosctl --json call blockchain_module start "$CONFIG" "$DEPLOYMENT")
case "$started" in
    *'"success":true'*) echo "blockchain_module started: $started" ;;
    *)
        echo "blockchain_module failed to start: $started" >&2
        logosctl daemon stop >/dev/null
        exit 1
        ;;
esac

wait $daemon

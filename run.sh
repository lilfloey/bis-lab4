#!/bin/sh
SCRIPT_DIR="$(dirname "$0")"
exec python3 "$SCRIPT_DIR/main.py" "$@"

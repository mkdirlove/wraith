#!/usr/bin/env bash
# Start Wraith with the virtualenv created by ./setup.sh, as root.
# Only use it on networks you own or have written permission to test.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
else
    USER_HOME="$HOME"
fi
VENV="${WRAITH_VENV:-$USER_HOME/.venvs/wraith}"

if [ ! -x "$VENV/bin/python" ]; then
    echo "Wraith's virtualenv was not found at $VENV."
    echo "Run ./setup.sh first."
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    # Keep the display variables so the window can open under sudo.
    exec sudo --preserve-env=DISPLAY,XAUTHORITY,XDG_RUNTIME_DIR "$VENV/bin/python" "$HERE/wraith.py" "$@"
fi
exec "$VENV/bin/python" "$HERE/wraith.py" "$@"

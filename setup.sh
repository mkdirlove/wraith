#!/usr/bin/env bash
# Create the Wraith virtualenv and install its Python dependencies.
# Run once as your normal user:   ./setup.sh
# The virtualenv lives in ~/.venvs/wraith (override with WRAITH_VENV=/path).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

# Under sudo, $HOME is /root; use the invoking user's home directory instead.
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
else
    USER_HOME="$HOME"
fi
VENV="${WRAITH_VENV:-$USER_HOME/.venvs/wraith}"

if ! command -v nmap >/dev/null 2>&1; then
    echo "Warning: the nmap program is not installed. Scanning needs it:"
    echo "    sudo apt install nmap"
fi

if [ ! -x "$VENV/bin/python" ]; then
    echo "Creating virtualenv in $VENV"
    mkdir -p "$(dirname "$VENV")"
    if ! python3 -m venv "$VENV"; then
        echo "Could not create a virtualenv. On Debian/Kali install it with:"
        echo "    sudo apt install python3-venv"
        exit 1
    fi
fi

"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$HERE/requirements.txt"

# Hand the virtualenv back to the user if this script ran under sudo.
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    chown -R "$SUDO_USER":"$SUDO_USER" "$VENV"
fi

echo
echo "Done. Start Wraith with:  ./run-wraith.sh"

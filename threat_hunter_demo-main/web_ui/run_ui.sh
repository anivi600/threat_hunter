#!/bin/bash
# Helper script to launch the Threat Hunter web console

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_DIR="$( dirname "$SCRIPT_DIR" )"

echo "============================================================"
echo " Starting Threat Hunter & PCAP Forensic Analyzer Web Console"
echo "============================================================"

if [ -x "$PROJECT_DIR/venv/bin/python" ]; then
    PYTHON_BIN="$PROJECT_DIR/venv/bin/python"
elif [ -x "$PROJECT_DIR/../.venv/bin/python" ]; then
    PYTHON_BIN="$PROJECT_DIR/../.venv/bin/python"
else
    PYTHON_BIN="python3"
fi

cd "$PROJECT_DIR"
# Pass "vscode" to start the server without opening a browser
if [ "$1" = "vscode" ]; then
    exec "$PYTHON_BIN" web_ui/app.py
fi
exec "$PYTHON_BIN" web_ui/app.py --open browser

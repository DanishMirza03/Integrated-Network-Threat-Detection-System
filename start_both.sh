
#!/bin/bash

# ==========================================
# NETWORK TRAFFIC ANALYZER
# OPENVAS + TCPDUMP EMAIL LAUNCHER
# ==========================================

PROJECT_DIR="$HOME/NetworkTrafficAnalyzer"

cd "$PROJECT_DIR" || exit 1

echo "=========================================="
echo " NETWORK TRAFFIC ANALYZER SYSTEM"
echo "=========================================="

# Start OpenVAS / GVM services
echo "[1] Starting OpenVAS services..."
sudo gvm-start

# Find Python virtual environment
if [ -x "$PROJECT_DIR/venv/bin/python" ]; then
    PYTHON="$PROJECT_DIR/venv/bin/python"
elif [ -x "$PROJECT_DIR/.venv/bin/python" ]; then
    PYTHON="$PROJECT_DIR/.venv/bin/python"
else
    PYTHON="python3"
fi

# Start OpenVAS email report
echo "[2] Starting OpenVAS email process..."
"$PYTHON" "$PROJECT_DIR/send_report.py" &
OPENVAS_PID=$!

# Start TCPDump email monitoring
echo "[3] Starting TCPDump email monitor..."
sudo /bin/python "$PROJECT_DIR/tcpdump_email_monitor.py" &
TCPDUMP_PID=$!

echo "=========================================="
echo " BOTH SYSTEMS STARTED"
echo "=========================================="
echo "OpenVAS PID: $OPENVAS_PID"
echo "TCPDump PID: $TCPDUMP_PID"
echo ""
echo "Press CTRL+C to stop both processes."

# Stop both processes when Ctrl+C is pressed
cleanup() {
    echo ""
    echo "[STOP] Stopping both systems..."

    kill "$OPENVAS_PID" 2>/dev/null
    sudo kill "$TCPDUMP_PID" 2>/dev/null

    wait "$OPENVAS_PID" 2>/dev/null
    wait "$TCPDUMP_PID" 2>/dev/null

    echo "[STOPPED] Both systems stopped."
}

trap cleanup INT TERM

# Wait for both processes
wait "$OPENVAS_PID"
wait "$TCPDUMP_PID"

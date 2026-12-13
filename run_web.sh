#!/usr/bin/env bash
cd "$(dirname "$0")"
pkill -9 -f "ui/web/server.py" 2>/dev/null || true
fuser -k 8080/tcp 2>/dev/null || true
sleep 0.5
python3 ui/web/server.py

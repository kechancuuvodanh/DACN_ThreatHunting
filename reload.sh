#!/bin/bash
cd ~/threat_hunting_project || exit 1
source venv/bin/activate

echo "[*] Đang kiểm tra cú pháp toàn bộ dự án..."
if python3 -m py_compile main.py config/*.py core/*.py engines/*.py ui/terminal/*.py; then
    if [ -f .hunter.pid ]; then
        PID=$(cat .hunter.pid)
        if kill -0 "$PID" 2>/dev/null; then
            kill -USR1 "$PID"
            echo "[+] Hợp lệ! Đã gửi lệnh nạp lại sang Terminal 1 (PID: $PID)."
        else
            echo "[!] Terminal 1 hiện không chạy (PID $PID không tồn tại)."
        fi
    else
        echo "[!] Không thấy .hunter.pid. Hãy chạy: python3 main.py --watch ở Terminal 1."
    fi
else
    echo "[✖] PHÁT HIỆN LỖI CÚ PHÁP! Đã hủy reload."
fi

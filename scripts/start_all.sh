#!/usr/bin/env bash
set -u

PROJ_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WAZUH_HOST="${WAZUH_SSH_HOST:-192.168.164.137}"
WAZUH_USER="${WAZUH_SSH_USER:-administrator}"
TUNNEL_PORT=9201
WEB_PORT=8080
FORCE_RESTART=0

if [ "${1:-}" = "--restart" ]; then
  FORCE_RESTART=1
fi

cd "$PROJ_DIR" || exit 1

if [ ! -x "./venv/bin/python3" ]; then
  echo "[!] Không tìm thấy ./venv/bin/python3 trong $PROJ_DIR"
  exit 1
fi

check_port() {
  ./venv/bin/python3 -c "import socket,sys; s=socket.socket(); s.settimeout(2); rc=s.connect_ex((sys.argv[1],int(sys.argv[2]))); s.close(); sys.exit(0 if rc==0 else 1)" "$1" "$2"
}

echo "=== [1/4] KIỂM TRA MÁY CHỦ WAZUH ($WAZUH_HOST) ==="
if check_port "$WAZUH_HOST" 22; then
  echo "[✓] SSH $WAZUH_HOST:22 đang mở"
else
  echo "[!] Không kết nối được $WAZUH_HOST:22 (VM Wazuh có thể đang tắt hoặc lệch IP)"
fi

if check_port "$WAZUH_HOST" 55000; then
  echo "[✓] Wazuh API $WAZUH_HOST:55000 đang mở"
else
  echo "[!] Wazuh API $WAZUH_HOST:55000 chưa phản hồi"
fi

echo ""
echo "=== [2/4] MỞ / KIỂM TRA SSH TUNNEL (127.0.0.1:$TUNNEL_PORT -> 9200) ==="
if check_port "127.0.0.1" "$TUNNEL_PORT"; then
  echo "[✓] Tunnel 127.0.0.1:$TUNNEL_PORT đã hoạt động sẵn"
else
  if check_port "$WAZUH_HOST" 22; then
    echo "[*] Đang mở SSH tunnel tới ${WAZUH_USER}@${WAZUH_HOST} (nhập mật khẩu nếu được hỏi)..."
    ssh -fN -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L "${TUNNEL_PORT}:127.0.0.1:9200" "${WAZUH_USER}@${WAZUH_HOST}"
    sleep 1
    if check_port "127.0.0.1" "$TUNNEL_PORT"; then
      echo "[✓] Đã mở tunnel 127.0.0.1:$TUNNEL_PORT"
    else
      echo "[!] Mở tunnel thất bại — kiểm tra mật khẩu hoặc dịch vụ wazuh-indexer trên VM"
    fi
  else
    echo "[!] Bỏ qua mở tunnel vì $WAZUH_HOST:22 chưa thông"
  fi
fi

echo ""
echo "=== [3/4] KIỂM TRA WAZUH INDEXER, ĐỘ TƯƠI LOG & CHẾ ĐỘ SOAR ==="
./venv/bin/python3 - << 'PYEOF'
from datetime import datetime, timezone
import requests, urllib3
from config.settings import (
    AUTO_RESPONSE_CONFIG,
    INDEXER_PASSWORD,
    INDEXER_PORT,
    INDEXER_USER,
    WAZUH_IP,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
mode = AUTO_RESPONSE_CONFIG.get("mode", "UNKNOWN")
print(f"[i] Chế độ ứng phó SOAR: {mode} | enabled={AUTO_RESPONSE_CONFIG.get('enabled')} | trigger={AUTO_RESPONSE_CONFIG.get('trigger_tiers')}")
if mode != "SIMULATION":
    print("[!] CẢNH BÁO: SOAR KHÔNG ở chế độ SIMULATION — lệnh cô lập/khóa thật có thể được gửi khi kiểm thử!")

if not INDEXER_PASSWORD:
    print("[!] INDEXER_PASSWORD đang trống (kiểm tra file .env hoặc config/settings.py)")
    raise SystemExit(0)

url = f"https://{WAZUH_IP}:{INDEXER_PORT}/wazuh-alerts-*/_search"
body = {
    "size": 0,
    "query": {"range": {"@timestamp": {"gte": "now-7d"}}},
    "aggs": {
        "by_agent": {
            "terms": {"field": "agent.name", "size": 10},
            "aggs": {"last_seen": {"max": {"field": "@timestamp"}}},
        }
    },
}
try:
    r = requests.post(url, auth=(INDEXER_USER, INDEXER_PASSWORD), json=body, verify=False, timeout=8)
    print(f"[✓] Indexer HTTP {r.status_code}")
    if r.status_code == 200:
        data = r.json()
        total = data.get("hits", {}).get("total", {})
        print(f"    Tổng log 7 ngày: {total.get('value', total)}")
        now = datetime.now(timezone.utc)
        for b in data.get("aggregations", {}).get("by_agent", {}).get("buckets", []):
            ts_str = b["last_seen"].get("value_as_string", "")
            age_txt = ""
            if ts_str:
                dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                age_h = (now - dt).total_seconds() / 3600
                age_txt = f" (~{age_h:.1f}h trước)"
                if b["key"] != "server" and age_h > 24:
                    age_txt += " [CẢNH BÁO: quá 24h, tránh bấm Chạy rà soát 24h]"
            print(f"    - {b['key']}: {b['doc_count']} log | mới nhất: {ts_str}{age_txt}")
    else:
        print(f"[!] Phản hồi bất thường từ Indexer: {r.text[:160]}")
except Exception as exc:
    print(f"[!] Chưa truy vấn được Indexer: {exc}")
PYEOF

echo ""
echo "=== [4/4] KHỞI ĐỘNG WEB DASHBOARD (CỔNG $WEB_PORT) ==="
if [ "$FORCE_RESTART" -eq 1 ]; then
  pkill -f "[u]i/web/server.py" 2>/dev/null || true
  fuser -k "${WEB_PORT}/tcp" 2>/dev/null || true
  sleep 0.6
fi

if check_port "127.0.0.1" "$WEB_PORT"; then
  echo "[✓] Web Dashboard đã chạy sẵn tại http://127.0.0.1:$WEB_PORT"
else
  nohup ./venv/bin/python3 ui/web/server.py > /tmp/th_web.log 2>&1 &
  sleep 1.8
  if check_port "127.0.0.1" "$WEB_PORT"; then
    echo "[✓] Đã khởi động Web Dashboard tại http://127.0.0.1:$WEB_PORT (log: /tmp/th_web.log)"
  else
    echo "[!] Khởi động Web Server thất bại. 20 dòng cuối /tmp/th_web.log:"
    tail -n 20 /tmp/th_web.log
    exit 1
  fi
fi

echo ""
echo "Hoàn tất. Mở trình duyệt: http://127.0.0.1:$WEB_PORT (bấm Ctrl+F5 để làm mới giao diện)."

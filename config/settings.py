import json
import os


def _load_dotenv(_path):
    if not os.path.isfile(_path):
        return
    with open(_path, "r", encoding="utf-8") as _f:
        for _raw in _f:
            _line = _raw.strip()
            if not _line or _line.startswith("#") or "=" not in _line:
                continue
            _k, _v = _line.split("=", 1)
            _k, _v = _k.strip(), _v.strip()
            if len(_v) >= 2 and _v[0] == '"' and _v[-1] == '"':
                try:
                    _v = json.loads(_v)
                except Exception:
                    _v = _v[1:-1]
            elif len(_v) >= 2 and _v[0] == "'" and _v[-1] == "'":
                _v = _v[1:-1]
            os.environ.setdefault(_k, _v)


_load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

from datetime import timedelta, timezone

# --- KẾT NỐI WAZUH INDEXER ---
WAZUH_IP = "127.0.0.1"
INDEXER_PORT = 9201
INDEXER_USER = "admin"
SYSMON_PAGE_SIZE = 5000      # Số sự kiện mỗi lần hỏi Indexer
SYSMON_MAX_EVENTS = 20000    # Giới hạn mỗi lần quét, tránh quá tải máy chủ
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD", "")

# --- ĐƯỜNG DẪN DỮ LIỆU ---
DATA_DIR = "data"
BASELINE_FILE = "data/baseline_profile.json"
RUNTIME_CONFIG_FILE = "data/runtime_config.json"
PID_FILE = ".hunter.pid"
LOCAL_TZ = timezone(timedelta(hours=7))

# --- KỸ THUẬT 1: H1 (LOLBINS, CHA-CON PHI LÝ & DÒNG LỆNH) ---
DISCOVERY_LOLBINS = {
    "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe",
    "systeminfo.exe", "tasklist.exe", "qwinsta.exe", "quser.exe",
    "wmic.exe", "powershell.exe", "pwsh.exe", "certutil.exe",
    "bitsadmin.exe", "reg.exe", "schtasks.exe", "sc.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe"
}

SHELL_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"
}

SUSPICIOUS_PARENTS_FOR_SHELLS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe",
    "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe",
    "wmiprvse.exe", "scrcons.exe", "mshta.exe"
}

# Công cụ có sẵn của Windows hay bị mượn để chạy lệnh thay, nhằm tránh bị chú ý
INDIRECT_EXEC_PARENTS = {"forfiles.exe", "pcalua.exe"}

# Tiến trình lõi của Windows, chỉ hợp lệ khi chạy từ thư mục Windows
WINDOWS_CORE_PROCESSES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe"
}

# Lùi ngày tạo tệp từ mức này trở lên mới bị coi là đáng ngờ
TIMESTOMP_MIN_DAYS = 30

# Dòng lệnh được so cả dạng gốc lẫn dạng đã bỏ dấu ^, dấu " và đuôi .exe
SUSPICIOUS_CMD_RULES = [
    (r"(?:\w\^){3,}",
     "Chèn ký tự ^ để che giấu lệnh", 45, "T1027"),
    (r"(?i)\bforfiles\b.*\s/c\s",
     "Chạy lệnh gián tiếp qua công cụ hệ thống", 45, "T1202"),
    (r"(?i)\bnet1?\s+(user|localgroup|group)\b.*\s/(add|delete)\b",
     "Tạo/xóa tài khoản hoặc đổi nhóm quyền", 50, "T1136.001/T1098"),
    (r"(?i)\bwmic\b.*\bprocess\s+call\s+create\b",
     "Tạo tiến trình qua WMI", 50, "T1047"),
    (r"(?i)\battrib\s.*\+[hs]\b",
     "Ẩn tệp bằng thuộc tính hệ thống", 35, "T1564.001"),
    (r"(?i)(-enc\b|-encodedcommand\b|\s-e\s+[a-z0-9+/=]{20,}|frombase64string)",
     "Che giấu lệnh bằng Base64", 55, "T1027"),
    (r"(?i)(downloadstring|downloadfile|invoke-webrequest|\biwr\b|\bcurl\b|\bwget\b|-urlcache|bitsadmin.*/transfer|https?://)",
     "Tải payload/kết nối URL từ dòng lệnh", 50, "T1105"),
    (r"(?i)(set-mppreference|disable-realtimemonitoring|wevtutil\s+cl\b|vssadmin\s+delete|bcdedit.*recoveryenabled\s+no)",
     "Tắt bảo vệ hoặc xóa dấu vết", 65, "T1562/T1070"),
    (r"(?i)(lsass|comsvcs\.dll.*minidump|procdump|sekurlsa|reg\s+save\s+hklm\\(sam|system|security))",
     "Dấu hiệu trích xuất thông tin đăng nhập", 70, "T1003"),
    (r"(?i)(reg\s+add.*\\(run|runonce)|schtasks\s+/create|sc\s+(create|config)\b)",
     "Thiết lập duy trì quyền truy cập (Persistence)", 45, "T1053/T1547"),
    (r"(?i)(-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|-nop\b)",
     "Chạy PowerShell ẩn / vượt chính sách", 35, "T1059.001"),
    (r"(?i)(whoami\s+/(all|priv|groups)|net1?\s+(user|localgroup|group|view)|nltest\s+/|quser|qwinsta|systeminfo)",
     "Do thám tài khoản & hệ thống", 20, "T1082/T1087"),
]

# --- KỸ THUẬT 1: H2 (KẾT NỐI MẠNG) ---
KNOWN_BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"}
BENIGN_NET_PROCESSES = {
    "svchost.exe", "wazuh-agent.exe", "system", "msmpeng.exe",
    "onedrive.exe", "teams.exe", "searchhost.exe", "runtimebroker.exe",
    "backgroundtaskhost.exe", "tiworker.exe", "wuauclt.exe"
}
NETWORK_LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "bitsadmin.exe",
    "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
    "wmic.exe", "curl.exe", "ssh.exe", "scp.exe"
}
SENSITIVE_PORTS = {"22", "135", "139", "445", "3389", "5985", "5986"}

# --- KỸ THUẬT 1: H3 (PERSISTENCE & THẢ TỆP / REGISTRY NHẠY CẢM - ID 11 & 13) ---
PERSISTENCE_REG_RULES = [
    (r"(?i)\\environment\\userinitmprlogonscript$",
     "Cài script tự chạy khi đăng nhập (UserInitMprLogonScript)", 60, "T1037.001"),
    (r"(?i)\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\b",
     "Ghi khóa tự khởi động Registry (Run/RunOnce)", 55, "T1547.001"),
    (r"(?i)\\winlogon\\(shell|userinit|notify)\b",
     "Can thiệp khóa đăng nhập Winlogon", 65, "T1547.004"),
    (r"(?i)\\currentcontrolset\\services\\[^\\]+\\(imagepath|servicedll)\b",
     "Thay đổi đường dẫn dịch vụ Windows (Service)", 50, "T1543.003"),
    (r"(?i)\\image file execution options\\|\\silentprocessexit\\",
     "Chiếm quyền thực thi tiến trình (IFEO)", 65, "T1546.012"),
    (r"(?i)\\windows defender\\(exclusions|real-time protection)|disableantispyware|disablerealtimemonitoring",
     "Can thiệp cấu hình/loại trừ Windows Defender", 65, "T1562.001"),
    (r"(?i)\\schedule\\taskcache\\",
     "Đăng ký/sửa tác vụ định kỳ trong TaskCache", 45, "T1053.005"),
    (r"(?i)\\(appinit_dlls|appcertdlls|bootexecute|security packages|authentication packages)\b",
     "Ghi khóa nạp DLL / LSA nhạy cảm", 60, "T1546/T1547"),
    (r"(?i)\\(startupapproved|user shell folders\\startup)\b",
     "Thay đổi cấu hình thư mục Startup", 40, "T1547.001"),
    (r"(?i)\\terminal server\\fdenytsconnections|\\firewallpolicy\\",
     "Thay đổi cấu hình RDP hoặc tường lửa Windows", 45, "T1562.004"),
]

PERSISTENCE_FILE_RULES = [
    (r"(?i)\\[^\\:]+:[^\\:]+\.(ps1|psm1|bat|cmd|vbs|js|hta|exe|dll|scr)$",
     "Giấu mã thực thi trong luồng dữ liệu ẩn của tệp (ADS)", 50, "T1564.004", True),
    (r"(?i)\\start menu\\programs\\startup\\.*\.(exe|dll|bat|cmd|ps1|vbs|js|hta|lnk|scr)$",
     "Thả tệp thực thi/script vào thư mục Startup", 60, "T1547.001", True),
    (r"(?i)\\windows\\system32\\tasks\\",
     "Tạo/ghi đè tệp tác vụ định kỳ (Scheduled Task)", 50, "T1053.005", True),
    (r"(?i)\\(users\\public|programdata|appdata\\local\\temp|windows\\temp)\\.*\.(ps1|bat|cmd|vbs|js|hta|scr)$",
     "Thả script thực thi vào thư mục tạm/công cộng", 40, "T1059/T1105", False),
    (r"(?i)\\(users\\public|programdata|appdata\\local\\temp|windows\\temp)\\.*\.(exe|dll)$",
     "Thả tệp nhị phân (.exe/.dll) vào thư mục tạm/công cộng", 30, "T1105", False),
    (r"(?i)\\(appdata\\roaming|downloads)\\.*\.(ps1|bat|cmd|vbs|hta|scr)$",
     "Thả script nguy cơ cao vào AppData/Downloads", 25, "T1059", False),
]

BENIGN_H3_PROCESSES = {
    "wazuh-agent.exe", "tiworker.exe", "trustedinstaller.exe", "msiexec.exe",
    "svchost.exe", "wuauclt.exe", "setup.exe", "msmpeng.exe", "mpcmdrun.exe",
    "onedrive.exe", "onedrivesetup.exe", "microsoftedgeupdate.exe", "googleupdate.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "system", "services.exe",
    "searchindexer.exe", "compattelrunner.exe", "ngen.exe", "ngentask.exe"
}

RISKY_PATH_FRAGMENTS = (
    "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\", "\\programdata\\"
)

# --- KỸ THUẬT 2: THAM SỐ PHÂN TÍCH HÀNH VI & ĐỘ LỆCH ---
SYSTEM_ACCOUNT_PREFIXES = (
    "nt authority\\", "nt service\\", "font driver host\\", "window manager\\"
)
SYSTEM_ACCOUNT_EXACT = {
    "system", "local service", "network service", "n/a", ""
}
# Ngưỡng sàn sự kiện/giờ riêng cho từng Event ID (tránh báo giả khi log ít)
MIN_HOURLY_FLOORS = {
    "1": 15,   # Process Creation
    "3": 20,   # Network Connection
    "11": 45,  # File Creation
    "13": 15,  # Registry Value Set
}
EID_LABELS = {
    "1": "ID 1 (Tạo tiến trình)",
    "3": "ID 3 (Kết nối mạng)",
    "11": "ID 11 (Tạo tệp)",
    "13": "ID 13 (Sửa Registry)",
    "2": "ID 2 (Thay đổi thời gian tạo tệp)",
    "15": "ID 15 (Tạo luồng dữ liệu ẩn)",
}
BASELINE_MATURE_MIN_HOURS = 6

DAY_NAMES = {0: "T2", 1: "T3", 2: "T4", 3: "T5", 4: "T6", 5: "T7", 6: "CN"}

# --- CẤU HÌNH ĐỘNG MẶC ĐỊNH ---
DEFAULT_RUNTIME_CONFIG = {
    "policy": {
        "start_hour": 8,
        "end_hour": 18,
        "workdays": [0, 1, 2, 3, 4],
        "agent_overrides": {}
    },
    "terminal_display": {
        "hunt_hours": 24,
        "interval": 30,
        "history_size": 5,
        "cycle_gap_lines": 5,
        "max_rows": 6,
        "show_h1": True,
        "show_h2": True,
        "show_h3": True,
        "show_tech2": True,
        "show_sca_summary": True,
        "show_system_offhours": True,
        "show_footer_history": True
    }
}

# --- KỸ THUẬT 3: TƯƠNG QUAN SỰ KIỆN & CHUỖI HÀNH VI ---
CORRELATION_WINDOW_MINUTES = 15

# Dấu hiệu rất nặng, chỉ cần một lần là đủ để tự khóa (so theo phần đầu tên dấu hiệu).
# Các dấu hiệu nguy hiểm còn lại dễ nhầm với việc hợp lệ nên cần từ 2 kỹ thuật khác nhau.
SEVERE_SIGNS = (
    "Tiến trình cha bất thường",
    "Che giấu lệnh bằng Base64",
    "Tải payload",
    "Tắt bảo vệ hoặc xóa dấu vết",
    "Dấu hiệu trích xuất thông tin đăng nhập",
    "Tạo/xóa tài khoản",
    "Thả tệp nhị phân",
    "Can thiệp khóa đăng nhập Winlogon",
    "Can thiệp cấu hình/loại trừ Windows Defender",
    "Ghi khóa nạp DLL",
)

# Một thao tác cài tự khởi động có thể để lại nhiều dấu hiệu, chỉ tính là một kỹ thuật
AUTOSTART_SIGNS = ("Thiết lập duy trì", "Ghi khóa tự khởi động", "Đăng ký/sửa tác vụ", "Tạo/ghi đè tệp tác vụ")

# --- KỸ THUẬT 4: ƯU TIÊN THEO NGỮ CẢNH & RỦI RO ---
# Mức độ nhạy cảm tài sản theo tên máy (điểm cộng, nhãn)
ASSET_CRITICALITY = {
    "Win10": {"tier": "TRUNG BÌNH (Workstation Admin)", "score": 10},
    "Remote-PC-002": {"tier": "CAO (Máy từ xa / Nhạy cảm)", "score": 15},
}
DEFAULT_ASSET_CRITICALITY = {"tier": "TIÊU CHUẨN", "score": 5}

# --- KỸ THUẬT 5: LƯU TRỮ BẰNG CHỨNG & KIỂM CHỨNG ---
EVIDENCE_DIR = "data/evidence"
LATEST_EVIDENCE_FILE = "data/evidence/latest_hunt_evidence.json"
AUDIT_LOG_FILE = "data/evidence/hunt_audit_log.jsonl"
VALIDATION_FILE = "data/evidence/validations.json"

# --- THƯ MỤC LƯU TỪNG HỒ SƠ CHUỖI HOẠT ĐỘNG (K3 -> K5) ---
CASES_DIR = "data/cases"
CASES_INDEX_FILE = "data/cases/cases_index.json"

# --- PHÂN ĐỊNH RANH GIỚI QUYỀN HẠN (RBAC) ---
# Thêm tên tài khoản Admin riêng của máy bạn vào đây (chữ thường, vd: "win10\\tencuaban" hoặc "tencuaban")
ADMIN_ACCOUNT_EXACT = {
    "administrator",
    "admin",
}

# Các công cụ quản trị cơ bản tài khoản ADMIN được phép dùng trong giờ làm việc (không có cờ độc hại)
ADMIN_ROUTINE_ALLOWED_PROCS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe",
    "whoami.exe", "ipconfig.exe", "systeminfo.exe", "hostname.exe",
    "tasklist.exe", "net.exe", "net1.exe", "netstat.exe", "quser.exe",
    "query.exe", "sc.exe", "reg.exe", "mmc.exe", "services.exe",
}

# Từ khóa đánh dấu hành vi NGUY HIỂM CAO (kể cả Admin chạy vẫn phải báo động ngay)
ADMIN_HIGH_RISK_REASON_KEYWORDS = (
    "base64", "ẩn", "tắt bảo vệ", "vô hiệu hóa", "trích xuất",
    "tải payload", "tạo/xóa tài khoản", "persistence", "cha bất thường",
    "tường lửa", "defender", "scheduled task", "cài cắm"
)

# --- KỸ THUẬT 6: ỨNG PHÓ TỰ ĐỘNG PHÂN THEO LỚP MẠNG (AUTO-RESPONSE / SOAR) ---
MANAGEMENT_SUBNET = os.getenv("MANAGEMENT_SUBNET") or "192.168.164.0/24"  # Lớp mạng nội bộ của hệ thống quản trị (Wazuh/Kali)
WAZUH_MANAGER_IP = os.getenv("WAZUH_MANAGER_IP") or "192.168.164.137"     # IP luôn được giữ kết nối khi cô lập máy
# (Đã gộp WAZUH_API_PASS sang file .env)

# Dự phòng xác định lớp mạng nếu tên máy hoặc log chưa có trường agent.ip
AGENT_ZONE_FALLBACK = {
    "Win10": "LAN_NOI_BO",
    "Remote-PC-002": "REMOTE_NGOAI_MANG",
}

AUTO_RESPONSE_CONFIG = {
    "enabled": True,
    # "WAZUH_API" gửi lệnh thật, "SIMULATION" chỉ ghi nhận. Đổi trong .env bằng RESPONSE_MODE
    "mode": (os.getenv("RESPONSE_MODE") or "WAZUH_API").strip().upper(),
    "trigger_tiers": ("P1-KHẨN CẤP", "P2-CAO"),
    "protected_users": ("system", "local service", "network service", "administrator"),
}

RESPONSE_STATE_FILE = "data/evidence/response_state.json"
RESPONSE_AUDIT_FILE = "data/evidence/response_audit.jsonl"

# --- WAZUH MANAGER API (CỔNG 55000 - TRẠNG THÁI AGENT REALTIME) ---
WAZUH_API_URL = f"https://{WAZUH_MANAGER_IP}:55000"
WAZUH_API_USER = "wazuh-wui"
WAZUH_API_PASS = os.getenv("WAZUH_API_PASS", "")

# --- ĐĂNG NHẬP DASHBOARD ---
# Để trống mật khẩu thì dashboard chỉ mở được ngay trên máy Kali
DASHBOARD_USER = os.getenv("DASHBOARD_USER") or "admin"
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")

# --- CẤU HÌNH AI SOC ANALYST & AGENT ---
# Mặc định dùng AI chạy nội bộ (Ollama), dữ liệu hồ sơ không rời khỏi mạng.
# Dịch vụ bên ngoài (gemini/groq/openai) chỉ chạy khi tự khai báo AI_PROVIDER trong .env.
AI_PROVIDER = os.getenv("AI_PROVIDER", "ollama")
AI_API_KEY = os.getenv("AI_API_KEY", "")          # Không cần khi dùng ollama
AI_MODEL = os.getenv("AI_MODEL", "")              # Để trống = model mặc định của nhà cung cấp
AI_BASE_URL = os.getenv("AI_BASE_URL", "http://localhost:11434/v1")

# === ENTERPRISE RBAC & SOAR POLICY ===
# Giảm nhiễu ngưỡng sàn sự kiện/giờ & nâng chuẩn trưởng thành Baseline (24h mẫu)
MIN_HOURLY_FLOORS = {
    "1": 25,   # Process Creation
    "3": 25,   # Network Connection
    "11": 60,  # File Creation
    "13": 20,  # Registry Value Set
}
BASELINE_MATURE_MIN_HOURS = 24

# Ngưỡng ưu tiên doanh nghiệp (giảm báo động giả lên P1)
PRIORITY_THRESHOLDS = {
    "P1": 105,
    "P2": 80,
    "P3": 55,
}

# Chuẩn hóa ADMIN_ACCOUNT_EXACT (giữ nguyên các tài khoản riêng đã khai báo trước đó)
ADMIN_ACCOUNT_EXACT = {
    "\\".join(p for p in str(x).strip().split("\\") if p).lower()
    for x in ADMIN_ACCOUNT_EXACT
} | {"administrator", "admin"} | {
    # Khai báo thêm trong .env, ví dụ ADMIN_ACCOUNTS="hoang.nguyen,CONGTY\\quantri"
    "\\".join(p for p in x.strip().split("\\") if p).lower()
    for x in os.getenv("ADMIN_ACCOUNTS", "").split(",") if x.strip()
}

# Phân quyền & chính sách rủi ro theo nhóm tài khoản
ROLE_RISK_POLICY = {
    "SYSTEM": {
        "base_pts": 0,
        "high_risk_k1_bonus": 10,
        "ignore_offhours": True,
        "routine_penalty": 15,
        "require_high_risk_k1_for_p1": True,
        "max_score_without_k1": 79,
        "max_score_immature_no_k1": 69,
        "auto_isolate": False,
        "auto_logoff": False,
        "auto_disable_account": False,
        "allow_manual_logoff": False,
        "allow_manual_disable_account": False,
    },
    "ADMIN": {
        "base_pts": 5,
        "high_risk_k1_bonus": 15,
        "ignore_offhours": False,
        "routine_penalty": 15,
        "require_high_risk_k1_for_p1": True,
        "max_score_without_k1": 84,
        "max_score_immature_no_k1": 79,
        "auto_isolate": False,
        "auto_logoff": False,
        "auto_disable_account": False,
        "allow_manual_logoff": True,
        "allow_manual_disable_account": True,
    },
    "STANDARD_USER": {
        "base_pts": 5,
        "high_risk_k1_bonus": 10,
        "ignore_offhours": False,
        "routine_penalty": 0,
        "require_high_risk_k1_for_p1": True,
        "max_score_without_k1": 89,
        "max_score_immature_no_k1": 84,
        "auto_isolate": True,
        "auto_logoff": True,
        "auto_disable_account": True,
        "allow_manual_logoff": True,
        "allow_manual_disable_account": True,
    },
    "UNKNOWN": {
        "base_pts": 0,
        "high_risk_k1_bonus": 10,
        "ignore_offhours": False,
        "routine_penalty": 0,
        "require_high_risk_k1_for_p1": True,
        "max_score_without_k1": 79,
        "max_score_immature_no_k1": 74,
        "auto_isolate": False,
        "auto_logoff": False,
        "auto_disable_account": False,
        "allow_manual_logoff": False,
        "allow_manual_disable_account": False,
    },
}

# Chỉ kích hoạt ứng phó tự động khi đạt P1 đủ bằng chứng K1 nguy hiểm cao
AUTO_RESPONSE_CONFIG = {
    **AUTO_RESPONSE_CONFIG,
    "enabled": True,
    "trigger_tiers": ("P1-KHẨN CẤP",),
    "admin_auto_contain": False,          # ADMIN: tạo yêu cầu duyệt tay (PENDING_APPROVAL)
    "system_auto_contain": False,         # SYSTEM: không tự cô lập/khóa/logoff
    "require_high_risk_k1_for_auto": True,
    # Một luật sai không được khóa hàng loạt: quá số máy này thì chuyển sang chờ duyệt
    "auto_max_hosts": 3,
    "auto_window_minutes": 10,
    "auto_max_attempts": 3,               # Số lần tự gửi lại khi lệnh cô lập thất bại
    "protected_users": (
        "system", "local service", "network service", "trustedinstaller",
        "administrator", "dwm-1", "umfd-1",
    ),
    "break_glass_accounts": ("administrator",),
}
if AUTO_RESPONSE_CONFIG["mode"] not in {"WAZUH_API", "SIMULATION"}:
    raise SystemExit(f"[!] RESPONSE_MODE trong .env không hợp lệ: '{AUTO_RESPONSE_CONFIG['mode']}' (chọn WAZUH_API hoặc SIMULATION)")
# === END ENTERPRISE RBAC & SOAR POLICY ===

# === PURE VIETNAMESE DISPLAY OVERRIDES ===
EID_LABELS = {
    "1": "ID 1 (Tạo tiến trình mới)",
    "3": "ID 3 (Kết nối mạng)",
    "11": "ID 11 (Tạo hoặc ghi đè tệp)",
    "13": "ID 13 (Thay đổi giá trị Registry)",
    "2": "ID 2 (Thay đổi thời gian tạo tệp)",
    "15": "ID 15 (Tạo luồng dữ liệu tệp ẩn)",
}

ASSET_CRITICALITY = {
    "Win10": {"tier": "TRUNG BÌNH — Máy trạm quản trị", "score": 10},
    "Remote-PC-002": {"tier": "CAO — Máy từ xa nhạy cảm", "score": 15},
}

# Bổ sung từ khóa tiếng Việt song song để vẫn bắt đủ dấu hiệu sau khi bỏ ngoặc tiếng Anh
ADMIN_HIGH_RISK_REASON_KEYWORDS = tuple(dict.fromkeys(
    list(ADMIN_HIGH_RISK_REASON_KEYWORDS) + [
        "tự khởi động", "tác vụ định kỳ", "đường dẫn dịch vụ", "chiếm quyền thực thi",
    ]
))

def _strip_rule_en_tag(_s):
    for _old, _new in (
        (" (Persistence)", ""),
        (" (Run/RunOnce)", ""),
        (" (Service)", ""),
        (" (IFEO)", ""),
        (" (Scheduled Task)", ""),
    ):
        _s = _s.replace(_old, _new)
    return _s

SUSPICIOUS_CMD_RULES = [(r[0], _strip_rule_en_tag(r[1]), *r[2:]) for r in SUSPICIOUS_CMD_RULES]
PERSISTENCE_REG_RULES = [(r[0], _strip_rule_en_tag(r[1]), *r[2:]) for r in PERSISTENCE_REG_RULES]
PERSISTENCE_FILE_RULES = [(r[0], _strip_rule_en_tag(r[1]), *r[2:]) for r in PERSISTENCE_FILE_RULES]
# === END PURE VIETNAMESE DISPLAY OVERRIDES ===

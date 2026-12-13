from datetime import timedelta, timezone

# --- KẾT NỐI WAZUH INDEXER ---
WAZUH_IP = "127.0.0.1"
INDEXER_PORT = 9201
INDEXER_USER = "admin"
INDEXER_PASSWORD = "6mi20.HGJt310+pIpjpj3Wcy4gbIN?Xh"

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

SUSPICIOUS_CMD_RULES = [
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

# --- KỸ THUẬT 4: ƯU TIÊN THEO NGỮ CẢNH & RỦI RO ---
# Mức độ nhạy cảm tài sản theo tên máy (điểm cộng, nhãn)
ASSET_CRITICALITY = {
    "Win10": {"tier": "TRUNG BÌNH (Workstation Admin)", "score": 10},
    "Remote-PC-002": {"tier": "CAO (Máy từ xa / Nhạy cảm)", "score": 15},
}
DEFAULT_ASSET_CRITICALITY = {"tier": "TIÊU CHUẨN", "score": 5}

PRIVILEGED_ACCOUNT_KEYWORDS = (
    "admin", "administrator", "domain admins", "enterprise admins", "root"
)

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
MANAGEMENT_SUBNET = "192.168.164.0/24"     # Lớp mạng nội bộ của hệ thống quản trị (Wazuh/Kali)
WAZUH_MANAGER_IP = "192.168.164.137"       # IP luôn được giữ kết nối khi cô lập máy
WAZUH_API_URL = "https://192.168.164.137:55000"
WAZUH_API_USER = "wazuh-wui"
WAZUH_API_PASS = "wazuh-wui"               # Đổi nếu chuyển sang mode WAZUH_API thật

# Dự phòng xác định lớp mạng nếu tên máy hoặc log chưa có trường agent.ip
AGENT_ZONE_FALLBACK = {
    "Win10": "LAN_NOI_BO",
    "Remote-PC-002": "REMOTE_NGOAI_MANG",
}

AUTO_RESPONSE_CONFIG = {
    "enabled": True,
    "mode": "SIMULATION",                  # "SIMULATION" (an toàn lab) hoặc "WAZUH_API" (bắn lệnh thật)
    "trigger_tiers": ("P1-KHẨN CẤP", "P2-CAO"),
    "protected_users": ("system", "local service", "network service", "administrator"),
}

RESPONSE_STATE_FILE = "data/evidence/response_state.json"
RESPONSE_AUDIT_FILE = "data/evidence/response_audit.jsonl"

# --- WAZUH MANAGER API (CỔNG 55000 - TRẠNG THÁI AGENT REALTIME) ---
WAZUH_API_URL = "https://192.168.164.137:55000"
WAZUH_API_USER = "wazuh-wui"
WAZUH_API_PASS = 'Wh8fg19Ek*CUcvnydZ0M3zrHaGG9FJeM'

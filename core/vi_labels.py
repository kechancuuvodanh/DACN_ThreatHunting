import re

SYSMON_EID_VN = {
    "1": "Tạo tiến trình mới",
    "2": "Thay đổi thời gian tạo tệp",
    "3": "Kết nối mạng",
    "4": "Thay đổi trạng thái dịch vụ Sysmon",
    "5": "Kết thúc tiến trình",
    "6": "Nạp trình điều khiển nhân hệ thống",
    "7": "Nạp thư viện liên kết động",
    "8": "Tạo luồng từ xa trong tiến trình khác",
    "9": "Đọc trực tiếp ổ đĩa thô",
    "10": "Truy cập bộ nhớ tiến trình khác",
    "11": "Tạo hoặc ghi đè tệp",
    "12": "Tạo hoặc xóa khóa Registry",
    "13": "Thay đổi giá trị Registry",
    "14": "Đổi tên khóa hoặc giá trị Registry",
    "15": "Tạo luồng dữ liệu tệp ẩn",
    "16": "Thay đổi cấu hình Sysmon",
    "17": "Tạo ống dẫn dữ liệu nội bộ",
    "18": "Kết nối ống dẫn dữ liệu nội bộ",
    "19": "Tạo bộ lọc sự kiện WMI",
    "20": "Tạo trình xử lý sự kiện WMI",
    "21": "Liên kết bộ lọc và trình xử lý WMI",
    "22": "Truy vấn tên miền DNS",
    "23": "Xóa tệp (có lưu trữ khôi phục)",
    "24": "Thay đổi nội dung bộ nhớ tạm",
    "25": "Can thiệp hoặc chèn mã vào tiến trình",
    "26": "Xóa tệp",
    "27": "Chặn tạo tệp thực thi",
    "28": "Chặn ghi đè hoặc xóa tệp",
    "29": "Phát hiện ghi tệp thực thi",
}

ROLE_LABEL_VN = {
    "ADMIN": "Quản trị viên",
    "ADMINISTRATOR": "Quản trị viên",
    "SYSTEM": "Hệ thống / Dịch vụ",
    "STANDARD_USER": "Người dùng thường",
    "UNKNOWN": "Chưa rõ quyền",
}

# Các cụm song ngữ / thuật ngữ cần quy về tiếng Việt thuần (xử lý cụm dài trước)
_PHRASE_REPLACERS = [
    ("Thiếu Sysmon Event ID 3 (không thấy luồng mạng/Lateral Movement)",
     "Thiếu sự kiện Sysmon ID 3 (Kết nối mạng) — chưa thấy luồng mạng và di chuyển ngang giữa các máy"),
    ("Thiếu Sysmon Event ID 11/13 (mù vùng Persistence)",
     "Thiếu sự kiện Sysmon ID 11 (Tạo hoặc ghi đè tệp) và ID 13 (Thay đổi giá trị Registry) — chưa thấy hành vi cài cắm tự khởi động"),
    ("Phân bố nguồn log (Telemetry)", "Phân bố nguồn nhật ký"),
    ("Theo máy trạm (Agent)", "Theo máy trạm"),
    ("Theo Sysmon Event ID", "Theo sự kiện Sysmon"),
    ("ỨNG PHÓ / K5", "ỨNG PHÓ & KIỂM CHỨNG"),
    ("Ứng phó / K5", "Ứng phó & Kiểm chứng"),
    ("Hồ sơ chuỗi hoạt động (K3–K4)", "Số lượng hồ sơ điều tra"),
    ("Hồ sơ chuỗi hoạt động (K3-K4)", "Số lượng hồ sơ điều tra"),
    ("Quản trị viên (ADMIN)", "Quản trị viên"),
    ("Hệ thống / Dịch vụ (SYSTEM)", "Hệ thống / Dịch vụ"),
    ("Hệ thống (SYSTEM)", "Hệ thống"),
    ("Người dùng thường (STANDARD_USER)", "Người dùng thường"),
    ("Chưa rõ tài khoản (UNKNOWN)", "Chưa rõ tài khoản"),
    ("Chưa rõ quyền (UNKNOWN)", "Chưa rõ quyền"),
    ("Nội bộ (LAN)", "Nội bộ"),
    ("Máy từ xa (REMOTE)", "Máy từ xa"),
    ("Chế độ: SIMULATION", "Chế độ: Mô phỏng"),
    ("Chế độ: WAZUH_API", "Chế độ: Kết nối trực tiếp Wazuh"),
    ("Cô lập kiểu Remote", "Cô lập máy từ xa"),
    ("Ngắt phiên đăng nhập từ xa (Force Logoff) nhưng giữ Agent chạy",
     "Ngắt phiên đăng nhập từ xa nhưng giữ dịch vụ giám sát chạy"),
    ("Ngắt phiên đăng nhập từ xa (Force Logoff)", "Ngắt phiên đăng nhập từ xa"),
    ("Tài khoản dự phòng khẩn cấp (break-glass)", "Tài khoản dự phòng khẩn cấp"),
    ("Thiết lập duy trì quyền truy cập (Persistence)", "Thiết lập duy trì quyền truy cập"),
    ("Ghi khóa tự khởi động Registry (Run/RunOnce)", "Ghi khóa tự khởi động Registry"),
    ("Thay đổi đường dẫn dịch vụ Windows (Service)", "Thay đổi đường dẫn dịch vụ Windows"),
    ("Chiếm quyền thực thi tiến trình (IFEO)", "Chiếm quyền thực thi tiến trình"),
    ("Tạo/ghi đè tệp tác vụ định kỳ (Scheduled Task)", "Tạo/ghi đè tệp tác vụ định kỳ"),
    ("Hoàn tác (Rollback)", "Hoàn tác"),
    ("Quét ngay (Run Hunt)", "Chạy rà soát"),
    ("Cập nhật Baseline", "Cập nhật chuẩn nền"),
    ("TRUNG BÌNH (Workstation Admin)", "TRUNG BÌNH — Máy trạm quản trị"),
    ("CAO (Máy từ xa / Nhạy cảm)", "CAO — Máy từ xa nhạy cảm"),
    ("Đã kiểm chứng (FALSE_POSITIVE)", "Đã kiểm chứng: cảnh báo sai"),
    ("Đã kiểm chứng (BENIGN_ADMIN)", "Đã kiểm chứng: thao tác quản trị hợp lệ"),
    ("dấu hiệu kỹ thuật (K1)", "dấu hiệu kỹ thuật bất thường"),
    ("cộng hưởng K1+K2", "kết hợp dấu hiệu kỹ thuật và lệch chuẩn hành vi"),
    ("Phát hiện tầng K1-H2/K1-H3", "Phát hiện luồng mạng hoặc tự khởi động bất thường"),
    ("K1-H1", "Phân tích tiến trình và dòng lệnh"),
    ("K1-H2", "Phân tích kết nối mạng"),
    ("K1-H3", "Phân tích tệp và Registry tự khởi động"),
    ("K1 nguy hiểm cao", "kỹ thuật tấn công nguy hiểm"),
    ("K1 nguy hiểm", "kỹ thuật tấn công nguy hiểm"),
    ("chưa có K1", "chưa có dấu hiệu kỹ thuật nguy hiểm"),
    ("Điểm chuỗi hoạt động K3", "Điểm chuỗi hoạt động"),
    ("loại trừ nhiễu OffHours", "loại trừ cảnh báo ngoài giờ"),
    ("Baseline còn non", "Chuẩn nền còn ít dữ liệu"),
    ("Chưa có Baseline", "Chưa có chuẩn nền"),
    ("Sysmon Event ID", "sự kiện Sysmon ID"),
]

_TACTIC_MAP = {
    "anomaly/off-hours": "Hoạt động ngoài giờ",
    "anomaly/offhours": "Hoạt động ngoài giờ",
    "anomaly/execution": "Tiến trình mới lạ",
    "anomaly/filedrop": "Ghi tệp bất thường",
    "anomaly/file-drop": "Ghi tệp bất thường",
    "anomaly/network": "Kết nối mạng bất thường",
    "anomaly/registry": "Thay đổi Registry bất thường",
    "anomaly/volume": "Lưu lượng tăng đột biến",
    "anomaly/persistence": "Tự khởi động bất thường",
    "persistence": "Cài cắm tự khởi động",
    "execution": "Thực thi lệnh",
    "discovery": "Do thám hệ thống",
    "lateral movement": "Di chuyển ngang giữa các máy",
    "credential access": "Đánh cắp thông tin đăng nhập",
    "defense evasion": "Né tránh phòng vệ",
    "privilege escalation": "Leo thang đặc quyền",
    "command and control": "Điều khiển từ xa",
    "exfiltration": "Tuồn dữ liệu ra ngoài",
    "collection": "Thu thập dữ liệu",
    "impact": "Gây hại hệ thống",
    "initial access": "Xâm nhập ban đầu",
}

_VN_PAREN_TACTIC_RE = re.compile(
    r"(?<![\\/\w])(?:Anomaly|Persistence|Execution|Discovery|Lateral|Credential|Defense|Privilege|Impact|Collection|Exfiltration|Initial|Command)[A-Za-z0-9/_-]*\s*\(([^()]*[\u00C0-\u024F\u1E00-\u1EFF][^()]*)\)"
)

_EN_PAREN_STRIP_RE = re.compile(
    r"\s*\((?:SIMULATION|WAZUH_API|ADMIN|SYSTEM|STANDARD_USER|UNKNOWN|LAN|REMOTE|Telemetry|Agent|SOAR|Baseline|Run Hunt|Force Logoff|Persistence|Service|IFEO|Scheduled Task|Run/RunOnce|break-glass|Rollback|Off-?Hours|FileDrop|Lateral Movement|Process Creation|File Creation|Network Connection|Registry Value Set|K[1-5]|K3[–-]K4|K1\+K2)\)",
    re.I,
)

_WORD_REPLACERS = [
    (re.compile(r"(?<![\\/_A-Za-z0-9])LAN_NOI_BO(?![A-Za-z0-9_])"), "Nội bộ"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])REMOTE_NGOAI_MANG(?![A-Za-z0-9_])"), "Máy từ xa"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])STANDARD_USER(?![A-Za-z0-9_])"), "Người dùng thường"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])FALSE_POSITIVE(?![A-Za-z0-9_])"), "Cảnh báo sai"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])BENIGN_ADMIN(?![A-Za-z0-9_])"), "Thao tác quản trị hợp lệ"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Off-?Hours(?![A-Za-z0-9_])", re.I), "hoạt động ngoài giờ"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])FileDrop(?![A-Za-z0-9_])", re.I), "ghi tệp bất thường"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Lateral Movement(?![A-Za-z0-9_])", re.I), "di chuyển ngang giữa các máy"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Force Logoff(?![A-Za-z0-9_])", re.I), "ngắt phiên đăng nhập"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Process Creation(?![A-Za-z0-9_])", re.I), "tạo tiến trình mới"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Network Connection(?![A-Za-z0-9_])", re.I), "kết nối mạng"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])File Creation(?![A-Za-z0-9_])", re.I), "tạo hoặc ghi đè tệp"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Registry Value Set(?![A-Za-z0-9_])", re.I), "thay đổi giá trị Registry"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Telemetry(?![A-Za-z0-9_])", re.I), "nguồn nhật ký"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])Baseline(?![A-Za-z0-9_])"), "Chuẩn nền"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])baseline(?![A-Za-z0-9_])"), "chuẩn nền"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])SIMULATION(?![A-Za-z0-9_])"), "Mô phỏng"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])K1(?![A-Za-z0-9_-])"), "dấu hiệu kỹ thuật bất thường"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])K2(?![A-Za-z0-9_-])"), "lệch chuẩn hành vi"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])K3(?![A-Za-z0-9_-])"), "liên kết chuỗi"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])K4(?![A-Za-z0-9_-])"), "ưu tiên rủi ro"),
    (re.compile(r"(?<![\\/_A-Za-z0-9])K5(?![A-Za-z0-9_-])"), "kiểm chứng"),
]

_OLD_EID_DESC_MAP = {
    "tạo tiến trình": "Tạo tiến trình mới",
    "tạo tệp": "Tạo hoặc ghi đè tệp",
    "sửa registry": "Thay đổi giá trị Registry",
    "process creation": "Tạo tiến trình mới",
    "network connection": "Kết nối mạng",
    "file creation": "Tạo hoặc ghi đè tệp",
    "registry value set": "Thay đổi giá trị Registry",
}

_SYSMON_LIST_RE = re.compile(
    r"(?<![A-Za-z0-9_])ID\s+((?:[1-9]|[12]\d)(?:\s*[,/]\s*(?:[1-9]|[12]\d))+)(?![0-9])"
)
_SYSMON_SINGLE_RE = re.compile(
    r"(?<![A-Za-z0-9_])ID\s+([1-9]|[12]\d)\b(?:\s*\(([^()]*)\))?"
)
_BAD_ID_PREFIX_RE = re.compile(r"(?i)\b(?:agent|logon|process|parent|thread|case|rule|pid|session)\s+$")


def format_eid_vi(eid):
    s = str(eid or "").strip()
    desc = SYSMON_EID_VN.get(s)
    if desc:
        return f"ID {s} ({desc})"
    return f"ID {s}" if s else "Chưa rõ ID"


def format_eid_list_vi(eids):
    return ", ".join(format_eid_vi(e) for e in (eids or []) if str(e).strip())


def expand_sysmon_ids_vi(text):
    if not text or "ID " not in text:
        return text

    def _repl_list(m):
        prefix = text[max(0, m.start() - 18):m.start()]
        if _BAD_ID_PREFIX_RE.search(prefix):
            return m.group(0)
        nums = [x.strip() for x in re.split(r"[,/]", m.group(1)) if x.strip()]
        return ", ".join(format_eid_vi(n) for n in nums)

    out = _SYSMON_LIST_RE.sub(_repl_list, text)

    def _repl_single(m):
        prefix = out[max(0, m.start() - 18):m.start()]
        if _BAD_ID_PREFIX_RE.search(prefix):
            return m.group(0)
        eid = m.group(1)
        desc = SYSMON_EID_VN.get(eid)
        if not desc:
            return m.group(0)
        paren = m.group(2)
        if paren is not None:
            p_low = paren.strip().lower()
            if p_low == desc.lower():
                return m.group(0)
            if p_low in _OLD_EID_DESC_MAP:
                return f"ID {eid} ({_OLD_EID_DESC_MAP[p_low]})"
            return m.group(0)
        return f"ID {eid} ({desc})"

    return _SYSMON_SINGLE_RE.sub(_repl_single, out)


def clean_vi_text(text):
    if not isinstance(text, str) or not text:
        return text
    s = text.strip()

    # Khớp trọn tên chiến thuật (nếu cả chuỗi là một tactic)
    if s.lower() in _TACTIC_MAP:
        return _TACTIC_MAP[s.lower()]

    # Bỏ tiền tố tiếng Anh khi đã có giải nghĩa tiếng Việt trong ngoặc
    out = _VN_PAREN_TACTIC_RE.sub(r"\1", text)

    # Thay các cụm song ngữ / cụm kỹ thuật đã biết
    for old, new in _PHRASE_REPLACERS:
        if old in out:
            out = out.replace(old, new)

    # Thay các tên chiến thuật tiếng Anh đứng độc lập khi chưa có chú thích Việt
    for eng, vie in _TACTIC_MAP.items():
        if "/" in eng:
            pat = re.compile(r"(?<![\\/_A-Za-z0-9])" + re.escape(eng) + r"(?![A-Za-z0-9_])", re.I)
            out = pat.sub(vie, out)
    # Tách riêng Persistence / Execution đơn lẻ tránh đụng tên file/khóa Registry
    out = re.sub(r"(?<![\\/_A-Za-z0-9])Persistence(?![A-Za-z0-9_\\])", "Cài cắm tự khởi động", out)
    out = re.sub(r"(?<![\\/_A-Za-z0-9])Execution(?![A-Za-z0-9_\\])", "Thực thi lệnh", out)

    # Xóa ngoặc chú thích tiếng Anh thừa
    out = _EN_PAREN_STRIP_RE.sub("", out)

    # Thay các từ khóa rời rạc còn lại
    for pat, repl in _WORD_REPLACERS:
        out = pat.sub(repl, out)

    # Giải thích tiếng Việt cho mọi Sysmon Event ID (1–29)
    out = expand_sysmon_ids_vi(out)

    # Dọn khoảng trắng thừa
    out = re.sub(r" {2,}", " ", out)
    return out


def clean_vi_value(val):
    if isinstance(val, str):
        return clean_vi_text(val)
    if isinstance(val, list):
        return [clean_vi_value(x) for x in val]
    if isinstance(val, tuple):
        return tuple(clean_vi_value(x) for x in val)
    return val

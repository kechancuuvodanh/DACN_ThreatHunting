import html
import re
from datetime import datetime

from config.settings import LOCAL_TZ


# Tệp PowerShell tự tạo rồi xóa mỗi lần khởi động để kiểm tra chính sách chạy script
_PS_POLICY_TEST_RE = re.compile(r"(?i)\\temp\\__PSScriptPolicyTest_[a-z0-9]{8}\.[a-z0-9]{3}\.(ps1|psm1)$")
_POWERSHELL_HOSTS = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}


def unescape_log_text(val):
    """Đưa giá trị từ Wazuh về đúng dạng gốc trên Windows.

    Wazuh lưu C:\\Users thành C:\\\\Users và > thành &gt;, khiến luật dò theo đường dẫn không khớp.
    Giá trị vốn đã đúng (kể cả đường dẫn mạng \\\\may\\thu_muc) được giữ nguyên.
    """
    txt = str(val or "")
    if "&" in txt:
        txt = html.unescape(txt)
    runs = re.findall(r'(\\+)("?)', txt)
    if runs and all(len(slashes) % 2 == 0 or quote for slashes, quote in runs):
        txt = re.sub(r'\\(["\\])', r"\1", txt)
    return txt


def normalize_baseline(profile):
    """Chuẩn hóa tên tài khoản trong đường cơ sở cũ để vẫn so khớp được với log đã chuẩn hóa."""
    for agent in ((profile or {}).get("agents") or {}).values():
        merged = {}
        for key, count in (agent.get("known_user_procs") or {}).items():
            key = unescape_log_text(key)
            merged[key] = merged.get(key, 0) + count
        agent["known_user_procs"] = merged
    return profile


def is_powershell_self_test(record):
    return (
        record["event_id"] == "11"
        and record["image_name"] in _POWERSHELL_HOSTS
        and bool(_PS_POLICY_TEST_RE.search(record["target_filename"]))
    )


def basename_win(path):
    if not path:
        return "unknown"
    return path.replace("\\", "/").split("/")[-1].lower()


def parse_local_dt(ts_str):
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.astimezone(LOCAL_TZ)
    except Exception:
        return None


def extract_record(hit):
    src = hit.get("_source") or {}
    win = (src.get("data") or {}).get("win") or {}
    sys_data = win.get("system") or {}
    evt = {k: str(v) for k, v in (win.get("eventdata") or {}).items() if v is not None}
    image = unescape_log_text(evt.get("image"))
    parent_image = unescape_log_text(evt.get("parentImage"))
    agent = src.get("agent") or {}
    rule = src.get("rule") or {}

    return {
        "doc_id": hit.get("_id", ""),
        "timestamp": src.get("@timestamp", ""),
        "dt": parse_local_dt(src.get("@timestamp", "")),
        "agent": str(agent.get("name") or "Unknown"),
        "agent_id": str(agent.get("id") or "N/A"),
        "agent_ip": str(agent.get("ip") or ""),
        "event_id": str(sys_data.get("eventID") or ""),
        "rule_id": str(rule.get("id", "")),
        "rule_desc": rule.get("description", ""),
        "user": unescape_log_text(evt.get("user", "N/A")),
        "image": image,
        "image_name": basename_win(image),
        # Tên gốc ghi bên trong tệp, không đổi khi tệp bị đổi tên
        "original_name": unescape_log_text(evt.get("originalFileName")).lower().removesuffix(".mui"),
        "parent_image": parent_image,
        "parent_name": basename_win(parent_image),
        "command_line": unescape_log_text(evt.get("commandLine")),
        "process_guid": evt.get("processGuid", ""),
        "parent_process_guid": evt.get("parentProcessGuid", ""),
        "process_id": str(evt.get("processId", "")),
        "parent_process_id": str(evt.get("parentProcessId", "")),
        "logon_id": evt.get("logonId", ""),
        "source_ip": evt.get("sourceIp", ""),
        "dst_ip": evt.get("destinationIp", ""),
        "dst_port": str(evt.get("destinationPort", "")),
        "target_object": unescape_log_text(evt.get("targetObject")),
        "details": unescape_log_text(evt.get("details")),
        "target_filename": unescape_log_text(evt.get("targetFilename")),
        "creation_time": evt.get("creationUtcTime", ""),
        "previous_creation_time": evt.get("previousCreationUtcTime", ""),
    }


def parse_records(hits):
    """Đọc toàn bộ log, dòng hỏng thì bỏ qua để không làm dừng cả lần quét."""
    records, skipped = [], 0
    for hit in hits:
        try:
            record = extract_record(hit)
        except Exception:
            record = None
        if record and record["dt"]:
            records.append(record)
        else:
            skipped += 1
    if skipped:
        print(f"[!] Bỏ qua {skipped} dòng log không đọc được.")
    return records

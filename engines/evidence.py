import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta

from core.host_status import collect_agent_telemetry
from core.storage import write_json
from config.settings import (
    AUDIT_LOG_FILE,
    CASES_DIR,
    CASES_INDEX_FILE,
    EVIDENCE_DIR,
    LATEST_EVIDENCE_FILE,
    LOCAL_TZ,
    VALIDATION_FILE,
)

ACTION_VN = {
    "1": "Chạy chương trình/lệnh",
    "3": "Mở kết nối mạng",
    "11": "Tạo/ghi tệp tin",
    "13": "Sửa giá trị Registry",
    "2": "Đổi thời gian tạo tệp",
    "15": "Tạo luồng dữ liệu tệp ẩn",
}

TACTIC_VN = {
    "Execution": "Thực thi lệnh",
    "Discovery": "Do thám hệ thống",
    "Persistence": "Cài cắm tự khởi động",
    "Defense Evasion": "Che giấu/Né phòng thủ",
    "Credential Access": "Trích xuất mật khẩu",
    "Command & Control": "Kết nối điều khiển C2",
    "Lateral Movement": "Di chuyển ngang",
    "Anomaly/Off-Hours": "Hoạt động ngoài giờ",
    "Anomaly/Execution": "Tiến trình mới lạ",
    "Anomaly/FileDrop": "Ghi tệp bất thường",
    "Anomaly/Registry": "Sửa Registry bất thường",
    "Anomaly/Network": "Kết nối mạng mới lạ",
}

SOURCE_VN = {
    "K1-H1": "Giả thuyết H1: LOLBin/Lệnh",
    "K1-H2": "Giả thuyết H2: Mạng",
    "K1-H3": "Giả thuyết H3: Persistence",
    "K2-OffHours": "Hành vi K2: Ngoài giờ",
    "K2-NovelProc": "Hành vi K2: Tiến trình mới",
    "K2-NovelFile": "Hành vi K2: Ghi tệp mới",
    "K2-NovelReg": "Hành vi K2: Sửa Registry mới",
    "K2-NovelNet": "Hành vi K2: Đích mạng mới",
}

MITRE_VN = {
    "T1027": "Che giấu/mã hóa lệnh",
    "T1037.001": "Script tự chạy khi đăng nhập",
    "T1047": "Thực thi qua WMI",
    "T1202": "Chạy lệnh gián tiếp",
    "T1564.001": "Ẩn tệp và thư mục",
    "T1564.004": "Giấu mã trong luồng dữ liệu ẩn (ADS)",
    "T1036.003": "Đổi tên công cụ hệ thống",
    "T1036.005": "Mượn tên tiến trình Windows",
    "T1070.006": "Sửa mốc thời gian của tệp",
    "T1105": "Tải/thả tệp công cụ",
    "T1562/T1070": "Tắt bảo vệ/xóa dấu vết",
    "T1562.001": "Vô hiệu hóa Defender",
    "T1562.004": "Sửa tường lửa/RDP",
    "T1003": "Trích xuất thông tin đăng nhập",
    "T1136.001/T1098": "Tạo/sửa tài khoản & nhóm quyền",
    "T1053/T1547": "Cài cắm tự khởi động/Tác vụ",
    "T1053.005": "Tác vụ định kỳ Scheduled Task",
    "T1547.001": "Khóa Registry Run/Thư mục Startup",
    "T1547.004": "Can thiệp Winlogon",
    "T1543.003": "Sửa dịch vụ Windows Service",
    "T1546.012": "Chiếm quyền thực thi IFEO",
    "T1546/T1547": "Khóa nạp DLL/LSA",
    "T1059": "Thực thi qua Shell/Script",
    "T1059.001": "Thực thi PowerShell ẩn/bypass",
    "T1059/T1105": "Thả & chạy script vùng tạm",
    "T1204/T1059": "Tiến trình cha bất thường gọi Shell",
    "T1082/T1087": "Do thám hệ thống & tài khoản",
    "T1078": "Dùng tài khoản hợp lệ bất thường",
    "T1112": "Thay đổi Registry",
    "T1021": "Dịch vụ quản trị từ xa",
    "T1021/T1071": "Quản trị từ xa ra Internet",
    "T1071": "Giao tiếp C2 tầng ứng dụng",
    "T1046": "Dò quét mạng nội bộ",
}


# Việc nên làm với từng kiểu tấn công. Chỉ hướng dẫn, hệ thống không tự xóa tệp hay Registry
RESPONSE_GUIDE = {
    "T1036.003": "Chương trình bị đổi tên: xem tên gốc trong Properties > Details và so mã băm SHA256 với bản trong System32.",
    "T1036.005": "Mượn tên tiến trình Windows: kiểm tra thư mục đang chạy và chữ ký số, bản thật nằm trong C:\\Windows.",
    "T1027": "Lệnh bị che giấu: bỏ ký tự ^ hoặc giải mã Base64 để biết lệnh thật trước khi kết luận.",
    "T1202": "Lệnh chạy vòng (forfiles, pcalua): tìm tiến trình đã gọi công cụ này và lệnh con mà nó chạy ra.",
    "T1564.004": "Luồng dữ liệu ẩn (ADS): liệt kê bằng 'dir /r' hoặc 'Get-Item <tệp> -Stream *', lưu nội dung làm bằng chứng.",
    "T1564.001": "Tệp bị ẩn: xem bằng 'dir /a' hoặc 'attrib <tệp>', kiểm tra nội dung tệp.",
    "T1070.006": "Ngày tạo tệp bị sửa: không tin ngày hiển thị, lấy thời gian thật theo log Sysmon trong hồ sơ này.",
    "T1037.001": "Script đăng nhập: xem giá trị UserInitMprLogonScript trong HKCU\\Environment và tệp mà nó trỏ tới.",
    "T1546.012": "IFEO: xem giá trị Debugger của chương trình trong Image File Execution Options, máy thường không có giá trị này.",
    "T1547.001": "Khóa Run hoặc thư mục Startup: đối chiếu với phần mềm đã cài, hỏi người dùng có tự cài không.",
    "T1547.004": "Winlogon: so giá trị Shell và Userinit với máy sạch, mặc định là explorer.exe và userinit.exe.",
    "T1543.003": "Dịch vụ Windows: xem đường dẫn bằng 'sc qc <tên dịch vụ>', kiểm tra chữ ký số của tệp.",
    "T1053": "Tác vụ định kỳ: xem bằng 'schtasks /query /tn <tên> /v /fo list', chú ý lệnh chạy và người tạo.",
    "T1047": "WMI: xem lệnh con được tạo ra và kiểm tra có máy khác điều khiển từ xa không.",
    "T1136.001": "Tài khoản mới: xem bằng 'net user <tên>', hỏi người quản trị có tạo không, chưa rõ thì tạm khóa.",
    "T1003": "Nghi lộ mật khẩu: đổi mật khẩu các tài khoản đã đăng nhập máy này, làm từ một máy sạch.",
    "T1562": "Chức năng bảo vệ bị tác động: kiểm tra Defender, tường lửa và dịch vụ Wazuh còn chạy không.",
    "T1105": "Tệp mới được thả xuống: kiểm tra chữ ký số, mã băm và nguồn tải, chưa chạy thử trên máy thật.",
}
CHANGE_WARNING = (
    "Trước khi gỡ tệp, khóa Registry hoặc tác vụ: sao lưu bản gốc (chép tệp, 'reg export', xuất tác vụ ra XML) "
    "để khôi phục được nếu xác định nhầm."
)


def _response_guide(mitre):
    """Chọn hướng dẫn theo mã kỹ thuật có trong hồ sơ, mỗi hướng dẫn chỉ hiện một lần."""
    tags = [t for m in mitre for t in re.findall(r"T\d{4}(?:\.\d{3})?", str(m))]
    # Mã con chưa có hướng dẫn riêng thì dùng hướng dẫn của mã cha
    found = (RESPONSE_GUIDE.get(t) or RESPONSE_GUIDE.get(t.split(".")[0]) for t in tags)
    return list(dict.fromkeys(g for g in found if g))


def format_eid(eid):
    s = str(eid)
    note = ACTION_VN.get(s)
    return f"ID {s} ({note})" if note else f"ID {s}"


def format_tactics(tactics):
    return [f"{t} ({TACTIC_VN[t]})" if t in TACTIC_VN else t for t in tactics]


def format_mitre(mitre_list):
    return [f"{m} ({MITRE_VN[m]})" if m in MITRE_VN else m for m in mitre_list]


def format_sources(sources):
    return [f"{s} ({SOURCE_VN[s]})" if s in SOURCE_VN else s for s in sources]


def interpret_step_action(step):
    """Diễn giải ý nghĩa thực tế của từng sự kiện trong chuỗi hoạt động."""
    eid = str(step.get("event_id", ""))
    detail = (step.get("detail") or "").lower()
    label = (step.get("label") or "").lower()

    if eid == "1":
        if "whoami" in detail or "whoami.exe" in label:
            return "Truy vấn danh tính tài khoản hiện tại và danh sách đặc quyền trên máy."
        if "net user" in detail or "net localgroup" in detail or "net1.exe" in label or "net.exe" in label:
            if "/add" in detail:
                return "Tạo tài khoản cục bộ mới hoặc thêm tài khoản vào nhóm quyền quản trị."
            return "Liệt kê/kiểm tra danh sách tài khoản người dùng hoặc nhóm quyền cục bộ."
        if "-encodedcommand" in detail or " -enc " in detail or "frombase64string" in detail:
            return "Thực thi mã lệnh PowerShell bị mã hóa Base64 nhằm che giấu nội dung thực sự."
        if "-windowstyle hidden" in detail or "-w hidden" in detail or "executionpolicy bypass" in detail:
            return "Chạy PowerShell ở chế độ ẩn cửa sổ hoặc vượt qua chính sách kiểm soát script."
        if "new-netfirewallrule" in detail or "advfirewall" in detail:
            return "Can thiệp cấu hình Windows Firewall (thêm luật mở cổng hoặc thay đổi chính sách lọc)."
        if "set-mppreference" in detail or "add-mppreference" in detail:
            return "Thay đổi cấu hình hoặc thêm vùng loại trừ cho Windows Defender."
        if "schtasks" in detail:
            return "Tạo hoặc chỉnh sửa tác vụ lập lịch (Scheduled Task) để chạy tự động."
        if "reg add" in detail or "set-itemproperty" in detail:
            return "Ghi trực tiếp khóa cấu hình mới vào Windows Registry bằng dòng lệnh."
        if any(k in detail for k in ("invoke-webrequest", "downloadstring", "certutil", "bitsadmin", "curl", "wget")):
            return "Tải tệp tin hoặc mã thực thi từ địa chỉ bên ngoài về máy trạm."
        if any(k in detail for k in ("ipconfig", "systeminfo", "tasklist", "nltest", "quser")):
            return "Thu thập thông tin cấu hình mạng, hệ điều hành hoặc phiên đăng nhập trên máy."
        return f"Khởi chạy tiến trình/công cụ dòng lệnh ({step.get('label', 'unknown')}) có dấu hiệu bất thường."

    if eid == "2":
        return "Đổi ngày tạo tệp về quá khứ để tệp mới trông như tệp cũ."

    if eid in {"11", "15"} and re.search(r"\\[^\\:|]+:[^\\:|]+$", detail):
        return "Giấu nội dung trong luồng dữ liệu ẩn của một tệp bình thường (File Explorer không hiển thị)."

    if eid == "11":
        if "\\startup\\" in detail or "\\system32\\tasks\\" in detail:
            return "Tạo tệp tin trong vùng tự khởi động (Startup/Tasks) để tự kích hoạt lại."
        if any(p in detail for p in ("\\users\\public\\", "\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\")):
            return "Thả tệp kịch bản/thực thi vào thư mục công cộng hoặc thư mục tạm (thường dùng chứa payload)."
        return "Tạo/ghi tệp tin mới tại vị trí nhạy cảm trên hệ thống tệp."

    if eid == "13":
        if "\\currentversion\\run" in detail:
            return "Ghi giá trị vào khóa tự khởi động Registry Run/RunOnce để tự chạy khi đăng nhập."
        if "\\firewallpolicy\\" in detail:
            return "Sửa đổi khóa Registry điều khiển quy tắc tường lửa Windows."
        if "\\windows defender\\" in detail:
            return "Sửa đổi khóa Registry liên quan đến trình bảo vệ Windows Defender."
        if "\\services\\" in detail:
            return "Can thiệp khóa cấu hình dịch vụ nền (Windows Services)."
        return "Thay đổi giá trị tại nhánh Registry nhạy cảm của hệ thống."

    if eid == "3":
        return "Tiến trình chủ động mở kết nối mạng ra địa chỉ đích (cần kiểm tra nguy cơ C2 hoặc di chuyển ngang)."

    return "Phát sinh sự kiện hệ thống bất thường được ghi nhận vào chuỗi."


def build_contextual_reasoning(c, telemetry_conf):
    """Phân tích & suy luận ngữ cảnh chuỗi hoạt động thay vì chỉ thống kê rời rạc."""
    tactics = set(c.get("tactics", []))
    sources = c.get("sources", [])
    eids = set(str(e) for e in c.get("event_ids", []))
    dur = int(c.get("duration_sec", 0))
    cnt = int(c.get("event_count", 0))
    has_k1 = any(s.startswith("K1") for s in sources)
    has_k2 = any(s.startswith("K2") for s in sources)
    has_off_hours = "Anomaly/Off-Hours" in tactics or "K2-OffHours" in sources

    # 1. Suy luận bản chất kịch bản từ tổ hợp chiến thuật
    if "Discovery" in tactics and "Persistence" in tactics and ({"Execution", "Defense Evasion"} & tactics):
        stage_assessment = (
            "Khớp mô hình Hậu khai thác (Post-Exploitation) hoàn chỉnh: đối tượng thực hiện do thám môi trường, "
            "chạy lệnh/né tránh giám sát rồi cài cắm cơ chế duy trì quyền truy cập (Persistence)."
        )
    elif "Persistence" in tactics and ({"Execution", "Defense Evasion", "Anomaly/Execution"} & tactics):
        stage_assessment = (
            "Hành vi thực thi mã đi kèm cài cắm tồn tại lâu dài (Execution -> Persistence): "
            "không chỉ chạy lệnh tức thời mà có chủ đích giữ quyền quay lại sau khi khởi động lại máy."
        )
    elif "Discovery" in tactics and ({"Lateral Movement", "Command & Control", "Anomaly/Network"} & tactics):
        stage_assessment = (
            "Dấu hiệu do thám kết hợp mở rộng phạm vi (Discovery -> Network/Lateral): "
            "đối tượng khảo sát hệ thống rồi phát sinh kết nối mạng đáng ngờ."
        )
    elif "Defense Evasion" in tactics:
        stage_assessment = (
            "Có dấu hiệu chủ đích che giấu/né tránh phòng thủ (mã hóa lệnh, chạy ẩn hoặc tác động cơ chế bảo vệ) "
            "kết hợp với các thao tác hệ thống liên tiếp."
        )
    elif has_off_hours and has_k1:
        stage_assessment = (
            "Tài khoản hoạt động ngoài khung giờ làm việc quy định đồng thời kích hoạt dấu hiệu kỹ thuật (K1), "
            "làm tăng khả năng tài khoản bị lạm dụng hoặc thực thi thao tác ngoài quy trình."
        )
    else:
        stage_assessment = (
            f"Chuỗi gồm {cnt} hành động bất thường liên tiếp trên cùng máy và tài khoản, "
            "vượt ra ngoài hành vi nền thông thường nên cần rà soát mục đích thực thi."
        )

    kind = c.get("chain_kind")
    if kind in {"WATCH", "SINGLE"}:
        stage_assessment = (
            "Mới thấy một kỹ thuật nguy hiểm, có thể là việc hợp lệ nên chưa đủ để kết luận là tấn công. "
            "Nếu cùng tài khoản này xuất hiện thêm kỹ thuật khác, hồ sơ sẽ tự chuyển thành nghi tấn công chậm."
        )

    # 2. Phân tích nhịp độ thực thi (Automation vs Hands-on-Keyboard)
    if kind == "SLOW":
        tempo_analysis = (
            f"Các bước cách nhau trung bình khoảng {max(1, dur // max(1, cnt - 1) // 60)} phút — "
            "phù hợp với tấn công chậm, cố ý giãn thời gian để tránh bị nối thành chuỗi."
        )
    elif kind == "WATCH":
        tempo_analysis = "Chưa đủ dữ liệu để đánh giá nhịp độ."
    elif cnt == 1:
        tempo_analysis = "Chỉ có một sự kiện nên chưa đánh giá được nhịp độ."
    elif cnt >= 3 and dur <= 15:
        tempo_analysis = (
            f"Tốc độ rất nhanh ({cnt} sự kiện trong {dur} giây) — mang đặc trưng rõ rệt của "
            "kịch bản tự động hóa (script/mã độc) hơn là người dùng gõ tay từng lệnh."
        )
    elif dur <= 120:
        tempo_analysis = (
            f"Các bước diễn ra dồn dập trong {dur} giây — phù hợp với kịch bản chạy bán tự động "
            "hoặc thao tác dán liên tiếp nhiều lệnh quản trị/khai thác."
        )
    else:
        tempo_analysis = (
            f"Nhịp độ thực thi rải rác trong {dur} giây (~{max(1, dur // 60)} phút) — "
            "mang đặc trưng của tương tác thủ công (hands-on-keyboard)."
        )

    # 3. Phân tích mối liên kết nhân quả & cộng hưởng
    causal_points = []
    if kind in {"SLOW", "WATCH"}:
        causal_points.append(
            "Các dấu hiệu chỉ có chung máy và tài khoản, chưa chứng minh được bước này gây ra bước kia; cần xác minh thủ công."
        )
    elif "1" in eids and ({"11", "13"} & eids):
        causal_points.append(
            "Có chuyển tiếp trực tiếp từ tiến trình thực thi lệnh (ID 1) sang tác động tệp/Registry (ID 11/13), "
            "cho thấy thay đổi trên hệ thống là hệ quả trực tiếp của chuỗi lệnh chứ không phải trùng hợp thời gian."
        )
    if has_k1 and has_k2:
        causal_points.append(
            "Được cộng hưởng xác nhận bởi cả 2 tầng độc lập: Kỹ thuật 1 (khớp mẫu nguy hiểm) và Kỹ thuật 2 "
            "(lệch khỏi đường cơ sở Baseline/ngoài giờ), giúp giảm đáng kể nguy cơ cảnh báo giả."
        )
    elif has_k1 and not kind:
        causal_points.append("Phát hiện chủ yếu từ bộ luật giả thuyết K1 trên chuỗi nhiều sự kiện có định danh liên kết.")
    elif has_k2:
        causal_points.append("Phát hiện từ độ lệch hành vi K2 liên tiếp; cần đối chiếu xem đây có phải thay đổi thói quen hợp lệ không.")

    if c.get("link_evidence"):
        causal_points.append(f"Cơ sở kỹ thuật nối chuỗi: {'; '.join(c['link_evidence'])}.")

    # 4. Giả thuyết thay thế & điểm mù dữ liệu
    caveats = [
        f"Giả thuyết thay thế: Cần kiểm chứng xem tài khoản [{c['user']}] có đang chạy kịch bản bảo trì, "
        "cài đặt phần mềm hoặc kịch bản mô phỏng kiểm thử (Red Team/Lab) hay không."
    ]
    for note in telemetry_conf.get("notes", []):
        if "Thiếu" in note or "non" in note or "Chưa có" in note:
            caveats.append(f"Giới hạn dữ liệu: {note}.")

    # 5. Đề xuất bước xác minh cụ thể theo từng dấu vết trong chuỗi
    guide = _response_guide(c.get("mitre") or [])
    recommendations = list(guide)
    if "11" in eids:
        recommendations.append("Kiểm tra nội dung, chữ ký số và mã băm (SHA256) của tệp tin vừa tạo ở sự kiện ID 11.")
    if "13" in eids:
        recommendations.append("Mở Regedit/PowerShell kiểm tra giá trị thực tế vừa ghi ở sự kiện ID 13.")
    if guide or "13" in eids:
        recommendations.append(CHANGE_WARNING)
    if any("encodedcommand" in (st.get("detail") or "").lower() or "base64" in " ".join(st.get("reasons", [])).lower() for st in c.get("timeline", [])):
        recommendations.append("Giải mã chuỗi Base64 trong tham số PowerShell để xác định chính xác mã lệnh đã chạy.")
    if has_off_hours:
        recommendations.append(f"Xác minh trực tiếp với chủ tài khoản [{c['user']}] về hoạt động ngoài giờ lúc {c['start_time']}.")
    if not recommendations:
        recommendations.append("Đối chiếu dòng lệnh gốc trên máy trạm và xác nhận kết quả bằng công cụ validate_case.py.")

    return {
        "stage_assessment": stage_assessment,
        "tempo_analysis": tempo_analysis,
        "causal_points": causal_points,
        "caveats": caveats,
        "recommendations": recommendations,
    }


def _safe_filename(text):
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", (text or "unknown").strip())
    return cleaned.strip("_")[:40] or "unknown"


def _compact_record(r):
    return {
        "doc_id": r.get("doc_id", ""),
        "timestamp": r.get("timestamp", ""),
        "agent": r.get("agent", ""),
        "event_id": r.get("event_id", ""),
        "user": r.get("user", ""),
        "parent": r.get("parent_name", ""),
        "image": r.get("image_name", ""),
        "command_line": (r.get("command_line", "") or "")[:200],
        "target_object": (r.get("target_object", "") or "")[:180],
        "target_filename": (r.get("target_filename", "") or "")[:180],
    }


def _build_readable_report(c, now_str, telemetry_conf, reasoning):
    tactics_fmt = " -> ".join(format_tactics(c["tactics"]))
    mitre_fmt = ", ".join(format_mitre(c["mitre"])) or "Không có"
    sources_fmt = ", ".join(format_sources(c["sources"]))
    eids_fmt = ", ".join(format_eid(e) for e in c["event_ids"])

    val = c.get("validation")
    val_status = (
        f"{val['verdict']} ({val.get('note', '')} - lúc {val.get('validated_at', '')})"
        if val else "PENDING_REVIEW (Chưa kiểm chứng)"
    )

    lines = [
        "=" * 88,
        f"  BÁO CÁO ĐIỀU TRA HỒ SƠ SỰ KIỆN: {c['case_id']}",
        "=" * 88,
        f"  Mức độ ưu tiên : {c['priority_tier']} (Tổng điểm ưu tiên: {c['priority_score']})",
        f"  Trạng thái     : {val_status}",
        f"  Thời điểm lập  : {now_str}",
        f"  Độ tin cậy log : {telemetry_conf.get('level', 'N/A')} ({telemetry_conf.get('score', 0)}/100)",
        "",
        "1. THÔNG TIN CHÍNH CỦA HỒ SƠ",
        "-" * 88,
        f"  • Máy tính (Host) : {c['agent']}",
        f"  • Tài khoản (User): {c['user']}",
        f"  • Khung thời gian : {c['start_time']}  -->  {c['end_time']} (kéo dài {c['duration_sec']} giây)",
        f"  • Tổng số bước    : {c['event_count']} sự kiện liên tiếp | Loại log: {eids_fmt}",
        f"  • Chuỗi chiến thuật: {tactics_fmt}",
        f"  • Mã kỹ thuật MITRE: {mitre_fmt}",
        f"  • Nguồn phát hiện : {sources_fmt}",
        "",
        "2. PHÂN TÍCH & SUY LUẬN NGỮ CẢNH CHUỖI HOẠT ĐỘNG",
        "-" * 88,
        f"  • Đánh giá kịch bản : {reasoning['stage_assessment']}",
        f"  • Nhịp độ thực thi  : {reasoning['tempo_analysis']}",
    ]
    for cp in reasoning["causal_points"]:
        lines.append(f"  • Suy luận liên kết : {cp}")
    for cv in reasoning["caveats"]:
        lines.append(f"  • Lưu ý kiểm chứng  : {cv}")

    lines.extend([
        "",
        "  Phân rã điểm ưu tiên (Kỹ thuật 4):",
    ])
    for b in c["breakdown"]:
        lines.append(f"    - {b}")

    lines.extend([
        "",
        "3. NHẬT KÝ CHI TIẾT TỪNG SỰ KIỆN ĐƯỢC ĐƯA VÀO HỒ SƠ (THEO TRỤC THỜI GIAN)",
        "-" * 88,
    ])
    for st in c["timeline"]:
        eid_txt = format_eid(st["event_id"])
        src_txt = ", ".join(format_sources(st["sources"]))
        mt_txt = ", ".join(format_mitre(st.get("mitre", [])))
        reasons_txt = "; ".join(st.get("reasons", []))
        meaning = interpret_step_action(st)

        lines.append(f"  [Bước {st['step']}] Thời gian: {st['timestamp']}  |  {eid_txt}")
        lines.append(f"    • Đối tượng thực thi : {st['label']}")
        lines.append(f"    • Diễn giải hành động: {meaning}")
        lines.append(f"    • Nội dung gốc (Raw) : {st['detail']}")
        lines.append(f"    • Lý do đưa vào hồ sơ: {reasons_txt or 'Nằm trong chuỗi tương quan định danh'}")
        lines.append(f"    • Nguồn / MITRE      : {src_txt}" + (f" | {mt_txt}" if mt_txt else ""))
        if st.get("doc_id"):
            lines.append(f"    • Mã truy vết Wazuh  : {st['doc_id']}")
        lines.append("")

    lines.extend([
        "4. ĐỀ XUẤT XÁC MINH & CẬP NHẬT TRẠNG THÁI (KỸ THUẬT 5)",
        "-" * 88,
    ])
    for idx_rec, rec in enumerate(reasoning["recommendations"], start=1):
        lines.append(f"  {idx_rec}. {rec}")
    lines.extend([
        "",
        "  Lệnh ghi nhận kết quả kiểm chứng:",
        f"    • Quản trị / test hợp lệ : python3 validate_case.py {c['case_id']} BENIGN_ADMIN --note \"Ly do\"",
        f"    • Cảnh báo sai (FP)      : python3 validate_case.py {c['case_id']} FALSE_POSITIVE --note \"Ly do\"",
        f"    • Tấn công thật (TP)     : python3 validate_case.py {c['case_id']} TRUE_POSITIVE --note \"Ly do\"",
        "=" * 88,
    ])
    return "\n".join(lines) + "\n"


def _save_individual_case_files(cases, now_str, query_meta, telemetry_conf):
    os.makedirs(CASES_DIR, exist_ok=True)
    saved_files = []
    index_entries = []

    for c in cases:
        reasoning = build_contextual_reasoning(c, telemetry_conf)
        c["reasoning"] = reasoning

        # Gắn thêm trường diễn giải hành động cho từng bước trong timeline
        enriched_timeline = []
        for st in c["timeline"]:
            st_copy = dict(st)
            st_copy["action_meaning"] = interpret_step_action(st)
            enriched_timeline.append(st_copy)

        base_name = f"{c['case_id']}_{_safe_filename(c['agent'])}_{_safe_filename(c['user'])}"
        json_path = os.path.join(CASES_DIR, base_name + ".json")
        txt_path = os.path.join(CASES_DIR, base_name + ".txt")
        c["case_file"] = json_path
        c["report_file"] = txt_path

        dossier = {
            "case_id": c["case_id"],
            "generated_at": now_str,
            "priority": {
                "tier": c["priority_tier"],
                "score": c["priority_score"],
                "telemetry_confidence": telemetry_conf,
                "score_breakdown": c["breakdown"],
                "has_high_risk_k1": c.get("has_high_risk_k1"),
                "k1_risk_note": c.get("k1_risk_note", ""),
            },
            "subject": {
                "agent": c["agent"],
                "user": c["user"],
                "start_time": c["start_time"],
                "end_time": c["end_time"],
                "duration_sec": c["duration_sec"],
            },
            "contextual_reasoning": reasoning,
            "summary": {
                "narrative": c["narrative"],
                "event_count": c["event_count"],
                "event_ids": [format_eid(e) for e in c["event_ids"]],
                "detection_sources": format_sources(c["sources"]),
                "tactics": format_tactics(c["tactics"]),
                "mitre_techniques": format_mitre(c["mitre"]),
                "correlation_evidence": c["link_evidence"],
            },
            "validation": c.get("validation") or {"verdict": "PENDING_REVIEW", "note": ""},
            "query_context": query_meta,
            "continuous_timeline": enriched_timeline,
        }

        write_json(json_path, dossier)

        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(_build_readable_report(c, now_str, telemetry_conf, reasoning))

        saved_files.append(txt_path)
        index_entries.append({
            "case_id": c["case_id"],
            "report_txt": txt_path,
            "data_json": json_path,
            "priority_tier": c["priority_tier"],
            "priority_score": c["priority_score"],
            "agent": c["agent"],
            "user": c["user"],
            "start_time": c["start_time"],
            "end_time": c["end_time"],
            "event_count": c["event_count"],
            "tactics": format_tactics(c["tactics"]),
            "mitre": format_mitre(c["mitre"]),
            "assessment": reasoning["stage_assessment"],
            "validation": (c.get("validation") or {}).get("verdict", "PENDING_REVIEW"),
        })

    write_json(CASES_INDEX_FILE, {"updated_at": now_str, "total_cases": len(index_entries), "cases": index_entries})

    return saved_files


def save_hunt_evidence(result, records):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    now_dt = datetime.now(LOCAL_TZ)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S %z")
    hours_back = result.get("hours_back", 24)
    start_dt = now_dt - timedelta(hours=hours_back)

    query_meta = {
        "index_pattern": "wazuh-alerts-*",
        "filter": "rule.groups: sysmon",
        "window_hours": hours_back,
        "time_from": start_dt.strftime("%Y-%m-%d %H:%M:%S %z"),
        "time_to": now_str,
        "total_records_analyzed": len(records),
    }

    cases = result.get("prioritized_cases", [])
    telemetry_conf = result.get("telemetry_confidence", {})
    saved_case_files = _save_individual_case_files(cases, now_str, query_meta, telemetry_conf)

    benign_samples = [
        _compact_record(r)
        for r in records
        if r["parent_name"] == "wazuh-agent.exe" or r["event_id"] in {"11", "13"}
    ][:5]

    evidence_pack = {
        "run_timestamp": now_str,
        "query_metadata": query_meta,
        "telemetry_breakdown": {
            "by_agent": dict(result.get("agent_counts", {})),
            "by_event_id": dict(Counter(r["event_id"] for r in records)),
            "confidence": telemetry_conf,
        },
        "monitored_agents": collect_agent_telemetry(records),
        "cases_index_file": CASES_INDEX_FILE,
        "saved_case_files": saved_case_files,
        "benign_control_samples": benign_samples,
    }

    write_json(LATEST_EVIDENCE_FILE, evidence_pack)

    audit_entry = {
        "time": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "total_events": len(records),
        "cases_created": len(saved_case_files),
        "top_case": f"{cases[0]['case_id']} ({cases[0]['priority_tier']})" if cases else "NONE",
    }
    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")

    val_count = 0
    if os.path.exists(VALIDATION_FILE):
        try:
            with open(VALIDATION_FILE, "r", encoding="utf-8") as f:
                val_count = len(json.load(f))
        except Exception:
            val_count = 0

    return {
        "evidence_file": LATEST_EVIDENCE_FILE,
        "cases_index_file": CASES_INDEX_FILE,
        "saved_case_files": saved_case_files,
        "audit_file": AUDIT_LOG_FILE,
        "validated_count": val_count,
    }

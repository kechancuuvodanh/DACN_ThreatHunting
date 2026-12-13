import os
from datetime import datetime

from ui.terminal.renderer_k345 import render_k345_sections
from config.settings import BASELINE_FILE, EID_LABELS, LOCAL_TZ
from core.config_manager import format_policy_text
from ui.terminal.theme import BOLD, CYAN, DIM, GREEN, LINE_W, RED, RESET, YELLOW, pad


def _sev_badge(severity):
    if severity == "HIGH":
        return f"{RED}{BOLD}{pad('CAO', 4)}{RESET}"
    if severity == "MEDIUM":
        return f"{YELLOW}{BOLD}{pad('TB', 4)}{RESET}"
    return f"{CYAN}{pad('THẤP', 4)}{RESET}"


def _count_beh_deviations(result):
    return (
        len(result.get("unknown_agents", {}))
        + len(result.get("novel_process_findings", []))
        + len(result.get("off_hour_users", []))
        + len(result.get("volume_spikes", []))
        + len(result.get("novel_sys_writers", []))
        + len(result.get("novel_net", []))
    )


def _count_beh_high(result):
    groups = (
        result.get("novel_process_findings", []),
        result.get("off_hour_users", []),
        result.get("volume_spikes", []),
        result.get("novel_sys_writers", []),
    )
    return sum(1 for g in groups for item in g if item.get("severity") == "HIGH")


def summarize_cycle(cycle, result):
    h1_list = result.get("h1_findings", [])
    h2_list = result.get("h2_findings", [])
    h3_list = result.get("h3_findings", [])

    h1_high = sum(1 for x in h1_list if x["severity"] == "HIGH")
    h2_high = sum(1 for x in h2_list if x["severity"] == "HIGH")
    h3_high = sum(1 for x in h3_list if x["severity"] == "HIGH")
    beh_high = _count_beh_high(result)
    dev_cnt = _count_beh_deviations(result)

    if result["fetch_err"] or result["base_err"]:
        status_label, color = "✖ LỖI", RED
        note = result["fetch_err"] or result["base_err"]
    elif h1_high or h2_high or h3_high or beh_high:
        status_label, color = "! NGUY CƠ CAO", RED
        note = f"CAO: K1({h1_high + h2_high + h3_high}) K2({beh_high})"
    elif h1_list or h2_list or h3_list or dev_cnt:
        status_label, color = "▲ CẦN XEM", YELLOW
        parts = []
        if h1_list:
            parts.append(f"H1:{len(h1_list)}")
        if h2_list:
            parts.append(f"H2:{len(h2_list)}")
        if h3_list:
            parts.append(f"H3:{len(h3_list)}")
        if dev_cnt:
            parts.append(f"K2:{dev_cnt}")
        note = ", ".join(parts)
    else:
        status_label, color = "● BÌNH THƯỜNG", GREEN
        note = "Ổn định"

    return {
        "cycle": cycle,
        "time": datetime.now(LOCAL_TZ).strftime("%H:%M:%S"),
        "status": status_label,
        "color": color,
        "total_events": result["total_events"],
        "h1_cnt": len(h1_list),
        "h3_cnt": len(h3_list),
        "dev_cnt": dev_cnt,
        "note": note,
    }


def build_cycle_block(result, cycle, interval):
    lines = []
    d_cfg = result["display_cfg"]
    max_rows = d_cfg.get("max_rows", 6)
    now_str = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")
    policy_text = format_policy_text(result["policy"])

    h1_findings = result.get("h1_findings", [])
    h1_sca = result.get("h1_sca", [])
    h2_findings = result.get("h2_findings", [])
    h2_benign = result.get("h2_benign_count", 0)
    h2_total_eid3 = result.get("h2_total_eid3", 0)
    h3_findings = result.get("h3_findings", [])
    h3_benign = result.get("h3_benign_count", 0)
    h3_total = result.get("h3_total_events", 0)

    beh_dev_cnt = _count_beh_deviations(result)
    beh_high_cnt = _count_beh_high(result)

    has_high = (
        any(x["severity"] == "HIGH" for x in h1_findings)
        or any(x["severity"] == "HIGH" for x in h2_findings)
        or any(x["severity"] == "HIGH" for x in h3_findings)
        or beh_high_cnt > 0
    )
    has_attention = bool(h1_findings or h2_findings or h3_findings or beh_dev_cnt)

    if result["fetch_err"] or result["base_err"]:
        status_badge = f"{RED}{BOLD}[ ✖ LỖI HỆ THỐNG ]{RESET}"
    elif has_high:
        status_badge = f"{RED}{BOLD}[ ! PHÁT HIỆN NGUY CƠ CAO - CẦN ĐIỀU TRA ]{RESET}"
    elif has_attention:
        status_badge = f"{YELLOW}{BOLD}[ ▲ CẦN XEM XÉT - CÓ TÍN HIỆU / ĐỘ LỆCH ]{RESET}"
    else:
        status_badge = f"{GREEN}{BOLD}[ ● BÌNH THƯỜNG - KHÔNG CÓ BẤT THƯỜNG ]{RESET}"

    lines.append("=" * LINE_W)
    lines.append(f"  {BOLD}THREAT HUNTING MONITOR (V3){RESET}        Trạng thái: {status_badge}")
    lines.append(f"  Cập nhật: {now_str} | Chu kỳ: #{cycle} | Phạm vi quét: {result['hours_back']} giờ qua | PID: {os.getpid()}")
    lines.append("-" * LINE_W)

    if result["fetch_err"]:
        lines.append(f"  • Kết nối Wazuh Indexer : {RED}[LỖI] {result['fetch_err']}{RESET}")
    else:
        agents_str = ", ".join(f"{k} ({v} log)" for k, v in result["agent_counts"].items()) or "Chưa có log"
        lines.append(
            f"  • Kết nối Wazuh Indexer : {GREEN}[OK] Đã kết nối{RESET} | "
            f"Tổng log Sysmon: {BOLD}{result['total_events']}{RESET} | Máy gửi: {agents_str}"
        )

    if result["base_err"]:
        lines.append(f"  • Hồ sơ nền (Baseline)  : {RED}[LỖI] {result['base_err']}{RESET}")
    else:
        mat_map = result.get("baseline_maturity", {})
        agent_tags = []
        for ag in result["profile"].get("agents", {}).keys():
            info = mat_map.get(ag, {})
            hrs = info.get("hours", 0)
            tag = f"{ag} ({hrs}h)" if hrs else ag
            if info.get("status") != "MATURE":
                tag += " [non]"
            agent_tags.append(tag)
        base_ver = f"v{result['profile'].get('schema_version', 1)}"
        lines.append(
            f"  • Hồ sơ nền (Baseline)  : {GREEN}[OK {base_ver}]{RESET} "
            f"({result['profile'].get('generated_at')}) | Máy: {', '.join(agent_tags) or 'Trống'}"
        )
    lines.append(f"  • Quy định giờ làm việc : {CYAN}{policy_text} (UTC+7){RESET}")
    lines.append("=" * LINE_W)

    if result["fetch_err"]:
        lines.append(f"\n  {YELLOW}[*] Hệ thống đang tự động thử kết nối lại sau {interval} giây...{RESET}")
        lines.extend(render_k345_sections(result, max_rows=max_rows))
        return "\n".join(lines)

    # =====================================================================
    # KỸ THUẬT 1: HYPOTHESIS-DRIVEN
    # =====================================================================
    if any(d_cfg.get(k, True) for k in ("show_h1", "show_h2", "show_h3")):
        lines.append(f"\n{CYAN}{BOLD}[KỸ THUẬT 1] SĂN TÌM DỰA TRÊN GIẢ THUYẾT (HYPOTHESIS-DRIVEN){RESET}")
        lines.append("-" * LINE_W)

    if d_cfg.get("show_h1", True):
        lines.append(f"{BOLD}▸ H1 - Lạm dụng công cụ hệ thống, Cha-Con phi lý & Tham số nguy hiểm (Sysmon ID 1){RESET}")
        lines.append(f"  {DIM}Xếp hạng theo điểm rủi ro (CAO/TB/THẤP), luôn trích dòng lệnh nguy hiểm nhất trong nhóm.{RESET}\n")

        if not h1_findings:
            lines.append(f"  {GREEN}[✓] Không phát hiện hành vi thực thi đáng ngờ ngoài tiến trình giám sát.{RESET}")
        else:
            lines.append(
                f"  {BOLD}{pad('MỨC', 4)} | {pad('MÁY TRẠM', 13)} | {pad('TÀI KHOẢN', 19)} | "
                f"{pad('TIẾN TRÌNH (CHA -> CON)', 31)} | {'LẦN'}{RESET}"
            )
            lines.append(f"  {'-'*4}-+-{'-'*13}-+-{'-'*19}-+-{'-'*31}-+-{'-'*5}")
            for item in h1_findings[:max_rows]:
                pair_str = f"{item['parent']} -> {item['image']}"
                rec = item["top_record"]
                t_str = rec["dt"].strftime("%H:%M:%S") if rec["dt"] else "N/A"
                cmd = (rec["command_line"] or "(không có tham số)").replace("\n", " ")
                mitre_str = ",".join(item["mitre"])
                reason_str = "; ".join(item["reasons"][:2])
                lines.append(
                    f"  {_sev_badge(item['severity'])} | "
                    f"{YELLOW}{pad(item['agent'], 13)}{RESET} | "
                    f"{pad(item['user'], 19)} | "
                    f"{BOLD}{pad(pair_str, 31)}{RESET} | "
                    f"{item['count']}"
                )
                lines.append(f"    {DIM}├─ Lý do [{mitre_str} | Điểm {item['risk_score']}]: {pad(reason_str, 58)}{RESET}")
                lines.append(f"    {DIM}└─ Lệnh rủi ro cao nhất ({t_str}): {pad(cmd, 58)}{RESET}")
            if len(h1_findings) > max_rows:
                lines.append(f"  {DIM}(... và {len(h1_findings) - max_rows} nhóm mức rủi ro thấp hơn){RESET}")

        if h1_sca and d_cfg.get("show_sca_summary", True):
            sca_total = sum(x["count"] for x in h1_sca)
            sca_summary = ", ".join(f"{x['parent']}->{x['image']} ({x['count']}x)" for x in h1_sca[:3])
            lines.append(f"\n  {DIM}[i] Nhiễu hợp lệ từ Wazuh-SCA ({len(h1_sca)} nhóm, {sca_total} lượt): {sca_summary}{RESET}")

        h1_high = sum(1 for x in h1_findings if x["severity"] == "HIGH")
        if h1_high:
            lines.append(f"  {RED}=> Kết luận H1: Có {h1_high} nhóm NGUY CƠ CAO (tổng {len(h1_findings)} nhóm) cần điều tra ngay!{RESET}")
        elif h1_findings:
            lines.append(f"  {YELLOW}=> Kết luận H1: Ghi nhận {len(h1_findings)} nhóm mức TB/THẤP cần đối chiếu ngữ cảnh.{RESET}")
        else:
            lines.append(f"  {GREEN}=> Kết luận H1: Chưa có bằng chứng lạm dụng LOLBins -> BÁC BỎ GIẢ THUYẾT H1.{RESET}")

    if d_cfg.get("show_h2", True):
        lines.append(f"\n{BOLD}▸ H2 - Kết nối mạng bất thường, LOLBins ra mạng & Di chuyển ngang (Sysmon ID 3){RESET}")
        lines.append(f"  {DIM}Tự lọc kết nối nền Windows/Loopback; phân tách luồng NỘI BỘ (Lateral Movement) và NGOÀI (C2).{RESET}")

        if h2_total_eid3 == 0:
            lines.append(
                f"  {YELLOW}=> Kết luận H2: [!] THIẾU NGUỒN LOG — Không có bản ghi Sysmon Event ID 3 trong {result['hours_back']}h qua "
                f"(Chưa thể xác nhận/bác bỏ H2).{RESET}"
            )
        elif not h2_findings:
            extra = f" (đã lọc {h2_benign}/{h2_total_eid3} luồng nền hợp lệ)" if h2_benign else ""
            lines.append(f"  {GREEN}=> Kết luận H2: [✓] Không có kết nối đáng ngờ{extra} -> BÁC BỎ GIẢ THUYẾT H2.{RESET}")
        else:
            lines.append("")
            lines.append(
                f"  {BOLD}{pad('MỨC', 4)} | {pad('MÁY TRẠM', 13)} | {pad('TIẾN TRÌNH', 18)} | "
                f"{pad('PHẠM VI', 8)} | {pad('ĐÍCH ĐẾN (IP:PORT)', 23)} | {'LẦN'}{RESET}"
            )
            lines.append(f"  {'-'*4}-+-{'-'*13}-+-{'-'*18}-+-{'-'*8}-+-{'-'*23}-+-{'-'*5}")
            for item in h2_findings[:max_rows]:
                scope_label = "NỘI BỘ" if item["scope"] == "INTERNAL" else ("NGOÀI" if item["scope"] == "EXTERNAL" else "KHÁC")
                dest = f"{item['dst_ip']}:{item['dst_port']}"
                mitre_str = ",".join(item["mitre"])
                reason_str = "; ".join(item["reasons"])
                lines.append(
                    f"  {_sev_badge(item['severity'])} | "
                    f"{YELLOW}{pad(item['agent'], 13)}{RESET} | "
                    f"{BOLD}{pad(item['image'], 18)}{RESET} | "
                    f"{pad(scope_label, 8)} | "
                    f"{pad(dest, 23)} | "
                    f"{item['count']}"
                )
                lines.append(f"    {DIM}└─ Lý do [{mitre_str} | Điểm {item['risk_score']}]: {pad(reason_str, 60)}{RESET}")
            if h2_benign:
                lines.append(f"\n  {DIM}[i] Đã tự động lọc {h2_benign}/{h2_total_eid3} kết nối nền hợp lệ.{RESET}")
            h2_high = sum(1 for x in h2_findings if x["severity"] == "HIGH")
            if h2_high:
                lines.append(f"  {RED}=> Kết luận H2: Có {h2_high} luồng mạng NGUY CƠ CAO (tổng {len(h2_findings)} luồng) cần xác minh ngay!{RESET}")
            else:
                lines.append(f"  {YELLOW}=> Kết luận H2: Phát hiện {len(h2_findings)} luồng mạng mức TB/THẤP cần kiểm tra.{RESET}")

    if d_cfg.get("show_h3", True):
        lines.append(f"\n{BOLD}▸ H3 - Duy trì quyền truy cập (Persistence) & Thả tệp/Sửa Registry nhạy cảm (Sysmon ID 11 & 13){RESET}")
        lines.append(f"  {DIM}Săn tìm khóa tự khởi động (Run/Services/Winlogon/Defender), thư mục Startup, Tasks và script thả vào vùng tạm.{RESET}")

        if h3_total == 0:
            lines.append(
                f"  {YELLOW}=> Kết luận H3: [!] THIẾU NGUỒN LOG — Không có bản ghi Sysmon Event ID 11/13 trong {result['hours_back']}h qua.{RESET}"
            )
        elif not h3_findings:
            lines.append(
                f"  {GREEN}=> Kết luận H3: [✓] Đã quét {h3_total} log ID 11/13 (lọc {h3_benign} sự kiện nền) -> BÁC BỎ GIẢ THUYẾT H3.{RESET}"
            )
        else:
            lines.append("")
            lines.append(
                f"  {BOLD}{pad('MỨC', 4)} | {pad('MÁY TRẠM', 15)} | {pad('NGUỒN', 10)} | "
                f"{pad('TIẾN TRÌNH TÁC ĐỘNG', 26)} | {'SỐ LẦN'}{RESET}"
            )
            lines.append(f"  {'-'*4}-+-{'-'*15}-+-{'-'*10}-+-{'-'*26}-+-{'-'*6}")
            for item in h3_findings[:max_rows]:
                rec = item["top_record"]
                t_str = rec["dt"].strftime("%H:%M:%S") if rec["dt"] else "N/A"
                mitre_str = ",".join(item["mitre"])
                reason_str = "; ".join(item["reasons"][:2])
                lines.append(
                    f"  {_sev_badge(item['severity'])} | "
                    f"{YELLOW}{pad(item['agent'], 15)}{RESET} | "
                    f"{CYAN}{pad(item['source_type'], 10)}{RESET} | "
                    f"{BOLD}{pad(item['image'], 26)}{RESET} | "
                    f"{item['count']}"
                )
                lines.append(f"    {DIM}├─ Lý do [{mitre_str} | Điểm {item['risk_score']}]: {pad(reason_str, 58)}{RESET}")
                lines.append(f"    {DIM}└─ Mục tiêu ({t_str}): {pad(item['top_target'], 68)}{RESET}")
                if item["top_details"]:
                    det = item["top_details"].replace("\n", " ")
                    lines.append(f"       {DIM}Giá trị ghi: {pad(det, 72)}{RESET}")
            if len(h3_findings) > max_rows:
                lines.append(f"  {DIM}(... và {len(h3_findings) - max_rows} nhóm mức rủi ro thấp hơn){RESET}")
            lines.append(f"\n  {DIM}[i] Đã tự động lọc {h3_benign}/{h3_total} sự kiện tạo tệp/Registry thông thường ngoài vùng Persistence.{RESET}")

            h3_high = sum(1 for x in h3_findings if x["severity"] == "HIGH")
            if h3_high:
                lines.append(f"  {RED}=> Kết luận H3: Có {h3_high} nhóm NGUY CƠ CAO (tổng {len(h3_findings)} nhóm) cần kiểm tra Persistence ngay!{RESET}")
            else:
                lines.append(f"  {YELLOW}=> Kết luận H3: Ghi nhận {len(h3_findings)} nhóm mức TB/THẤP cần đối chiếu.{RESET}")

    # =====================================================================
    # KỸ THUẬT 2: BEHAVIORAL ANALYSIS & BASELINE DEVIATION (NÂNG CẤP V2)
    # =====================================================================
    if d_cfg.get("show_tech2", True):
        lines.append(f"\n{CYAN}{BOLD}[KỸ THUẬT 2] PHÂN TÍCH HÀNH VI & ĐỘ LỆCH ĐƯỜNG CƠ SỞ (BASELINE DEVIATION){RESET}")
        lines.append("-" * LINE_W)
        lines.append(f"  {DIM}Chấm điểm độ lệch theo ngữ cảnh (CAO/TB/THẤP), tách tài khoản người dùng với SYSTEM và tách Z-score theo Event ID.{RESET}\n")

        if result.get("baseline_outdated"):
            lines.append(
                f"  {YELLOW}[!] CẦN NÂNG CẤP BASELINE: File {BASELINE_FILE} đang ở bản cũ (v1).{RESET}\n"
                f"      {DIM}→ Chạy ở Terminal 2: python3 main.py --build-baseline --exclude-hours 0{RESET}\n"
            )

        if result["base_err"]:
            lines.append(f"  {RED}[✖] Tạm ngưng đối chiếu Baseline (1, 3, 4): {result['base_err']}{RESET}\n")
        else:
            if result["unknown_agents"]:
                for ag, cnt in result["unknown_agents"].items():
                    lines.append(
                        f"  {YELLOW}[!] CẢNH BÁO HỒ SƠ NỀN: Máy [{ag}] có {cnt} log nhưng chưa được học trong Baseline.{RESET}\n"
                        f"      {DIM}→ Chạy ở Terminal 2: python3 main.py --build-baseline --exclude-hours 0{RESET}\n"
                    )

            immature_agents = [
                f"{ag} ({info['hours']}h)"
                for ag, info in result.get("baseline_maturity", {}).items()
                if info.get("status") != "MATURE"
            ]
            if immature_agents and not result.get("baseline_outdated"):
                lines.append(
                    f"  {DIM}[i] Đường cơ sở còn non (<6 giờ dữ liệu mẫu) cho: {', '.join(immature_agents)} — thống kê Z-score chỉ mang tính tham khảo.{RESET}\n"
                )

            # Tiêu chí 1: Tiến trình Cha->Con & Tài khoản->Tiến trình mới lạ
            novel_procs = result.get("novel_process_findings", [])
            lines.append(f"  {BOLD}1. Tiến trình (Cha -> Con) & Tài khoản -> Tiến trình mới lạ{RESET} {DIM}(ID 1 | chấm điểm ngữ cảnh){RESET}")
            if not novel_procs:
                lines.append(f"     {GREEN}[✓] Không phát hiện quan hệ tiến trình / tài khoản mới lạ.{RESET}")
            else:
                lines.append(
                    f"     {BOLD}{pad('MỨC', 4)} | {pad('MÁY TRẠM', 13)} | {pad('TÀI KHOẢN', 18)} | "
                    f"{pad('CẶP TIẾN TRÌNH MỚI', 30)} | LẦN{RESET}"
                )
                for item in novel_procs[:max_rows]:
                    lines.append(
                        f"     {_sev_badge(item['severity'])} | {YELLOW}{pad(item['agent'], 13)}{RESET} | "
                        f"{pad(item['user'], 18)} | {BOLD}{pad(item['pair'], 30)}{RESET} | {item['count']}"
                    )
                    lines.append(f"       {DIM}└─ Lý do [Điểm {item['risk_score']}]: {pad('; '.join(item['reasons'][:3]), 64)}{RESET}")
                if len(novel_procs) > max_rows:
                    lines.append(f"     {DIM}(... và {len(novel_procs) - max_rows} cặp mức thấp hơn){RESET}")

        # Tiêu chí 2: Hoạt động ngoài khung giờ quy định (Tách Người dùng vs SYSTEM)
        off_users = result.get("off_hour_users", [])
        off_sys = result.get("off_hour_system", [])
        lines.append(f"\n  {BOLD}2. Hoạt động ngoài khung giờ quy định{RESET} {DIM}(Quy định: {policy_text}, UTC+7){RESET}")
        if not off_users:
            lines.append(f"     {GREEN}[✓] Không có tài khoản người dùng tương tác nào hoạt động ngoài giờ quy định.{RESET}")
        else:
            for item in off_users[:max_rows]:
                procs_str = ", ".join(f"{p} ({c}x)" for p, c in item["top_procs"])
                lines.append(
                    f"     {_sev_badge(item['severity'])} {YELLOW}[NGƯỜI DÙNG]{RESET} Máy [{item['agent']}] "
                    f"{BOLD}{item['user']}{RESET} lúc {item['time_slot']} ({item['count']} log)"
                )
                lines.append(f"          {DIM}├─ Lý do [Điểm {item['risk_score']}]: {'; '.join(item['reasons'])}{RESET}")
                lines.append(f"          {DIM}└─ Tiến trình nổi bật: {procs_str}{RESET}")

        if off_sys and d_cfg.get("show_system_offhours", True):
            sys_total = sum(x["count"] for x in off_sys)
            sys_agents = sorted({x["agent"] for x in off_sys})
            lines.append(
                f"     {DIM}[i] Dịch vụ nền Windows (SYSTEM/Service) ngoài giờ: {sys_total} log trên {', '.join(sys_agents)} (không tính báo động).{RESET}"
            )

        if not result["base_err"]:
            # Tiêu chí 3: Đột biến khối lượng tách theo từng Event ID
            spikes = result.get("volume_spikes", [])
            lines.append(f"\n  {BOLD}3. Đột biến khối lượng sự kiện/giờ theo từng Event ID{RESET} {DIM}(ngưỡng = max(TB + 2σ, sàn riêng từng ID)){RESET}")
            if not spikes:
                lines.append(f"     {GREEN}[✓] Mật độ sự kiện ổn định trên mọi loại Event ID.{RESET}")
            else:
                for sp in spikes[:max_rows]:
                    eid_name = EID_LABELS.get(sp["eid"], f"ID {sp['eid']}")
                    z_str = f"Z={sp['z']:.2f}" if sp["z"] is not None else "nền cố định"
                    note_imm = " [nền non]" if sp["immature"] else ""
                    lines.append(
                        f"     {_sev_badge(sp['severity'])} Máy [{sp['agent']}] {CYAN}{eid_name}{RESET} lúc {sp['bucket']}: "
                        f"Thực tế {BOLD}{sp['count']}{RESET} | TB ~{sp['mean']:.1f}/h (Ngưỡng >{sp['threshold']:.1f}, {z_str}){note_imm}"
                    )

            # Tiêu chí 4: Hành vi ghi Tệp/Registry mới (ID 11 & 13) & Đích mạng mới (ID 3)
            writers = result.get("novel_sys_writers", [])
            novel_net = result.get("novel_net", [])
            beh_eid3 = result.get("beh_total_eid3", 0)
            lines.append(f"\n  {BOLD}4. Hành vi ghi Tệp/Registry mới lạ (ID 11 & 13) & Đích mạng mới (ID 3){RESET}")

            if result.get("baseline_outdated"):
                lines.append(f"     {DIM}[i] Chưa đối chiếu được ID 11/13 do Baseline v1 chưa học trường này (hãy chạy --build-baseline).{RESET}")
            elif not writers:
                lines.append(f"     {GREEN}[✓] Không phát hiện tiến trình mới lạ ghi tệp (ID 11) hoặc sửa Registry (ID 13).{RESET}")
            else:
                lines.append(
                    f"     {BOLD}{pad('MỨC', 4)} | {pad('MÁY TRẠM', 13)} | {pad('NGUỒN', 10)} | "
                    f"{pad('TIẾN TRÌNH / VÙNG TÁC ĐỘNG', 34)} | LẦN{RESET}"
                )
                for item in writers[:max_rows]:
                    lines.append(
                        f"     {_sev_badge(item['severity'])} | {YELLOW}{pad(item['agent'], 13)}{RESET} | "
                        f"{CYAN}{pad(item['source_type'], 10)}{RESET} | {BOLD}{pad(item['label'], 34)}{RESET} | {item['count']}"
                    )
                    lines.append(f"       {DIM}└─ Lý do [Điểm {item['risk_score']}]: {pad('; '.join(item['reasons'][:2]), 62)}{RESET}")
                if len(writers) > max_rows:
                    lines.append(f"     {DIM}(... và {len(writers) - max_rows} hành vi ghi tệp/Registry mới mức thấp hơn){RESET}")

            if beh_eid3 == 0:
                lines.append(
                    f"     {YELLOW}[!] Mạng (ID 3): THIẾU NGUỒN LOG — 0 bản ghi Event ID 3 trong {result['hours_back']}h qua (chưa thể kiểm tra đích mạng mới).{RESET}"
                )
            elif not novel_net:
                lines.append(f"     {GREEN}[✓] Mạng (ID 3): Không phát hiện đích kết nối mạng mới lạ.{RESET}")
            else:
                for item in novel_net[:max_rows]:
                    lines.append(f"     {_sev_badge(item['severity'])} Mạng [{item['agent']}] {item['flow']} ({item['count']} lần)")

    return "\n".join(lines)


def build_footer(history, cycle, interval):
    lines = []
    lines.append(f"\n{CYAN}{BOLD}[NHẬT KÝ {history.maxlen} CHU KỲ GẦN NHẤT]{RESET} {DIM}(Tự động dọn bộ nhớ cuộn để tránh lag){RESET}")
    lines.append("-" * LINE_W)
    lines.append(
        f"  {BOLD}{pad('CHU KỲ', 7)} | {pad('GIỜ QUÉT', 9)} | {pad('TRẠNG THÁI', 14)} | "
        f"{pad('TỔNG LOG', 8)} | {pad('H1', 4)} | {pad('H3', 4)} | {pad('K2', 4)} | CHI TIẾT{RESET}"
    )
    for item in history:
        marker = f" {CYAN}◀{RESET}" if item["cycle"] == cycle else ""
        lines.append(
            f"  {pad('#' + str(item['cycle']), 7)} | "
            f"{pad(item['time'], 9)} | "
            f"{item['color']}{pad(item['status'], 14)}{RESET} | "
            f"{pad(item['total_events'], 8)} | "
            f"{pad(item['h1_cnt'], 4)} | "
            f"{pad(item.get('h3_cnt', 0), 4)} | "
            f"{pad(item['dev_cnt'], 4)} | "
            f"{pad(item['note'], 21)}{marker}"
        )
    lines.append("=" * LINE_W)
    lines.append(
        f"  {GREEN}● Xanh{RESET}: Ổn định  |  {YELLOW}▲ Vàng{RESET}: TB/Thấp cần xem  |  {RED}! Đỏ{RESET}: Nguy cơ cao / Lỗi hệ thống"
    )
    lines.append(f"  {DIM}Tự làm mới mỗi {interval}s | [Ctrl+C] Dừng | Cấu hình động: data/runtime_config.json | Reload: ./reload.sh{RESET}")
    return "\n".join(lines)

from core.rbac import classify_account_role
from engines.evidence import (
    build_contextual_reasoning,
    format_eid,
    format_mitre,
    format_tactics,
    interpret_step_action,
)
from ui.terminal.theme import BOLD, CYAN, DIM, GREEN, LINE_W, RED, RESET, YELLOW, pad


def _tier_badge(tier):
    if tier.startswith("P1"):
        return f"{RED}{BOLD}[P1-KHẨN CẤP]{RESET}"
    if tier.startswith("P2"):
        return f"{RED}[P2-CAO]{RESET}"
    if tier.startswith("P3"):
        return f"{YELLOW}[P3-TRUNG BÌNH]{RESET}"
    return f"{CYAN}[P4-THẤP]{RESET}"


def render_k345_sections(result, max_rows=3):
    lines = []
    cases = result.get("prioritized_cases", [])
    conf = result.get("telemetry_confidence", {})
    admin_audit = result.get("h1_admin_audit", [])

    # Hiển thị gọn các thao tác quản trị hợp lệ của ADMIN đã được tách khỏi cảnh báo
    if admin_audit:
        total_admin_evts = sum(x["count"] for x in admin_audit)
        sample_txt = ", ".join(f"{x['user']}:{x['image']}({x['count']}x)" for x in admin_audit[:4])
        lines.append(
            f"\n  {GREEN}[✓] Ranh giới quyền hạn (ADMIN AUDIT):{RESET} Đã tách riêng {BOLD}{total_admin_evts}{RESET} "
            f"thao tác quản trị hợp lệ trong phạm vi Admin {DIM}[{sample_txt}]{RESET}"
        )

    lines.append(f"\n{CYAN}{BOLD}[KỸ THUẬT 3 & 4] BÁO CÁO HỒ SƠ CHUỖI HOẠT ĐỘNG & SUY LUẬN NGỮ CẢNH{RESET}")
    lines.append("-" * LINE_W)
    lines.append(
        f"  {DIM}Tổng hợp tín hiệu K1+K2 thành báo cáo điều tra theo từng (Máy, Tài khoản). "
        f"Độ tin cậy log: {BOLD}{conf.get('level', 'N/A')} ({conf.get('score', 0)}/100){RESET}"
    )

    if not cases:
        unlinked = result.get("unlinked_suspicious_count", 0)
        lines.append(
            f"\n  {GREEN}[✓] Chưa ghi nhận chuỗi hoạt động liên tục đủ mức lập hồ sơ{RESET} "
            f"{DIM}(sự kiện đơn lẻ: {unlinked}).{RESET}"
        )
    else:
        for idx, c in enumerate(cases[:max_rows], start=1):
            reasoning = c.get("reasoning") or build_contextual_reasoning(c, conf)
            tactics_fmt = " -> ".join(format_tactics(c["tactics"]))
            mitre_fmt = ", ".join(format_mitre(c["mitre"][:3]))
            if len(c["mitre"]) > 3:
                mitre_fmt += f" (+{len(c['mitre']) - 3} mã)"

            role_code = c.get("user_role") or classify_account_role(c["user"])
            val_tag = ""
            if c.get("validation"):
                val_tag = f"  {GREEN}[ĐÃ XÁC NHẬN: {c['validation']['verdict']}]{RESET}"

            lines.append("")
            lines.append(
                f"  {BOLD}HỒ SƠ #{idx}: {c['case_id']}{RESET}  {_tier_badge(c['priority_tier'])}  "
                f"(Điểm: {BOLD}{c['priority_score']}{RESET}){val_tag}"
            )
            lines.append(
                f"    • Thông tin chính : Máy {YELLOW}{BOLD}{c['agent']}{RESET} | "
                f"User {BOLD}{c['user']}{RESET} [{role_code}] | "
                f"{c['start_time']} -> {c['end_time'].split(' ')[-1]} ({c['duration_sec']}s, {c['event_count']} bước)"
            )
            lines.append(f"    • Chuỗi & MITRE   : {CYAN}{tactics_fmt}{RESET} | {DIM}{mitre_fmt}{RESET}")
            lines.append(f"    • Suy luận ngữ cảnh: {reasoning['stage_assessment']}")
            lines.append(f"    • Nhịp độ hành vi : {DIM}{reasoning['tempo_analysis']}{RESET}")
            lines.append(f"    • Diễn biến chính :")

            for st in c["timeline"][:4]:
                eid_fmt = format_eid(st["event_id"])
                meaning = interpret_step_action(st)
                lines.append(
                    f"        {BOLD}{st['step']}. [{st['time']}] [{eid_fmt}]{RESET} {st['label']}"
                )
                lines.append(f"           {DIM}↳ Ý nghĩa : {meaning}{RESET}")
                lines.append(f"           {DIM}↳ Nội dung: {pad(st['detail'], 68)}{RESET}")

            if len(c["timeline"]) > 4:
                lines.append(f"        {DIM}(... còn {len(c['timeline']) - 4} bước chi tiết khác trong báo cáo đầy đủ){RESET}")

            report_path = c.get("report_file") or c.get("case_file")
            if report_path:
                lines.append(f"    • Báo cáo đầy đủ  : {GREEN}cat {report_path}{RESET}")

        if len(cases) > max_rows:
            lines.append(f"\n  {DIM}(... và {len(cases) - max_rows} hồ sơ ưu tiên thấp hơn trong data/cases/){RESET}")

    saved_files = result.get("saved_case_files", [])
    val_cnt = result.get("validated_count", 0)
    lines.append(f"\n{CYAN}{BOLD}[KỸ THUẬT 5] KHO BÁO CÁO HỒ SƠ & KIỂM CHỨNG{RESET}")
    lines.append("-" * LINE_W)
    lines.append(f"  • Tổng số báo cáo đã xuất : {BOLD}{len(saved_files)}{RESET} hồ sơ trong {GREEN}data/cases/{RESET} (.txt chi tiết & .json)")
    lines.append(
        f"  • Hồ sơ đã kiểm chứng     : {BOLD}{val_cnt}{RESET} "
        f"{DIM}(Xem hướng dẫn xác minh & lệnh validate ở mục 4 cuối mỗi file .txt){RESET}"
    )

    return lines

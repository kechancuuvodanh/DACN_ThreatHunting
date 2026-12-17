import glob
import json
import os
import re

from config.settings import EVIDENCE_DIR
from engines.ai_analyst import _call_llm, _get_ai_config, _parse_json_response, load_case_anywhere


def _read_json_safe(path, default=None):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _read_case_text_report(case_id):
    """Tìm thêm file báo cáo .txt của hồ sơ (nếu có) để TeaTea đọc chi tiết sự kiện/command."""
    if not case_id:
        return ""
    patterns = [
        os.path.join(EVIDENCE_DIR, "**", f"*{case_id}*.txt"),
        os.path.join(EVIDENCE_DIR, f"*{case_id}*.txt"),
    ]
    for pat in patterns:
        for fpath in glob.glob(pat, recursive=True):
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()[:3500]
            except Exception:
                pass
    return ""


def _gather_relevant_context(message, active_case_id="", ui_context=None):
    """Tự động gom dữ liệu hệ thống dựa trên câu hỏi + mục tiêu người dùng đang xem/bấm trên Web."""
    msg = str(message or "")
    msg_low = msg.lower()
    ui_ctx = ui_context if isinstance(ui_context, dict) else {}
    sources = []
    ctx = {}

    ui_case = str(ui_ctx.get("case_id") or "").strip()
    ui_host = str(ui_ctx.get("host") or "").strip()
    ui_user = str(ui_ctx.get("user") or "").strip()
    ui_label = str(ui_ctx.get("label") or "").strip()
    ui_clicked = str(ui_ctx.get("clicked_text") or "").strip()
    ui_screen = str(ui_ctx.get("screen_excerpt") or "").strip()

    # 1. Ghi nhận đúng mục tiêu người dùng đang xem / vừa bấm trên giao diện
    if any((ui_case, ui_host, ui_user, ui_label, ui_clicked, ui_screen)):
        ctx["current_ui_target"] = {
            "type": ui_ctx.get("type") or "item",
            "label": ui_label,
            "case_id": ui_case,
            "host": ui_host,
            "user": ui_user,
            "clicked_item_text": ui_clicked[:1200],
            "visible_panel_excerpt": ui_screen[:2200],
        }
        sources.append(f"Mục đang xem: {ui_label or ui_case or ui_host or 'Trên màn hình'}")

    # 2. Xác định các mã CASE liên quan (đang mở, vừa bấm, hoặc nhắc trong câu hỏi)
    mentioned_cases = re.findall(r"CASE-[A-Za-z0-9_-]+", msg + " " + ui_clicked, flags=re.IGNORECASE)
    target_cases = []
    for cid in [active_case_id, ui_case] + [c.upper() for c in mentioned_cases]:
        cid = str(cid or "").strip()
        if cid and cid not in target_cases:
            target_cases.append(cid)

    case_details = {}
    for cid in target_cases[:3]:
        cobj = load_case_anywhere(cid)
        if cobj:
            compact = dict(cobj)
            for k in ("events", "timeline", "matched_events", "evidence"):
                if isinstance(compact.get(k), list) and len(compact[k]) > 15:
                    compact[k] = compact[k][:15]
            txt_rep = _read_case_text_report(cid)
            if txt_rep:
                compact["report_txt_excerpt"] = txt_rep
            if not ui_host and compact.get("agent"):
                ui_host = str(compact.get("agent"))
            if not ui_user and compact.get("user"):
                ui_user = str(compact.get("user"))
            case_details[cid] = compact
            sources.append(f"Hồ sơ {cid}")
    if case_details:
        ctx["focused_cases"] = case_details

    # 3. Danh sách toàn bộ hồ sơ + lọc riêng các hồ sơ liên quan tới máy/user mục tiêu
    all_cases = []
    for fname in ("cases_index.json", "latest_hunt_evidence.json"):
        data = _read_json_safe(os.path.join(EVIDENCE_DIR, fname), {})
        if isinstance(data, dict):
            items = data.get("cases") or data.get("incidents") or []
            if isinstance(items, list) and items:
                all_cases = items
                break

    if all_cases:
        summary_list = []
        related_by_target = []
        for c in all_cases[:30]:
            if not isinstance(c, dict):
                continue
            item = {
                "case_id": c.get("case_id"),
                "agent": c.get("agent"),
                "user": c.get("user"),
                "priority_tier": c.get("priority_tier"),
                "priority_score": c.get("priority_score"),
                "network_zone": c.get("network_zone"),
                "summary": (c.get("summary") or c.get("title") or "")[:140],
                "last_seen": c.get("last_seen") or c.get("timestamp") or "",
            }
            summary_list.append(item)
            if ui_host and str(c.get("agent") or "").lower() == ui_host.lower():
                related_by_target.append(item)
            elif ui_user and ui_user.lower() in str(c.get("user") or "").lower():
                related_by_target.append(item)

        if related_by_target:
            ctx["target_related_cases"] = related_by_target[:12]
            sources.append(f"Hồ sơ liên quan ({ui_host or ui_user})")
        ctx["all_cases_overview"] = summary_list
        sources.append(f"Danh sách {len(summary_list)} hồ sơ")

    # 4. Trạng thái ứng phó SOAR
    resp_state = _read_json_safe(os.path.join(EVIDENCE_DIR, "response_state.json"), {})
    if isinstance(resp_state, dict) and resp_state.get("cases"):
        soar_summary = []
        for cid, rec in list(resp_state["cases"].items())[:25]:
            if not isinstance(rec, dict):
                continue
            soar_summary.append({
                "case_id": cid,
                "agent": rec.get("agent"),
                "user": rec.get("user"),
                "status": rec.get("status"),
                "network_zone": rec.get("network_zone"),
                "updated_at": rec.get("updated_at") or rec.get("restored_at") or "",
            })
        ctx["soar_status"] = soar_summary
        sources.append("Trạng thái SOAR")

    # 5. Lịch sử máy trạm & tài khoản
    if (
        ui_host
        or ui_user
        or target_cases
        or any(w in msg_low for w in ("máy", "host", "user", "tài khoản", "đăng nhập", "ip", "remote", "win10"))
    ):
        host_hist = _read_json_safe(os.path.join(EVIDENCE_DIR, "host_users_history.json"), {})
        if host_hist:
            ctx["host_users_history"] = host_hist
            sources.append("Lịch sử máy & user")

    return ctx, sources


def chat_with_soc_assistant(message, active_case_id="", history=None, ui_context=None):
    msg = str(message or "").strip()
    if not msg:
        return {"ok": False, "error": "Ngài vui lòng nhập tin nhắn ạ."}

    provider, api_key, model = _get_ai_config()
    if not api_key or "DIEN_API_KEY" in api_key or "<API_KEY" in api_key:
        return {"ok": False, "error": f"Chưa cấu hình AI_API_KEY cho {provider} trong config/settings.py"}

    ctx, sources = _gather_relevant_context(msg, active_case_id=active_case_id, ui_context=ui_context)
    recent_history = (history or [])[-8:]
    ui_ctx = ui_context if isinstance(ui_context, dict) else {}
    target_desc = ui_ctx.get("label") or active_case_id or "Toàn hệ thống"

    prompt = (
        "Bạn là Trợ lý TeaTea — một trợ lý AI thông minh, thân thiện và tinh tế tích hợp trên nền tảng Quản trị ThreatHunting & SOAR.\n"
        "Phong cách giao tiếp:\n"
        "- Luôn xưng \"em\" và gọi người dùng là \"ngài\" với thái độ lễ phép, tự nhiên, gần gũi (có thể hài hước nhẹ nhàng khi trò chuyện đời thường).\n"
        "- Trả lời bằng tiếng Việt mượt mà, tự nhiên, súc tích và đi thẳng vào trọng tâm.\n\n"
        "Quy tắc tự nhận diện mục tiêu đang xem & phân loại câu hỏi:\n"
        "1. HỎI VỀ MỤC ĐANG XEM / HỆ THỐNG SOC (kể cả khi ngài hỏi ngắn như 'cái này là gì', 'sự kiện này nguy hiểm không', 'máy này bị sao', 'giải thích phần này', 'nên xử lý thế nào'):\n"
        "   - Tự động đối chiếu với mục `current_ui_target` (nội dung ngài vừa bấm hoặc khung hồ sơ đang mở trên màn hình) và toàn bộ DỮ LIỆU HỆ THỐNG đi kèm.\n"
        "   - Nêu rõ ngài đang xem mục tiêu nào (mã CASE, máy trạm, tài khoản hoặc sự kiện/hành động cụ thể) rồi phân tích, giải thích và đề xuất xử lý dựa trên dữ liệu thật. Nếu thiếu dữ liệu thì nói thật chứ không bịa đặt.\n"
        "   - Đặt \"used_system_data\": true.\n"
        "2. TRÒ CHUYỆN NGOÀI LỀ / KIẾN THỨC CHUNG (chào hỏi, tâm sự, đời sống, lập trình, giải trí...):\n"
        "   - Trò chuyện thoải mái, tự nhiên bằng kiến thức sẵn có. KHÔNG ép buộc nhắc tới CASE hay SOAR nếu ngài không hỏi.\n"
        "   - Đặt \"used_system_data\": false.\n"
        "3. TIN NHẮN GÕ NHẦM / VÔ NGHĨA (ký tự lạ, không đoán được ý):\n"
        "   - Trả lời ngắn gọn, lịch sự, chung chung: \"Dạ, em chưa hiểu rõ ý của ngài ạ. Ngài có thể nói rõ hơn để em hỗ trợ ngài nhé!\"\n"
        "   - Đặt \"used_system_data\": false.\n\n"
        "Bắt buộc trả về DUY NHẤT một đối tượng JSON hợp lệ có đúng 3 khóa:\n"
        '{"reply": "Nội dung trả lời", "referenced_cases": ["CASE-..."], "used_system_data": true}\n\n'
        f"MỤC TIÊU NGÀI ĐANG XEM TRÊN MÀN HÌNH: {target_desc}\n"
        f"LỊCH SỬ HỘI THOẠI GẦN ĐÂY:\n{json.dumps(recent_history, ensure_ascii=False)}\n\n"
        f"DỮ LIỆU HỆ THỐNG & NGỮ CẢNH MÀN HÌNH:\n{json.dumps(ctx, ensure_ascii=False)[:10000]}\n\n"
        f"TIN NHẮN HIỆN TẠI CỦA NGÀI:\n{msg}"
    )

    try:
        raw_text = _call_llm(provider, api_key, model, prompt)
        parsed = _parse_json_response(raw_text)
        reply = parsed.get("reply") or parsed.get("narrative") or raw_text
        used_sys = bool(parsed.get("used_system_data", False))
        return {
            "ok": True,
            "reply": str(reply).strip(),
            "active_case_id": active_case_id or ui_ctx.get("case_id") or "",
            "sources": sources if used_sys else [],
            "referenced_cases": parsed.get("referenced_cases") or [],
            "provider": provider,
            "model": model,
        }
    except Exception as exc:
        return {"ok": False, "error": f"Lỗi trợ lý AI: {exc}"}

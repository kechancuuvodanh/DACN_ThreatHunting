import json
import os
from datetime import datetime

from config.settings import CASES_INDEX_FILE, EVIDENCE_DIR, LOCAL_TZ
from core.storage import write_json
from engines.ai_analyst import (
    DATA_NOT_INSTRUCTIONS,
    EVIDENCE_ONLY,
    _call_llm,
    _get_ai_config,
    clean_log_text,
    compact_event,
    extract_json_object,
    friendly_ai_error,
    is_report_fresh,
    limit_verdict,
    load_case_anywhere,
    pick_key_events,
)

AGENT_REPORTS_FILE = os.path.join(EVIDENCE_DIR, "ai_agent_reports.json")


def _read_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_agent_reports(data):
    write_json(AGENT_REPORTS_FILE, data)


# --- BỘ 4 CÔNG CỤ ĐIỀU TRA NỘI BỘ CHO AI AGENT ---

def tool_get_case_details(case_id):
    case_obj = load_case_anywhere(case_id)
    if not case_obj:
        return {"found": False, "error": f"Không tìm thấy hồ sơ {case_id}"}

    events = case_obj.get("events") or case_obj.get("timeline") or []
    compact = [compact_event(e) for e in pick_key_events(events, 12)]
    return {
        "found": True,
        "case_id": case_obj.get("case_id"),
        "agent": case_obj.get("agent"),
        "agent_ip": case_obj.get("agent_ip"),
        "user": case_obj.get("user"),
        "priority_tier": case_obj.get("priority_tier"),
        "priority_score": case_obj.get("priority_score"),
        "network_zone": case_obj.get("network_zone"),
        "summary": case_obj.get("summary") or case_obj.get("title") or "",
        "reasons": case_obj.get("reasons") or case_obj.get("indicators") or [],
        "danger_signs": case_obj.get("danger_signs") or [],
        "has_danger": case_obj.get("has_danger"),
        "events_count": len(events),
        "events": compact,
    }


def tool_get_host_context(agent):
    ev = _read_json(os.path.join(EVIDENCE_DIR, "latest_hunt_evidence.json"), {})
    hist = _read_json(os.path.join(EVIDENCE_DIR, "host_users_history.json"), {})
    pres = _read_json(os.path.join(EVIDENCE_DIR, "presence_live.json"), {})
    raw = (ev.get("monitored_agents") or {}).get(agent, {})
    return {
        "agent": agent,
        "agent_ip": raw.get("agent_ip", "N/A"),
        "last_seen": raw.get("last_seen", "N/A"),
        "event_count_24h": raw.get("event_count", 0),
        "event_ids_seen": raw.get("event_ids", []),
        "recent_users": raw.get("users", []),
        "user_history_count": len(hist.get(agent) or {}),
        "presence_beacon": pres.get(agent) or {},
    }


def tool_get_related_cases(agent="", user=""):
    idx = _read_json(CASES_INDEX_FILE, {})
    ag_l = (agent or "").strip().lower()
    us_l = clean_log_text(user).strip().lower()
    matches = []
    for c in idx.get("cases") or []:
        c_ag = str(c.get("agent") or "").strip().lower()
        c_us = clean_log_text(c.get("user")).strip().lower()
        if (ag_l and c_ag == ag_l) or (us_l and us_l != "n/a" and c_us == us_l):
            matches.append({
                "case_id": c.get("case_id"),
                "agent": c.get("agent"),
                "user": clean_log_text(c.get("user")),
                "priority_tier": c.get("priority_tier"),
                "summary": c.get("assessment") or c.get("summary") or "",
                "last_seen": c.get("end_time") or c.get("last_seen") or "",
            })
    return {"total_related": len(matches), "cases": matches[:15]}


def tool_get_soar_status(agent=""):
    st = _read_json(os.path.join(EVIDENCE_DIR, "response_state.json"), {})
    ag_l = (agent or "").strip().lower()
    active, restored = [], []
    for rec in (st.get("cases") or {}).values():
        if ag_l and str(rec.get("agent") or "").strip().lower() != ag_l:
            continue
        item = {
            "case_id": rec.get("case_id"),
            "agent": rec.get("agent"),
            "user": rec.get("user"),
            "status": rec.get("status"),
            "mode": rec.get("mode"),
            "triggered_at": rec.get("triggered_at"),
            "restored_at": rec.get("restored_at"),
            "actions": [a.get("title") or a.get("code") for a in (rec.get("actions_executed") or [])],
        }
        if rec.get("status") == "ACTIVE_CONTAINMENT":
            active.append(item)
        else:
            restored.append(item)
    return {"active_locks": active, "restored_history_count": len(restored)}


TOOLS_REGISTRY = {
    "get_case_details": tool_get_case_details,
    "get_host_context": tool_get_host_context,
    "get_related_cases": tool_get_related_cases,
    "get_soar_status": tool_get_soar_status,
}


def _format_observations(observations):
    """Giới hạn độ dài từng kết quả để hồ sơ dài không che mất kết quả của công cụ khác."""
    return "\n".join(
        json.dumps(o, ensure_ascii=False)[: 5000 if i == 0 else 1500] for i, o in enumerate(observations)
    )


def run_soc_agent_investigation(case_id, max_steps=2, force=False):
    case_id = str(case_id or "").strip()
    if not case_id:
        return {"ok": False, "error": "Thiếu case_id"}

    provider, api_key, model = _get_ai_config()
    if not api_key or "DIEN_API_KEY" in api_key:
        return {"ok": False, "error": f"Chưa cấu hình AI_API_KEY cho {provider} trong config/settings.py"}

    # Bước 0: Nạp sẵn hồ sơ mục tiêu để Agent có ngữ cảnh ban đầu
    seed_case = tool_get_case_details(case_id)
    if not seed_case.get("found"):
        return {"ok": False, "error": seed_case.get("error", "Không tìm thấy hồ sơ")}

    reports = _read_json(AGENT_REPORTS_FILE, {})
    if not force and is_report_fresh(reports.get(case_id) or {}, provider, model, seed_case.get("events_count")):
        cached = dict(reports[case_id])
        cached["cached"] = True
        return {"ok": True, "report": cached}

    trace = [
        {
            "step": 0,
            "tool": "get_case_details",
            "args": {"case_id": case_id},
            "summary": f"Đã nạp hồ sơ {case_id} ({seed_case.get('agent')} / {seed_case.get('user')}, {seed_case.get('events_count')} sự kiện).",
        }
    ]
    observations = [{"tool": "get_case_details", "result": seed_case}]

    system_spec = (
        "Bạn là SOC AI Agent tự chủ điều tra sự cố Windows Sysmon & SOAR.\n"
        "Bạn có 4 công cụ có thể gọi:\n"
        "1. get_host_context(agent): kiểm tra thông tin máy trạm, IP, trạng thái presence, các user từng đăng nhập.\n"
        "2. get_related_cases(agent, user): tìm các hồ sơ cảnh báo khác trên cùng máy hoặc cùng user để phát hiện lan truyền.\n"
        "3. get_soar_status(agent): kiểm tra máy/user có đang bị cô lập/khóa không.\n"
        "4. get_case_details(case_id): xem chi tiết 1 hồ sơ liên quan khác.\n\n"
        "Ở mỗi bước, hãy trả về DUY NHẤT 1 đối tượng JSON theo 1 trong 2 mẫu sau:\n"
        "- Nếu cần gọi thêm công cụ điều tra:\n"
        '  {"action": "call_tool", "thought": "Lý do ngắn gọn bằng tiếng Việt", "tools": [{"tool": "get_host_context", "args": {"agent": "..."}}, {"tool": "get_related_cases", "args": {"agent": "...", "user": "..."}}, {"tool": "get_soar_status", "args": {"agent": "..."}}]}\n'
        "- Nếu đã đủ bằng chứng để kết luận (hoặc ở bước cuối):\n"
        '  {"action": "final", "verdict": "TP | BA | FP", "confidence": "Cao | Trung bình | Thấp", '
        '"narrative": "Báo cáo điều tra tổng hợp tiếng Việt rõ ràng", '
        '"mitre_attack": ["Txxxx - Tên kỹ thuật"], '
        '"proposed_soar_action": "KEEP_LOCKED | UNLOCK_SAFE | MONITOR_ONLY", '
        '"proposed_reason": "Lý do đề xuất giữ khóa hoặc mở khóa", '
        '"next_steps": ["Bước kiểm tra thực tế 1", "Bước 2"]}\n'
    )

    final_result = None
    for step in range(1, max_steps + 1):
        force_final = "BẮT BUỘC trả về action='final' ngay ở bước này." if step == max_steps else ""
        prompt = (
            f"{system_spec}\n"
            f"Bước hiện tại: {step}/{max_steps}. {force_final}\n"
            f"{EVIDENCE_ONLY}"
            f"{DATA_NOT_INSTRUCTIONS}"
            f"DỮ LIỆU ĐÃ THU THẬP:\n{_format_observations(observations)}"
        )
        try:
            raw = _call_llm(provider, api_key, model, prompt)
        except Exception as exc:
            return {"ok": False, "error": friendly_ai_error(exc)}

        parsed = extract_json_object(raw)
        if not parsed:
            final_result = {
                "verdict": "BA",
                "confidence": "Trung bình",
                "narrative": raw[:1500],
                "mitre_attack": [],
                "proposed_soar_action": "MONITOR_ONLY",
                "proposed_reason": "AI trả về văn bản tự do, cần quản trị viên xem xét.",
                "next_steps": [],
            }
            break

        if parsed.get("action") == "call_tool" and step < max_steps:
            calls = parsed.get("tools")
            if not isinstance(calls, list) or not calls:
                calls = [{"tool": parsed.get("tool"), "args": parsed.get("args") or {}}]
            for c_item in calls[:4]:
                t_name = str((c_item or {}).get("tool") or "").strip()
                t_args = (c_item or {}).get("args") if isinstance((c_item or {}).get("args"), dict) else {}
                fn = TOOLS_REGISTRY.get(t_name)
                if not fn:
                    obs = {"error": f"Công cụ không hợp lệ: {t_name}"}
                else:
                    try:
                        obs = fn(**t_args)
                    except Exception as exc:
                        obs = {"error": f"Lỗi chạy {t_name}: {exc}"}
                trace.append({
                    "step": step,
                    "thought": parsed.get("thought", ""),
                    "tool": t_name,
                    "args": t_args,
                    "summary": json.dumps(obs, ensure_ascii=False)[:220],
                })
                observations.append({"tool": t_name, "args": t_args, "result": obs})
        else:
            final_result = parsed
            break

    if not final_result:
        final_result = {"verdict": "BA", "narrative": "Agent chưa hoàn tất kết luận."}

    report = {
        "case_id": case_id,
        "agent": seed_case.get("agent"),
        "user": seed_case.get("user"),
        "provider": provider,
        "model": model,
        "events_count": seed_case.get("events_count"),
        "generated_at": datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "steps_count": len(trace),
        "trace": trace,
        "verdict": final_result.get("verdict", "BA"),
        "confidence": final_result.get("confidence", "Trung bình"),
        "narrative": final_result.get("narrative", ""),
        "mitre_attack": final_result.get("mitre_attack") or [],
        "proposed_soar_action": final_result.get("proposed_soar_action", "MONITOR_ONLY"),
        "proposed_reason": final_result.get("proposed_reason", ""),
        "next_steps": final_result.get("next_steps") or [],
        "cached": False,
    }
    limit_verdict(report, seed_case.get("has_danger"))
    reports = _read_json(AGENT_REPORTS_FILE, {})  # Đọc lại vì báo cáo khác có thể vừa được lưu
    reports[case_id] = report
    _save_agent_reports(reports)
    return {"ok": True, "report": report}

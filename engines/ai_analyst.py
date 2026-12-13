import json
import os
import re
from datetime import datetime

import requests

import config.settings as _settings
from config.settings import EVIDENCE_DIR, LOCAL_TZ

AI_REPORTS_FILE = os.path.join(EVIDENCE_DIR, "ai_reports.json")


def _get_ai_config():
    provider = (
        os.environ.get("AI_PROVIDER")
        or getattr(_settings, "AI_PROVIDER", "gemini")
        or "gemini"
    ).strip().lower()

    api_key = (
        os.environ.get("AI_API_KEY")
        or os.environ.get("GEMINI_API_KEY")
        or os.environ.get("GROQ_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or getattr(_settings, "AI_API_KEY", "")
        or ""
    ).strip()

    default_models = {
        "gemini": "gemini-2.5-flash",
        "groq": "llama-3.3-70b-versatile",
        "openai": "gpt-4o-mini",
    }
    model = (
        os.environ.get("AI_MODEL")
        or getattr(_settings, "AI_MODEL", "")
        or default_models.get(provider, "gemini-2.5-flash")
    ).strip()

    return provider, api_key, model


def _load_reports():
    if not os.path.exists(AI_REPORTS_FILE):
        return {}
    try:
        with open(AI_REPORTS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_reports(data):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    with open(AI_REPORTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _build_prompt(case_obj):
    events = (case_obj.get("events") or case_obj.get("timeline") or [])[:20]
    compact_events = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        compact_events.append({
            "time": ev.get("timestamp") or ev.get("time") or "",
            "event_id": ev.get("event_id") or "",
            "user": ev.get("user") or "",
            "parent": ev.get("parent_image") or ev.get("parent_process") or "",
            "process": ev.get("image") or ev.get("process") or "",
            "cmd": (ev.get("command_line") or ev.get("cmd") or "")[:300],
            "target": ev.get("target_filename") or ev.get("dest_ip") or "",
        })

    payload = {
        "case_id": case_obj.get("case_id"),
        "agent": case_obj.get("agent"),
        "agent_ip": case_obj.get("agent_ip"),
        "user": case_obj.get("user"),
        "priority_tier": case_obj.get("priority_tier"),
        "priority_score": case_obj.get("priority_score"),
        "network_zone": case_obj.get("network_zone"),
        "summary": case_obj.get("summary") or case_obj.get("title") or "",
        "reasons": case_obj.get("reasons") or case_obj.get("indicators") or [],
        "events_sample": compact_events,
    }

    return (
        "Bạn là chuyên gia phân tích SOC (Tier 2/3) chuyên về Windows Sysmon và ứng phó sự cố.\n"
        "Hãy phân tích hồ sơ cảnh báo sau và trả về DUY NHẤT một đối tượng JSON hợp lệ (không thêm chữ ngoài JSON) với đúng các khóa:\n"
        "{\n"
        '  "verdict": "TP (Tấn công thật) | BA (Hành vi bất thường cần xác minh) | FP (Cảnh báo giả)",\n'
        '  "confidence": "Cao | Trung bình | Thấp",\n'
        '  "narrative": "Tóm tắt diễn biến sự cố bằng tiếng Việt dễ hiểu theo trình tự thời gian (3-5 câu)",\n'
        '  "mitre_attack": ["Txxxx - Tên kỹ thuật ngắn gọn"],\n'
        '  "key_evidence": ["Bằng chứng kỹ thuật quan trọng 1", "Bằng chứng 2"],\n'
        '  "recommended_actions": ["Hành động đề xuất 1 (nên giữ khóa/mở khóa/kiểm tra gì)", "Hành động 2"]\n'
        "}\n\n"
        f"DỮ LIỆU HỒ SƠ:\n{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )


def _call_llm(provider, api_key, model, prompt):
    if provider == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        resp = requests.post(
            url,
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            },
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]

    base_url = (
        "https://api.groq.com/openai/v1/chat/completions"
        if provider == "groq"
        else "https://api.openai.com/v1/chat/completions"
    )
    resp = requests.post(
        base_url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": "Bạn là chuyên gia SOC. Luôn trả về JSON hợp lệ bằng tiếng Việt."},
                {"role": "user", "content": prompt},
            ],
        },
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]


def _parse_json_response(raw_text):
    txt = (raw_text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", txt, re.S)
    if m:
        txt = m.group(1)
    try:
        return json.loads(txt)
    except Exception:
        return {
            "verdict": "BA (Cần xác minh)",
            "confidence": "Trung bình",
            "narrative": txt[:1500],
            "mitre_attack": [],
            "key_evidence": [],
            "recommended_actions": [],
        }


def analyze_case_with_ai(case_obj, force=False):
    case_id = str((case_obj or {}).get("case_id") or "").strip()
    if not case_id:
        return {"ok": False, "error": "Thiếu mã hồ sơ case_id"}

    reports = _load_reports()
    if not force and case_id in reports:
        cached = dict(reports[case_id])
        cached["cached"] = True
        return {"ok": True, "report": cached}

    provider, api_key, model = _get_ai_config()
    if not api_key or "DIEN_API_KEY" in api_key or "<API_KEY" in api_key:
        return {
            "ok": False,
            "error": f"Chưa cấu hình AI_API_KEY cho {provider} trong config/settings.py",
        }

    try:
        prompt = _build_prompt(case_obj)
        raw_text = _call_llm(provider, api_key, model, prompt)
        parsed = _parse_json_response(raw_text)
        report = {
            "case_id": case_id,
            "provider": provider,
            "model": model,
            "generated_at": datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S"),
            "verdict": parsed.get("verdict", "BA"),
            "confidence": parsed.get("confidence", "Trung bình"),
            "narrative": parsed.get("narrative", ""),
            "mitre_attack": parsed.get("mitre_attack") or [],
            "key_evidence": parsed.get("key_evidence") or [],
            "recommended_actions": parsed.get("recommended_actions") or [],
            "cached": False,
        }
        reports[case_id] = report
        _save_reports(reports)
        return {"ok": True, "report": report}
    except Exception as exc:
        return {"ok": False, "error": f"Lỗi gọi AI ({provider}/{model}): {exc}"}

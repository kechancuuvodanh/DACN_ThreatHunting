import json
import os

from config.settings import (
    ASSET_CRITICALITY,
    DEFAULT_ASSET_CRITICALITY,
    VALIDATION_FILE,
)
from core.rbac import classify_account_role, role_label_vn


def load_validations():
    if not os.path.exists(VALIDATION_FILE):
        return {}
    try:
        with open(VALIDATION_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _asset_context(agent_name):
    return ASSET_CRITICALITY.get(agent_name, DEFAULT_ASSET_CRITICALITY)


def _account_context(user_str):
    role = classify_account_role(user_str)
    pts_map = {"ADMIN": 15, "SYSTEM": 10, "STANDARD_USER": 5, "UNKNOWN": 0}
    return role, role_label_vn(role), pts_map.get(role, 0)


def _priority_tier(score):
    if score >= 90:
        return "P1-KHẨN CẤP"
    if score >= 70:
        return "P2-CAO"
    if score >= 45:
        return "P3-TRUNG BÌNH"
    return "P4-THẤP"


def _evaluate_telemetry_confidence(result, profile):
    notes = []
    score = 100
    if result.get("h2_total_eid3", 0) == 0:
        score -= 30
        notes.append("Thiếu Sysmon Event ID 3 (không thấy luồng mạng/Lateral Movement)")
    if result.get("h3_total_events", 0) == 0:
        score -= 20
        notes.append("Thiếu Sysmon Event ID 11/13 (mù vùng Persistence)")
    if not profile:
        score -= 25
        notes.append("Chưa có Baseline để đối chiếu độ lệch")
    else:
        immature = [
            ag for ag, info in result.get("baseline_maturity", {}).items()
            if info.get("status") != "MATURE"
        ]
        if immature:
            score -= 15
            notes.append(f"Baseline còn non (<6h mẫu) trên: {', '.join(immature)}")

    level = "CAO" if score >= 80 else ("TRUNG BÌNH" if score >= 55 else "THẤP")
    return {
        "score": max(0, score),
        "level": level,
        "notes": notes or ["Đầy đủ nguồn log Sysmon và Baseline đã trưởng thành"],
    }


def run_risk_prioritization(result, profile):
    validations = load_validations()
    telemetry_conf = _evaluate_telemetry_confidence(result, profile)
    prioritized = []

    for ch in result.get("chains", []):
        agent = ch["agent"]
        user = ch["user"]
        asset_ctx = _asset_context(agent)
        role_code, acc_label, acc_pts = _account_context(user)

        base_pts = ch["chain_score"]
        evidence_bonus = min(20, len(ch["event_ids"]) * 5 + (10 if ch.get("has_k1_and_k2") else 0))
        total_score = base_pts + asset_ctx["score"] + acc_pts + evidence_bonus

        breakdown = [
            f"Điểm chuỗi hoạt động K3 ({ch['event_count']} bước liên tục): +{base_pts}",
            f"Tài sản [{agent} - {asset_ctx['tier']}]: +{asset_ctx['score']}",
            f"Quyền hạn [{acc_label}]: +{acc_pts}",
            f"Đa bằng chứng (ID {','.join(ch['event_ids'])}"
            + (", cộng hưởng K1+K2" if ch.get("has_k1_and_k2") else "")
            + f"): +{evidence_bonus}",
        ]

        val = validations.get(ch["chain_id"])
        if val and val.get("verdict") in {"FALSE_POSITIVE", "BENIGN_ADMIN"}:
            total_score = max(5, total_score - 55)
            breakdown.append(f"Đã kiểm chứng ({val['verdict']}): -55")

        prioritized.append({
            "case_id": ch["chain_id"],
            "agent": agent,
            "user": user,
            "user_role": role_code,
            "start_time": ch["start_time"],
            "end_time": ch["end_time"],
            "duration_sec": ch["duration_sec"],
            "event_count": ch["event_count"],
            "event_ids": ch["event_ids"],
            "sources": ch["sources"],
            "tactics": ch["tactics"],
            "mitre": ch["mitre"],
            "link_evidence": ch["link_evidence"],
            "narrative": ch["narrative"],
            "title": f"{' -> '.join(ch['tactics'][:4])} ({ch['event_count']} bước)",
            "priority_score": total_score,
            "priority_tier": _priority_tier(total_score),
            "confidence_level": telemetry_conf["level"],
            "breakdown": breakdown,
            "validation": val,
            "timeline": ch["timeline"],
            "case_file": "",
        })

    prioritized.sort(key=lambda x: (x["priority_score"], x["event_count"]), reverse=True)
    return {
        "prioritized_cases": prioritized,
        "telemetry_confidence": telemetry_conf,
    }

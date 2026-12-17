import json
import os
import re

from config.settings import (
    ADMIN_ACCOUNT_EXACT,
    ADMIN_HIGH_RISK_REASON_KEYWORDS,
    ASSET_CRITICALITY,
    BASELINE_MATURE_MIN_HOURS,
    DEFAULT_ASSET_CRITICALITY,
    PRIORITY_THRESHOLDS,
    ROLE_RISK_POLICY,
    SYSTEM_ACCOUNT_EXACT,
    SYSTEM_ACCOUNT_PREFIXES,
    VALIDATION_FILE,
)
from core.rbac import classify_account_role, role_label_vn
from core.vi_labels import ROLE_LABEL_VN, clean_vi_text, clean_vi_value, format_eid_list_vi

_HIGH_RISK_MITRE_PREFIXES = (
    "T1003", "T1021", "T1027", "T1053", "T1055", "T1059",
    "T1070", "T1105", "T1112", "T1136", "T1218", "T1486",
    "T1490", "T1543", "T1546", "T1547", "T1548", "T1562",
)
_HIGH_RISK_CMD_RE = re.compile(
    r"(?i)(-enc\b|-encodedcommand\b|\s-e\s+[a-z0-9+/=]{20,}|frombase64string|"
    r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|-urlcache|bitsadmin.*/transfer|"
    r"set-mppreference|disable-realtimemonitoring|wevtutil\s+cl\b|vssadmin\s+delete|"
    r"bcdedit.*recoveryenabled\s+no|lsass|comsvcs\.dll.*minidump|procdump|sekurlsa|"
    r"reg\s+save\s+hklm\\(sam|system|security)|reg\s+add.*\\(run|runonce)|"
    r"schtasks\s+/create|sc\s+(create|config)\b|-w\s+hidden|-windowstyle\s+hidden|"
    r"-ep\s+bypass|-executionpolicy\s+bypass)"
)
_HIGH_RISK_TACTIC_TOKENS = (
    "persistence", "lateral", "credential", "exfil", "defense evasion",
    "privilege", "impact", "ransomware", "command and control", "c2",
)


def _norm_user(user_str):
    return re.sub(r"\\+", r"\\", str(user_str or "").strip()).lower()


def resolve_enterprise_role(user_str):
    """Phân tách rạch ròi UNKNOWN / SYSTEM / ADMIN / STANDARD_USER (chịu được chuỗi \\\\ kép)."""
    nu = _norm_user(user_str)
    if not nu or nu in {"n/a", "unknown", "none", "-"}:
        return "UNKNOWN"
    short_u = nu.split("\\")[-1]
    if (
        nu in SYSTEM_ACCOUNT_EXACT
        or short_u in {"system", "local service", "network service", "trustedinstaller"}
        or any(nu.startswith(p.lower()) for p in SYSTEM_ACCOUNT_PREFIXES)
        or short_u.endswith("$")
    ):
        return "SYSTEM"
    if nu in ADMIN_ACCOUNT_EXACT or short_u in ADMIN_ACCOUNT_EXACT:
        return "ADMIN"
    fallback = classify_account_role(re.sub(r"\\+", r"\\", str(user_str or "").strip()))
    if fallback in {"SYSTEM", "ADMIN", "STANDARD_USER", "UNKNOWN"}:
        return fallback
    return "STANDARD_USER"


def _enterprise_role_label(role_code):
    labels = {
        "SYSTEM": "Hệ thống / Dịch vụ",
        "ADMIN": "Quản trị viên",
        "STANDARD_USER": "Người dùng thường",
        "UNKNOWN": "Chưa rõ tài khoản",
    }
    return labels.get(role_code) or role_label_vn(role_code)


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


def _priority_tier(score):
    if score >= PRIORITY_THRESHOLDS["P1"]:
        return "P1-KHẨN CẤP"
    if score >= PRIORITY_THRESHOLDS["P2"]:
        return "P2-CAO"
    if score >= PRIORITY_THRESHOLDS["P3"]:
        return "P3-TRUNG BÌNH"
    return "P4-THẤP"


def _is_offhours_chain(ch):
    sources = " ".join(str(x) for x in (ch.get("sources") or [])).lower()
    tactics = " ".join(str(x) for x in (ch.get("tactics") or [])).lower()
    return ("offhours" in sources) or ("off-hours" in tactics) or ("ngoài giờ" in sources)


def _has_high_risk_k1(ch):
    """Phân biệt bằng chứng tấn công K1 nguy hiểm cao với do thám nhẹ hoặc K2/K3 nhiễu."""
    sources_txt = " ".join(str(x) for x in (ch.get("sources") or [])).lower()
    if "k1-h2" in sources_txt or "k1-h3" in sources_txt:
        return True, "Phát hiện tầng K1-H2/K1-H3"

    tactics_txt = " ".join(str(x) for x in (ch.get("tactics") or [])).lower()
    for tok in _HIGH_RISK_TACTIC_TOKENS:
        if tok in tactics_txt:
            return True, f"Chiến thuật rủi ro cao ({tok})"

    mitre_items = ch.get("mitre") or []
    if isinstance(mitre_items, str):
        mitre_items = [mitre_items]
    for code in mitre_items:
        code_u = str(code or "").upper()
        if any(code_u.startswith(p) for p in _HIGH_RISK_MITRE_PREFIXES):
            return True, f"Khớp kỹ thuật MITRE nguy hiểm ({code_u})"

    chunks = []
    nar = ch.get("narrative")
    if isinstance(nar, list):
        chunks.extend(str(x) for x in nar)
    elif nar:
        chunks.append(str(nar))

    for step in (ch.get("timeline") or [])[:50]:
        if isinstance(step, dict):
            for k in ("sources", "tactics", "reasons", "mitre", "rule_desc", "command_line", "details", "target_object", "target_filename"):
                val = step.get(k)
                if isinstance(val, list):
                    chunks.extend(str(x) for x in val)
                elif val:
                    chunks.append(str(val))
        else:
            chunks.append(str(step))

    blob = " ".join(chunks)
    blob_low = blob.lower()
    for kw in ADMIN_HIGH_RISK_REASON_KEYWORDS:
        if str(kw).lower() in blob_low:
            return True, f"Chứa dấu hiệu nguy hiểm ({kw})"
    if _HIGH_RISK_CMD_RE.search(blob):
        return True, "Dòng lệnh chứa mẫu kỹ thuật tấn công K1"

    return False, "Chưa thấy dấu hiệu K1 nguy hiểm cao"


def _evaluate_telemetry_confidence(result, profile):
    notes = []
    score = 100
    if result.get("h2_total_eid3", 0) == 0:
        score -= 30
        notes.append("Thiếu sự kiện Sysmon ID 3 (Kết nối mạng) — chưa thấy luồng mạng và di chuyển ngang giữa các máy")
    if result.get("h3_total_events", 0) == 0:
        score -= 20
        notes.append("Thiếu sự kiện Sysmon ID 11 (Tạo hoặc ghi đè tệp) và ID 13 (Thay đổi giá trị Registry) — chưa thấy hành vi cài cắm tự khởi động")
    if not profile:
        score -= 25
        notes.append("Chưa có chuẩn nền để đối chiếu độ lệch")
    else:
        immature = [
            ag for ag, info in (result.get("baseline_maturity") or {}).items()
            if info.get("hours", 0) < BASELINE_MATURE_MIN_HOURS or info.get("status") != "MATURE"
        ]
        if immature:
            score -= 15
            notes.append(f"Chuẩn nền còn ít dữ liệu (<{BASELINE_MATURE_MIN_HOURS}h mẫu) trên: {', '.join(immature)}")

    level = "CAO" if score >= 80 else ("TRUNG BÌNH" if score >= 55 else "THẤP")
    return {
        "score": max(0, score),
        "level": level,
        "notes": notes or ["Đầy đủ sự kiện Sysmon và chuẩn nền đã đủ dữ liệu"],
    }


def _host_baseline_immature(result, profile, agent_name):
    if not profile:
        return True
    info = (result.get("baseline_maturity") or {}).get(agent_name)
    if not info:
        return True
    return info.get("hours", 0) < BASELINE_MATURE_MIN_HOURS or info.get("status") != "MATURE"


def run_risk_prioritization(result, profile):
    validations = load_validations()
    telemetry_conf = _evaluate_telemetry_confidence(result, profile)
    prioritized = []

    for ch in result.get("chains", []):
        agent = ch["agent"]
        user = ch["user"]
        asset_ctx = _asset_context(agent)
        role_code = resolve_enterprise_role(user)
        acc_label = _enterprise_role_label(role_code)
        policy = ROLE_RISK_POLICY.get(role_code, ROLE_RISK_POLICY["UNKNOWN"])

        base_pts = ch["chain_score"]
        role_pts = int(policy.get("base_pts", 0))
        has_k1_hr, k1_reason = _has_high_risk_k1(ch)
        is_offhours = _is_offhours_chain(ch)
        is_immature = _host_baseline_immature(result, profile, agent)

        if has_k1_hr:
            evidence_bonus = min(20, len(ch["event_ids"]) * 5 + (10 if ch.get("has_k1_and_k2") else 0))
        else:
            evidence_bonus = min(10, len(ch["event_ids"]) * 3)

        total_score = base_pts + asset_ctx["score"] + role_pts + evidence_bonus
        breakdown = [
            f"Điểm chuỗi hoạt động K3 ({ch['event_count']} bước liên tục): +{base_pts}",
            f"Tài sản [{agent} - {asset_ctx['tier']}]: +{asset_ctx['score']}",
            f"Quyền hạn [{acc_label}]: +{role_pts}",
            f"Bằng chứng — {format_eid_list_vi(ch['event_ids'])}"
            + (", kết hợp dấu hiệu kỹ thuật và lệch chuẩn hành vi" if (has_k1_hr and ch.get("has_k1_and_k2")) else "")
            + f": +{evidence_bonus}",
        ]

        if has_k1_hr:
            k1_bonus = int(policy.get("high_risk_k1_bonus", 0))
            if k1_bonus:
                total_score += k1_bonus
                breakdown.append(f"Mức độ rủi ro đặc quyền khi có K1 nguy hiểm ({k1_reason}): +{k1_bonus}")
        else:
            if role_code == "SYSTEM" and is_offhours and policy.get("ignore_offhours"):
                pen = int(policy.get("routine_penalty", 15))
                total_score = max(5, total_score - pen)
                breakdown.append(f"Tài khoản SYSTEM chạy tác vụ nền ngoài giờ (loại trừ nhiễu OffHours): -{pen}")
            elif role_code == "ADMIN":
                pen = int(policy.get("routine_penalty", 15))
                if pen:
                    total_score = max(5, total_score - pen)
                    breakdown.append(f"Tác vụ quản trị/lệch chuẩn không kèm K1 nguy hiểm: -{pen}")

            if is_immature:
                total_score = max(5, total_score - 15)
                breakdown.append(f"Giảm độ nhạy vì Baseline còn non (<{BASELINE_MATURE_MIN_HOURS}h mẫu): -15")
                cap = int(policy.get("max_score_immature_no_k1", policy.get("max_score_without_k1", 84)))
                if total_score > cap:
                    breakdown.append(f"Khóa trần điểm ({role_code}, chưa có K1 + Baseline non): {total_score} -> {cap}")
                    total_score = cap
            else:
                cap = int(policy.get("max_score_without_k1", 89))
                if total_score > cap:
                    breakdown.append(f"Khóa trần điểm ({role_code}, chưa có K1 nguy hiểm cao): {total_score} -> {cap}")
                    total_score = cap

        val = validations.get(ch["chain_id"])
        if val and val.get("verdict") in {"FALSE_POSITIVE", "BENIGN_ADMIN"}:
            total_score = max(5, total_score - 55)
            breakdown.append(f"Đã kiểm chứng ({val['verdict']}): -55")

        tier = _priority_tier(total_score)
        if tier == "P1-KHẨN CẤP" and has_k1_hr:
            if role_code == "STANDARD_USER" and policy.get("auto_isolate"):
                response_policy = "AUTO_CONTAIN"
            else:
                response_policy = "REQUIRE_APPROVAL"
        else:
            response_policy = "MONITOR_ONLY"

        prioritized.append({
            "case_id": ch["chain_id"],
            "agent": agent,
            "user": user,
            "user_role": role_code,
            "user_role_label": acc_label,
            "has_high_risk_k1": has_k1_hr,
            "k1_risk_note": clean_vi_text(k1_reason),
            "baseline_is_immature": is_immature,
            "response_policy": response_policy,
            "start_time": ch["start_time"],
            "end_time": ch["end_time"],
            "duration_sec": ch["duration_sec"],
            "event_count": ch["event_count"],
            "event_ids": ch["event_ids"],
            "sources": ch["sources"],
            "tactics_raw": list(ch["tactics"]),
            "tactics": clean_vi_value(ch["tactics"]),
            "mitre": ch["mitre"],
            "link_evidence": clean_vi_value(ch["link_evidence"]),
            "narrative": clean_vi_text(ch["narrative"]),
            "title": f"{' → '.join(clean_vi_value(ch['tactics'])[:4])} ({ch['event_count']} bước)",
            "priority_score": total_score,
            "priority_tier": tier,
            "confidence_level": telemetry_conf["level"],
            "breakdown": clean_vi_value(breakdown),
            "validation": val,
            "timeline": ch["timeline"],
            "case_file": "",
        })

    prioritized.sort(key=lambda x: (x["priority_score"], x["event_count"]), reverse=True)
    return {
        "prioritized_cases": prioritized,
        "telemetry_confidence": telemetry_conf,
    }

import ipaddress
import re
from collections import defaultdict

from config.settings import (
    BENIGN_H3_PROCESSES,
    BENIGN_NET_PROCESSES,
    DISCOVERY_LOLBINS,
    KNOWN_BROWSERS,
    NETWORK_LOLBINS,
    PERSISTENCE_FILE_RULES,
    PERSISTENCE_REG_RULES,
    RISKY_PATH_FRAGMENTS,
    SENSITIVE_PORTS,
    SHELL_PROCESSES,
    SUSPICIOUS_CMD_RULES,
    SUSPICIOUS_PARENTS_FOR_SHELLS,
)
from core.rbac import (
    classify_account_role,
    is_high_risk_even_for_admin,
    is_routine_admin_tool,
)

COMPILED_CMD_RULES = [
    (re.compile(pattern), desc, score, mitre)
    for pattern, desc, score, mitre in SUSPICIOUS_CMD_RULES
]
COMPILED_REG_RULES = [
    (re.compile(pattern), desc, score, mitre)
    for pattern, desc, score, mitre in PERSISTENCE_REG_RULES
]
COMPILED_FILE_RULES = [
    (re.compile(pattern), desc, score, mitre, always_alert)
    for pattern, desc, score, mitre, always_alert in PERSISTENCE_FILE_RULES
]
SUSPICIOUS_REG_DETAILS = re.compile(
    r"(?i)(powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|\\temp\\|\\appdata\\|\\public\\|https?://)"
)


def _severity_from_score(score):
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _is_risky_path(path_str):
    low = (path_str or "").lower()
    return any(frag in low for frag in RISKY_PATH_FRAGMENTS)


def _classify_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return "LOCAL_NOISE"
        if ip.is_private or ip.is_link_local:
            return "INTERNAL"
        return "EXTERNAL"
    except ValueError:
        return "OTHER"


def _infer_h1_tactic(reasons):
    text = " ".join(reasons).lower()
    if "trích xuất" in text:
        return "Credential Access"
    if "tắt bảo vệ" in text or "base64" in text or "ẩn" in text:
        return "Defense Evasion"
    if "tạo/xóa tài khoản" in text or "persistence" in text:
        return "Persistence"
    if "do thám" in text:
        return "Discovery"
    if "tải payload" in text:
        return "Command & Control"
    return "Execution"


def _score_h1_event(record):
    score = 0
    reasons = []
    mitre_tags = []

    parent = record["parent_name"]
    img = record["image_name"]
    cmd = record["command_line"] or ""

    is_lolbin = img in DISCOVERY_LOLBINS
    is_weird_parent = parent in SUSPICIOUS_PARENTS_FOR_SHELLS and img in SHELL_PROCESSES

    if is_lolbin:
        score += 10
    if is_weird_parent:
        score += 55
        reasons.append(f"Tiến trình cha bất thường ({parent} -> {img})")
        mitre_tags.append("T1204/T1059")

    for regex, desc, pts, mitre in COMPILED_CMD_RULES:
        if regex.search(cmd):
            score += pts
            reasons.append(desc)
            if mitre not in mitre_tags:
                mitre_tags.append(mitre)

    matched = is_lolbin or is_weird_parent or len(reasons) > 0
    return matched, score, reasons, mitre_tags, is_weird_parent, is_lolbin


def _analyze_h1(records):
    review_groups = defaultdict(list)
    sca_groups = defaultdict(list)
    admin_audit_groups = defaultdict(list)
    signals = []

    for r in records:
        if r["event_id"] != "1":
            continue

        if r["parent_name"] == "wazuh-agent.exe" and r["image_name"] in DISCOVERY_LOLBINS:
            sca_groups[(r["agent"], r["parent_name"], r["image_name"])].append(r)
            continue

        matched, score, reasons, mitre_tags, is_weird_parent, is_lolbin = _score_h1_event(r)
        if not matched:
            continue

        role = classify_account_role(r["user"])

        # Phân ranh giới quyền hạn cho tài khoản ADMIN
        if role == "ADMIN":
            if is_routine_admin_tool(r["image_name"]) and not is_high_risk_even_for_admin(score, reasons, is_weird_parent):
                admin_audit_groups[(r["agent"], r["user"], r["image_name"])].append(r)
                continue
            reasons.append("ADMIN thực thi hành vi rủi ro cao (vượt phạm vi quản trị thông thường)")

        # Phân ranh giới quyền hạn cho tài khoản THƯỜNG
        elif role == "STANDARD_USER":
            if is_lolbin or r["image_name"] in SHELL_PROCESSES:
                score += 20
                reasons.append("Vượt ranh giới quyền hạn: Tài khoản thường sử dụng công cụ quản trị/Shell")

        eff_reasons = reasons or ["Thực thi công cụ quản trị (LOLBin)"]
        eff_mitre = mitre_tags or ["T1059"]

        signals.append({
            "record": r,
            "source": "K1-H1",
            "tactic": _infer_h1_tactic(eff_reasons),
            "score": score,
            "severity": _severity_from_score(score),
            "reasons": eff_reasons,
            "mitre": eff_mitre,
            "action_label": f"{r['parent_name']} -> {r['image_name']}",
            "action_detail": (r["command_line"] or "(không có tham số)").replace("\n", " ")[:180],
        })

        key = (r["agent"], r["user"], r["parent_name"], r["image_name"])
        review_groups[key].append({
            "record": r,
            "score": score,
            "reasons": eff_reasons,
            "mitre": eff_mitre,
        })

    h1_findings = []
    for (agent, user, parent, img), entries in review_groups.items():
        top_entry = max(entries, key=lambda e: e["score"])
        all_reasons, all_mitre = [], []
        for e in entries:
            for rs in e["reasons"]:
                if rs not in all_reasons:
                    all_reasons.append(rs)
            for mt in e["mitre"]:
                if mt not in all_mitre:
                    all_mitre.append(mt)

        max_score = top_entry["score"]
        h1_findings.append({
            "agent": agent,
            "user": user,
            "role": classify_account_role(user),
            "parent": parent,
            "image": img,
            "count": len(entries),
            "risk_score": max_score,
            "severity": _severity_from_score(max_score),
            "reasons": all_reasons or ["Thực thi công cụ quản trị (LOLBin) - cần đối chiếu ngữ cảnh"],
            "mitre": all_mitre or ["T1059"],
            "top_record": top_entry["record"],
        })

    h1_findings.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)
    h1_sca = [
        {"agent": ag, "parent": p, "image": img, "count": len(items)}
        for (ag, p, img), items in sorted(sca_groups.items(), key=lambda x: len(x[1]), reverse=True)
    ]
    h1_admin_audit = [
        {"agent": ag, "user": u, "image": img, "count": len(items)}
        for (ag, u, img), items in sorted(admin_audit_groups.items(), key=lambda x: len(x[1]), reverse=True)
    ]
    return h1_findings, h1_sca, h1_admin_audit, signals


def _analyze_h2(records):
    flow_groups = defaultdict(list)
    benign_filtered = 0
    total_eid3 = 0
    signals = []

    for r in records:
        if r["event_id"] != "3":
            continue
        total_eid3 += 1
        if not r["dst_ip"]:
            continue

        scope = _classify_ip(r["dst_ip"])
        if scope == "LOCAL_NOISE":
            benign_filtered += 1
            continue

        img = r["image_name"]
        dst_port = r["dst_port"]
        is_sensitive_port = dst_port in SENSITIVE_PORTS

        if (img in KNOWN_BROWSERS or img in BENIGN_NET_PROCESSES) and not is_sensitive_port:
            benign_filtered += 1
            continue

        key = (r["agent"], img, r["dst_ip"], dst_port, scope)
        flow_groups[key].append(r)

    h2_findings = []
    for (agent, img, dst_ip, dst_port, scope), items in flow_groups.items():
        score, reasons, mitre = 0, [], []
        if img in NETWORK_LOLBINS:
            score += 45
            reasons.append("LOLBin tự mở kết nối mạng")
            mitre.append("T1105")
        if dst_port in SENSITIVE_PORTS:
            if scope == "INTERNAL":
                score += 45
                reasons.append(f"Cổng quản trị nội bộ ({dst_port}) - Nguy cơ di chuyển ngang")
                mitre.append("T1021")
                tactic = "Lateral Movement"
            else:
                score += 55
                reasons.append(f"Cổng quản trị ra ngoài Internet ({dst_port})")
                mitre.append("T1021/T1071")
                tactic = "Command & Control"
        elif scope == "EXTERNAL":
            score += 20
            reasons.append("Tiến trình phi-trình-duyệt kết nối Internet (C2/Exfil)")
            mitre.append("T1071")
            tactic = "Command & Control"
        else:
            score += 10
            reasons.append("Tiến trình lạ kết nối mạng nội bộ")
            mitre.append("T1046")
            tactic = "Discovery"

        mitre_clean = list(dict.fromkeys(mitre))
        for r in items:
            signals.append({
                "record": r,
                "source": "K1-H2",
                "tactic": tactic,
                "score": score,
                "severity": _severity_from_score(score),
                "reasons": reasons,
                "mitre": mitre_clean,
                "action_label": f"ID3-NET ({img})",
                "action_detail": f"Kết nối {scope} tới {dst_ip}:{dst_port}",
            })

        h2_findings.append({
            "agent": agent,
            "image": img,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "scope": scope,
            "count": len(items),
            "risk_score": score,
            "severity": _severity_from_score(score),
            "reasons": reasons,
            "mitre": mitre_clean,
            "latest_record": items[0],
        })

    h2_findings.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)
    return h2_findings, benign_filtered, total_eid3, signals


def _analyze_h3(records):
    grouped = defaultdict(list)
    total_events = 0
    benign_filtered = 0
    signals = []

    for r in records:
        eid = r["event_id"]
        if eid not in {"11", "13"}:
            continue
        total_events += 1

        img = r["image_name"]
        score, reasons, mitre_tags = 0, [], []
        primary_rule = None

        if eid == "13":
            target = r.get("target_object", "")
            details = r.get("details", "")
            if not target:
                benign_filtered += 1
                continue

            for regex, desc, pts, mitre in COMPILED_REG_RULES:
                if regex.search(target):
                    score += pts
                    reasons.append(desc)
                    mitre_tags.append(mitre)
                    if not primary_rule:
                        primary_rule = desc

            if not primary_rule:
                benign_filtered += 1
                continue

            if img in BENIGN_H3_PROCESSES and not SUSPICIOUS_REG_DETAILS.search(details):
                score = max(15, score - 25)
                reasons.append("Thực hiện bởi tiến trình nền/cài đặt (cần đối chiếu)")
            else:
                if _is_risky_path(r["image"]):
                    score += 20
                    reasons.append("Tiến trình thực thi từ thư mục người dùng/tạm")
                if SUSPICIOUS_REG_DETAILS.search(details):
                    score += 25
                    reasons.append("Giá trị ghi chứa lệnh Shell/URL/thư mục tạm")

            source_type = "ID13-REG"
            target_display = target
            detail_str = f"{target} | Giá trị: {details}" if details else target
        else:
            target = r.get("target_filename", "")
            if not target:
                benign_filtered += 1
                continue

            for regex, desc, pts, mitre, always_alert in COMPILED_FILE_RULES:
                if regex.search(target):
                    if not always_alert and img in BENIGN_H3_PROCESSES:
                        continue
                    score += pts
                    reasons.append(desc)
                    mitre_tags.append(mitre)
                    if not primary_rule:
                        primary_rule = desc
                    break

            if not primary_rule:
                benign_filtered += 1
                continue

            if img in SHELL_PROCESSES:
                score += 20
                reasons.append(f"Được tạo bởi trình thông dịch lệnh ({img})")
            if _is_risky_path(r["image"]):
                score += 15
                reasons.append("Tiến trình nguồn nằm trong thư mục người dùng/tạm")

            source_type = "ID11-FILE"
            target_display = target
            detail_str = target

        mitre_clean = list(dict.fromkeys(mitre_tags))
        signals.append({
            "record": r,
            "source": "K1-H3",
            "tactic": "Persistence",
            "score": score,
            "severity": _severity_from_score(score),
            "reasons": reasons,
            "mitre": mitre_clean,
            "action_label": f"{source_type} ({img})",
            "action_detail": detail_str[:180],
        })

        key = (r["agent"], source_type, img, primary_rule)
        grouped[key].append({
            "record": r,
            "score": score,
            "reasons": reasons,
            "mitre": mitre_clean,
            "target": target_display,
            "details": r.get("details", ""),
        })

    h3_findings = []
    for (agent, source_type, img, primary_rule), entries in grouped.items():
        top_entry = max(entries, key=lambda e: e["score"])
        all_reasons, all_mitre = [], []
        for e in entries:
            for rs in e["reasons"]:
                if rs not in all_reasons:
                    all_reasons.append(rs)
            for mt in e["mitre"]:
                if mt not in all_mitre:
                    all_mitre.append(mt)

        max_score = top_entry["score"]
        h3_findings.append({
            "agent": agent,
            "source_type": source_type,
            "image": img,
            "primary_rule": primary_rule,
            "count": len(entries),
            "risk_score": max_score,
            "severity": _severity_from_score(max_score),
            "reasons": all_reasons,
            "mitre": all_mitre,
            "top_record": top_entry["record"],
            "top_target": top_entry["target"],
            "top_details": top_entry["details"],
        })

    h3_findings.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)
    return h3_findings, benign_filtered, total_events, signals


def run_hypothesis_analysis(records):
    h1_findings, h1_sca, h1_admin_audit, s1 = _analyze_h1(records)
    h2_findings, h2_benign_count, h2_total_eid3, s2 = _analyze_h2(records)
    h3_findings, h3_benign_count, h3_total_events, s3 = _analyze_h3(records)
    return {
        "h1_findings": h1_findings,
        "h1_sca": h1_sca,
        "h1_admin_audit": h1_admin_audit,
        "h2_findings": h2_findings,
        "h2_benign_count": h2_benign_count,
        "h2_total_eid3": h2_total_eid3,
        "h3_findings": h3_findings,
        "h3_benign_count": h3_benign_count,
        "h3_total_events": h3_total_events,
        "k1_signals": s1 + s2 + s3,
    }

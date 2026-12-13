import math
from collections import Counter, defaultdict
from datetime import datetime

from config.settings import (
    BASELINE_MATURE_MIN_HOURS,
    DAY_NAMES,
    DISCOVERY_LOLBINS,
    LOCAL_TZ,
    MIN_HOURLY_FLOORS,
    RISKY_PATH_FRAGMENTS,
    SHELL_PROCESSES,
)
from core.config_manager import get_policy_for_agent
from core.rbac import classify_account_role, is_routine_admin_tool

TRACKED_EIDS = ("1", "3", "11", "13")


def _severity_from_score(score):
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _is_risky_path(path_str):
    low = (path_str or "").lower()
    return any(frag in low for frag in RISKY_PATH_FRAGMENTS)


def _classify_file_zone(filepath):
    low = (filepath or "").lower()
    if "\\start menu\\programs\\startup\\" in low or "\\windows\\system32\\tasks\\" in low:
        return "Startup/Tasks"
    if "\\temp\\" in low or "\\users\\public\\" in low or "\\downloads\\" in low:
        return "Temp/Public"
    if "\\appdata\\" in low:
        return "AppData"
    if "\\windows\\" in low:
        return "Windows"
    if "\\program files" in low:
        return "ProgramFiles"
    if "\\programdata\\" in low:
        return "ProgramData"
    return "Other"


def check_off_hours(dt, agent_name, policy_cfg):
    if not dt:
        return None
    p = get_policy_for_agent(policy_cfg, agent_name)
    reasons = []
    if dt.weekday() not in p.get("workdays", [0, 1, 2, 3, 4]):
        reasons.append(f"Ngoài ngày làm việc ({DAY_NAMES[dt.weekday()]})")
    if not (p["start_hour"] <= dt.hour < p["end_hour"]):
        reasons.append(f"Ngoài khung {p['start_hour']:02d}:00-{p['end_hour']:02d}:00")
    return " & ".join(reasons) if reasons else None


def _calc_mean_std(values):
    if not values:
        return 0.0, 0.0
    mean_v = sum(values) / len(values)
    if len(values) <= 1:
        return round(mean_v, 2), 0.0
    variance = sum((v - mean_v) ** 2 for v in values) / (len(values) - 1)
    return round(mean_v, 2), round(math.sqrt(variance), 2)


def build_baseline_profile(records, baseline_hours, exclude_recent_hours):
    per_agent = defaultdict(lambda: {
        "total_events": 0,
        "hourly_buckets": Counter(),
        "hourly_by_eid": defaultdict(Counter),
        "parent_child_counts": Counter(),
        "user_proc_counts": Counter(),
        "file_writer_counts": Counter(),
        "reg_writer_counts": Counter(),
        "net_flows": Counter(),
    })

    for r in records:
        ag = per_agent[r["agent"]]
        eid = r["event_id"]
        ag["total_events"] += 1

        if r["dt"]:
            bucket = r["dt"].strftime("%Y-%m-%d %H:00")
            ag["hourly_buckets"][bucket] += 1
            if eid in TRACKED_EIDS:
                ag["hourly_by_eid"][eid][bucket] += 1

        if eid == "1":
            ag["parent_child_counts"][f"{r['parent_name']} -> {r['image_name']}"] += 1
            ag["user_proc_counts"][f"{r['user']} -> {r['image_name']}"] += 1
        elif eid == "11" and r.get("target_filename"):
            zone = _classify_file_zone(r["target_filename"])
            ag["file_writer_counts"][f"{r['image_name']} @ {zone}"] += 1
        elif eid == "13" and r.get("target_object"):
            ag["reg_writer_counts"][r["image_name"]] += 1
        elif eid == "3" and r.get("dst_ip"):
            ag["net_flows"][f"{r['image_name']} -> {r['dst_ip']}:{r['dst_port']}"] += 1

    profile = {
        "schema_version": 2,
        "generated_at": datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "window_hours": baseline_hours,
        "exclude_hours": exclude_recent_hours,
        "agents": {}
    }

    for agent_name, data in per_agent.items():
        all_vols = list(data["hourly_buckets"].values())
        mean_all, std_all = _calc_mean_std(all_vols)
        sample_hours = len(data["hourly_buckets"])

        eid_stats = {}
        for eid in TRACKED_EIDS:
            b_vals = list(data["hourly_by_eid"][eid].values())
            m_e, s_e = _calc_mean_std(b_vals)
            eid_stats[eid] = {
                "mean": m_e,
                "std": s_e,
                "hours_seen": len(b_vals),
                "total": sum(b_vals),
            }

        profile["agents"][agent_name] = {
            "total_events": data["total_events"],
            "sample_hours": sample_hours,
            "maturity": "MATURE" if sample_hours >= BASELINE_MATURE_MIN_HOURS else "IMMATURE",
            "hourly_volume_mean": mean_all,
            "hourly_volume_std": std_all,
            "hourly_stats_by_eid": eid_stats,
            "known_parent_child": dict(data["parent_child_counts"]),
            "known_user_procs": dict(data["user_proc_counts"]),
            "known_file_writers": dict(data["file_writer_counts"]),
            "known_reg_writers": dict(data["reg_writer_counts"]),
            "known_net_flows": dict(data["net_flows"]),
        }

    return profile


def run_behavioral_analysis(records, profile, policy_cfg):
    schema_version = profile.get("schema_version", 1) if profile else 0
    baseline_outdated = bool(profile and schema_version < 2)

    baseline_maturity = {}
    if profile:
        for ag_name, ag_data in profile.get("agents", {}).items():
            hrs = ag_data.get("sample_hours", 0)
            baseline_maturity[ag_name] = {
                "hours": hrs,
                "status": ag_data.get("maturity", "IMMATURE" if hrs < BASELINE_MATURE_MIN_HOURS else "MATURE"),
            }

    unknown_agents = Counter()
    off_hour_user_groups = defaultdict(list)
    off_hour_sys_groups = defaultdict(list)
    novel_proc_groups = defaultdict(list)
    novel_writer_groups = defaultdict(list)
    novel_net_groups = defaultdict(list)
    current_hourly_by_eid = defaultdict(lambda: defaultdict(Counter))
    current_hourly_all = defaultdict(Counter)
    total_eid3 = 0
    k2_signals = []

    for r in records:
        ag_name = r["agent"]
        eid = r["event_id"]
        role = classify_account_role(r["user"])
        is_sys = role in {"SYSTEM", "UNKNOWN"}

        if eid == "3":
            total_eid3 += 1

        off_reason = check_off_hours(r["dt"], ag_name, policy_cfg)
        if off_reason:
            time_slot = f"{DAY_NAMES[r['dt'].weekday()]} {r['dt'].strftime('%d/%m')} {r['dt'].hour:02d}:00"
            if is_sys:
                off_hour_sys_groups[(ag_name, time_slot, off_reason)].append(r)
            else:
                off_hour_user_groups[(ag_name, r["user"], time_slot, off_reason)].append(r)
                off_pts = 35 + (15 if 0 <= r["dt"].hour < 6 else 0)
                if role == "ADMIN":
                    off_pts += 10
                    off_msg = f"Tài khoản ADMIN hoạt động ngoài giờ ({off_reason})"
                else:
                    off_msg = f"Tài khoản thường hoạt động ngoài giờ ({off_reason})"
                if r["image_name"] in DISCOVERY_LOLBINS or r["image_name"] in SHELL_PROCESSES:
                    off_pts += 15
                k2_signals.append({
                    "record": r,
                    "source": "K2-OffHours",
                    "tactic": "Anomaly/Off-Hours",
                    "score": off_pts,
                    "severity": _severity_from_score(off_pts),
                    "reasons": [off_msg],
                    "mitre": ["T1078"],
                    "action_label": f"{r['parent_name']} -> {r['image_name']}" if eid == "1" else f"ID{eid} ({r['image_name']})",
                    "action_detail": (r["command_line"] or r["target_filename"] or r["target_object"] or "(hoạt động ngoài giờ)")[:180],
                })

        if not profile:
            continue

        base = profile.get("agents", {}).get(ag_name)
        if not base:
            unknown_agents[ag_name] += 1
            continue

        if r["dt"]:
            bucket = r["dt"].strftime("%Y-%m-%d %H:00")
            current_hourly_all[ag_name][bucket] += 1
            if eid in TRACKED_EIDS:
                current_hourly_by_eid[ag_name][eid][bucket] += 1

        if eid == "1":
            # Bỏ qua tiến trình quản trị chuẩn của tài khoản ADMIN trong giờ làm việc từ thư mục an toàn
            if role == "ADMIN" and not off_reason and is_routine_admin_tool(r["image_name"]) and not _is_risky_path(r["image"]):
                continue

            pair = f"{r['parent_name']} -> {r['image_name']}"
            user_proc = f"{r['user']} -> {r['image_name']}"
            is_novel_pair = pair not in base.get("known_parent_child", {})
            is_novel_user_proc = (
                schema_version >= 2 and user_proc not in base.get("known_user_procs", {})
            )
            if is_novel_pair or is_novel_user_proc:
                score, reasons = 0, []
                if is_novel_pair:
                    score += 15
                    reasons.append("Cặp Cha->Con chưa từng thấy")
                if is_novel_user_proc:
                    score += 15
                    reasons.append("Tài khoản lần đầu chạy tiến trình này")
                if _is_risky_path(r["image"]):
                    score += 25
                    reasons.append("Chạy từ thư mục tạm/AppData/Downloads")
                if r["image_name"] in DISCOVERY_LOLBINS or r["image_name"] in SHELL_PROCESSES:
                    if role == "STANDARD_USER":
                        score += 25
                        reasons.append("Vượt ranh giới quyền hạn: Tài khoản thường lần đầu dùng công cụ quản trị/Shell")
                    else:
                        score += 15
                        reasons.append("Là công cụ quản trị / Shell")
                if off_reason:
                    score += 20 if not is_sys else 5
                    reasons.append(f"Tài khoản {role} chạy ngoài giờ" if not is_sys else "Phát sinh ngoài giờ")

                novel_proc_groups[(ag_name, r["user"], pair)].append({
                    "record": r,
                    "score": score,
                    "reasons": reasons,
                })
                k2_signals.append({
                    "record": r,
                    "source": "K2-NovelProc",
                    "tactic": "Anomaly/Execution",
                    "score": score,
                    "severity": _severity_from_score(score),
                    "reasons": reasons,
                    "mitre": ["T1059"],
                    "action_label": pair,
                    "action_detail": (r["command_line"] or "(tiến trình mới lạ)")[:180],
                })

        elif schema_version >= 2 and eid == "11" and r.get("target_filename"):
            zone = _classify_file_zone(r["target_filename"])
            writer_key = f"{r['image_name']} @ {zone}"
            if writer_key not in base.get("known_file_writers", {}):
                score = 15
                reasons = [f"Lần đầu ghi tệp vào vùng {zone}"]
                if zone == "Startup/Tasks":
                    score += 40
                    reasons.append("Ghi vào vùng tự khởi động (Startup/Tasks)")
                elif zone == "Temp/Public":
                    score += 10
                if _is_risky_path(r["image"]):
                    score += 20
                    reasons.append("Tiến trình nguồn nằm trong thư mục tạm/AppData")
                if off_reason and not is_sys:
                    score += 15
                    reasons.append("Người dùng tương tác ngoài giờ")

                novel_writer_groups[(ag_name, "ID11-FILE", writer_key)].append({
                    "record": r,
                    "score": score,
                    "reasons": reasons,
                    "target": r["target_filename"],
                })
                k2_signals.append({
                    "record": r,
                    "source": "K2-NovelFile",
                    "tactic": "Anomaly/FileDrop",
                    "score": score,
                    "severity": _severity_from_score(score),
                    "reasons": reasons,
                    "mitre": ["T1105"],
                    "action_label": f"ID11-FILE ({r['image_name']})",
                    "action_detail": r["target_filename"][:180],
                })

        elif schema_version >= 2 and eid == "13" and r.get("target_object"):
            if r["image_name"] not in base.get("known_reg_writers", {}):
                score = 20
                reasons = ["Tiến trình lần đầu sửa đổi Registry trên máy này"]
                if _is_risky_path(r["image"]):
                    score += 25
                    reasons.append("Tiến trình nguồn nằm trong thư mục tạm/AppData")
                if off_reason and not is_sys:
                    score += 15
                    reasons.append("Người dùng tương tác ngoài giờ")

                novel_writer_groups[(ag_name, "ID13-REG", r["image_name"])].append({
                    "record": r,
                    "score": score,
                    "reasons": reasons,
                    "target": r["target_object"],
                })
                k2_signals.append({
                    "record": r,
                    "source": "K2-NovelReg",
                    "tactic": "Anomaly/Registry",
                    "score": score,
                    "severity": _severity_from_score(score),
                    "reasons": reasons,
                    "mitre": ["T1112"],
                    "action_label": f"ID13-REG ({r['image_name']})",
                    "action_detail": r["target_object"][:180],
                })

        elif eid == "3" and r.get("dst_ip"):
            flow = f"{r['image_name']} -> {r['dst_ip']}:{r['dst_port']}"
            if flow not in base.get("known_net_flows", {}):
                novel_net_groups[(ag_name, flow)].append(r)
                k2_signals.append({
                    "record": r,
                    "source": "K2-NovelNet",
                    "tactic": "Anomaly/Network",
                    "score": 30,
                    "severity": "MEDIUM",
                    "reasons": ["Kết nối tới đích IP:Port chưa từng xuất hiện"],
                    "mitre": ["T1071"],
                    "action_label": f"ID3-NET ({r['image_name']})",
                    "action_detail": f"{r['dst_ip']}:{r['dst_port']}",
                })

    novel_process_findings = []
    for (ag, user, pair), entries in novel_proc_groups.items():
        top = max(entries, key=lambda e: e["score"])
        all_reasons = list(dict.fromkeys(rs for e in entries for rs in e["reasons"]))
        novel_process_findings.append({
            "agent": ag,
            "user": user,
            "role": classify_account_role(user),
            "pair": pair,
            "count": len(entries),
            "risk_score": top["score"],
            "severity": _severity_from_score(top["score"]),
            "reasons": all_reasons,
            "top_record": top["record"],
        })
    novel_process_findings.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)

    off_hour_users = []
    for (ag, user, time_slot, reason), items in off_hour_user_groups.items():
        role = classify_account_role(user)
        score = 35 + (10 if role == "ADMIN" else 0)
        reasons = [reason]
        if role == "ADMIN":
            reasons.append("Tài khoản đặc quyền (ADMIN) hoạt động ngoài giờ")
        hour_val = items[0]["dt"].hour if items[0]["dt"] else 12
        if 0 <= hour_val < 6:
            score += 15
            reasons.append("Khung giờ đêm khuya (00:00-05:59)")
        if any(i["image_name"] in DISCOVERY_LOLBINS or i["image_name"] in SHELL_PROCESSES for i in items):
            score += 20
            reasons.append("Có sử dụng Shell/LOLBins ngoài giờ")
        off_hour_users.append({
            "agent": ag,
            "user": user,
            "role": role,
            "time_slot": time_slot,
            "count": len(items),
            "risk_score": score,
            "severity": _severity_from_score(score),
            "reasons": reasons,
            "top_procs": Counter(i["image_name"] for i in items).most_common(3),
        })
    off_hour_users.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)

    off_hour_system = [
        {
            "agent": ag,
            "time_slot": time_slot,
            "reason": reason,
            "count": len(items),
            "top_procs": Counter(i["image_name"] for i in items).most_common(2),
        }
        for (ag, time_slot, reason), items in sorted(off_hour_sys_groups.items(), reverse=True)
    ]

    volume_spikes = []
    if profile:
        if schema_version >= 2:
            for ag_name, eid_map in current_hourly_by_eid.items():
                ag_base = profile["agents"].get(ag_name, {})
                eid_stats = ag_base.get("hourly_stats_by_eid", {})
                is_immature = ag_base.get("maturity") != "MATURE"
                for eid, buckets in eid_map.items():
                    st = eid_stats.get(eid, {"mean": 0.0, "std": 0.0})
                    mean_v, std_v = st.get("mean", 0.0), st.get("std", 0.0)
                    threshold = max(mean_v + 2 * std_v, MIN_HOURLY_FLOORS.get(eid, 15))
                    for bucket, count in sorted(buckets.items()):
                        if count > threshold:
                            z = (count - mean_v) / std_v if std_v > 0 else None
                            score = 55 if ((z is not None and z >= 4.0) or count >= threshold * 2) else (50 if eid == "1" and count >= threshold * 1.5 else 35)
                            volume_spikes.append({
                                "agent": ag_name,
                                "eid": eid,
                                "bucket": bucket,
                                "count": count,
                                "mean": mean_v,
                                "std": std_v,
                                "threshold": threshold,
                                "z": z,
                                "immature": is_immature,
                                "risk_score": score,
                                "severity": _severity_from_score(score),
                            })
        else:
            for ag_name, buckets in current_hourly_all.items():
                ag_base = profile["agents"].get(ag_name, {})
                mean_v = ag_base.get("hourly_volume_mean", 0.0)
                std_v = ag_base.get("hourly_volume_std", 0.0)
                threshold = max(mean_v + 2 * std_v, 15)
                for bucket, count in sorted(buckets.items()):
                    if count > threshold:
                        z = (count - mean_v) / std_v if std_v > 0 else None
                        volume_spikes.append({
                            "agent": ag_name,
                            "eid": "ALL",
                            "bucket": bucket,
                            "count": count,
                            "mean": mean_v,
                            "std": std_v,
                            "threshold": threshold,
                            "z": z,
                            "immature": True,
                            "risk_score": 35,
                            "severity": "MEDIUM",
                        })
    volume_spikes.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)

    novel_sys_writers = []
    for (ag, src_type, key_label), entries in novel_writer_groups.items():
        top = max(entries, key=lambda e: e["score"])
        all_reasons = list(dict.fromkeys(rs for e in entries for rs in e["reasons"]))
        novel_sys_writers.append({
            "agent": ag,
            "source_type": src_type,
            "label": key_label,
            "count": len(entries),
            "risk_score": top["score"],
            "severity": _severity_from_score(top["score"]),
            "reasons": all_reasons,
            "top_target": top["target"],
            "top_record": top["record"],
        })
    novel_sys_writers.sort(key=lambda x: (x["risk_score"], x["count"]), reverse=True)

    novel_net = [
        {"agent": ag, "flow": flow, "count": len(items), "severity": "MEDIUM", "risk_score": 30}
        for (ag, flow), items in sorted(novel_net_groups.items(), key=lambda x: len(x[1]), reverse=True)
    ]

    return {
        "baseline_outdated": baseline_outdated,
        "baseline_maturity": baseline_maturity,
        "unknown_agents": unknown_agents,
        "novel_process_findings": novel_process_findings,
        "off_hour_users": off_hour_users,
        "off_hour_system": off_hour_system,
        "volume_spikes": volume_spikes,
        "novel_sys_writers": novel_sys_writers,
        "novel_net": novel_net,
        "beh_total_eid3": total_eid3,
        "k2_signals": k2_signals,
    }

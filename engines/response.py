import ipaddress
import json
import os
import re
from datetime import datetime

import requests
import urllib3

from config.settings import (
    ADMIN_ACCOUNT_EXACT,
    AGENT_ZONE_FALLBACK,
    AUTO_RESPONSE_CONFIG,
    EVIDENCE_DIR,
    LOCAL_TZ,
    MANAGEMENT_SUBNET,
    RESPONSE_AUDIT_FILE,
    RESPONSE_STATE_FILE,
    ROLE_RISK_POLICY,
    SYSTEM_ACCOUNT_EXACT,
    SYSTEM_ACCOUNT_PREFIXES,
    WAZUH_API_PASS,
    WAZUH_API_URL,
    WAZUH_API_USER,
    WAZUH_MANAGER_IP,
)
from core.rbac import classify_account_role
from core.vi_labels import clean_vi_text

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _now_str():
    return datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")


def _norm_target(val):
    return re.sub(r"\\+", r"\\", str(val or "").strip()).lower()


def _resolve_role(user_str):
    nu = _norm_target(user_str)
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


def load_response_state():
    if not os.path.exists(RESPONSE_STATE_FILE):
        return {"updated_at": None, "cases": {}}
    try:
        with open(RESPONSE_STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"updated_at": None, "cases": {}}


def save_response_state(state):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    state["updated_at"] = _now_str()
    tmp_path = RESPONSE_STATE_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, RESPONSE_STATE_FILE)


def _append_response_audit(entry):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    with open(RESPONSE_AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def detect_network_zone(agent_name, agent_ip=""):
    if agent_ip:
        try:
            ip_obj = ipaddress.ip_address(agent_ip.strip())
            mgmt_net = ipaddress.ip_network(MANAGEMENT_SUBNET, strict=False)
            if ip_obj in mgmt_net:
                return "LAN_NOI_BO", f"IP {agent_ip} thuộc lớp mạng quản trị {MANAGEMENT_SUBNET}"
            return "REMOTE_NGOAI_MANG", f"IP {agent_ip} nằm ngoài lớp mạng quản trị {MANAGEMENT_SUBNET}"
        except ValueError:
            pass

    if agent_name in AGENT_ZONE_FALLBACK:
        zone = AGENT_ZONE_FALLBACK[agent_name]
        desc = "Cấu hình lớp mạng nội bộ" if zone == "LAN_NOI_BO" else "Cấu hình máy từ xa"
        return zone, desc

    if "remote" in (agent_name or "").lower():
        return "REMOTE_NGOAI_MANG", "Nhận diện máy từ xa theo tên thiết bị"
    return "LAN_NOI_BO", "Mặc định lớp mạng nội bộ"


def _can_lock_account(user_str):
    nu = _norm_target(user_str)
    short_u = nu.split("\\")[-1] if nu else ""
    role = _resolve_role(user_str)
    if not short_u or short_u in {"n/a", "unknown"}:
        return False, "Không xác định được tài khoản để khóa"
    if role == "SYSTEM":
        return False, "Không khóa tài khoản hệ thống / dịch vụ"
    protected = {str(x).lower() for x in AUTO_RESPONSE_CONFIG.get("protected_users", ())}
    break_glass = {str(x).lower() for x in AUTO_RESPONSE_CONFIG.get("break_glass_accounts", ())}
    if short_u in break_glass:
        return False, f"Tài khoản '{short_u}' là tài khoản dự phòng khẩn cấp"
    if short_u in protected:
        return False, f"Tài khoản '{short_u}' thuộc danh sách bất khả xâm phạm"
    return True, short_u


def _get_active_and_restored_index():
    st = load_response_state() or {}
    active_hosts = set()
    active_host_users = set()
    active_host_actions = {}
    restored_host_ts = {}
    restored_host_user_ts = {}

    for rec in (st.get("cases") or {}).values():
        ag = _norm_target(rec.get("agent"))
        us = _norm_target(rec.get("user"))
        status = rec.get("status")
        if status == "ACTIVE_CONTAINMENT":
            active_hosts.add(ag)
            active_host_users.add((ag, us))
            codes = active_host_actions.setdefault(ag, set())
            for act in (rec.get("actions_executed") or []):
                code = act.get("code")
                if code:
                    codes.add(code)
        elif status == "RESTORED":
            rts = str(rec.get("restored_at") or "")
            if rts:
                if rts > restored_host_ts.get(ag, ""):
                    restored_host_ts[ag] = rts
                if rts > restored_host_user_ts.get((ag, us), ""):
                    restored_host_user_ts[(ag, us)] = rts

    return active_hosts, active_host_users, active_host_actions, restored_host_ts, restored_host_user_ts


def _case_has_high_risk_k1(case_obj):
    if "has_high_risk_k1" in case_obj:
        return bool(case_obj.get("has_high_risk_k1"))
    sources_txt = " ".join(str(x) for x in (case_obj.get("sources") or [])).lower()
    tactics_txt = " ".join(str(x) for x in (case_obj.get("tactics") or [])).lower()
    return any(tok in sources_txt or tok in tactics_txt for tok in ("k1-h2", "k1-h3", "persistence", "lateral", "credential"))


def build_response_playbook(case_obj, zone, agent_ip, skip_host_isolation=False):
    """Sinh kế hoạch ứng phó & Rollback theo lớp mạng + phân quyền SYSTEM/ADMIN/STANDARD_USER."""
    user = case_obj.get("user", "N/A")
    role = _resolve_role(user)
    policy = ROLE_RISK_POLICY.get(role, ROLE_RISK_POLICY["UNKNOWN"])
    can_lock_u, u_info = _can_lock_account(user)
    allow_logoff = bool(policy.get("allow_manual_logoff", False))
    allow_disable = can_lock_u and bool(policy.get("allow_manual_disable_account", False))

    actions = []
    rollback_cmds = []

    if not skip_host_isolation:
        if zone == "LAN_NOI_BO":
            actions.append({
                "code": "LAN_ISOLATE_FIREWALL",
                "title": "Cô lập mạng nội bộ (chặn SMB/RDP/Internet, giữ cổng Wazuh)",
                "command": (
                    f"netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound && "
                    f"netsh advfirewall firewall add rule name=\"TH_ALLOW_WAZUH\" dir=out action=allow remoteip={WAZUH_MANAGER_IP}"
                ),
            })
            rollback_cmds.append({
                "code": "LAN_RESTORE_FIREWALL",
                "title": "Mở lại kết nối mạng nội bộ & xóa luật cô lập",
                "command": (
                    "netsh advfirewall firewall delete rule name=\"TH_ALLOW_WAZUH\" && "
                    "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
                ),
            })
            if allow_logoff:
                actions.append({
                    "code": "LOCK_WORKSTATION",
                    "title": "Khóa phiên màn hình máy trạm cục bộ",
                    "command": "rundll32.exe user32.dll,LockWorkStation",
                })
        else:
            actions.append({
                "code": "REMOTE_SAFE_ISOLATION",
                "title": "Cô lập máy từ xa (chặn kết nối lạ, giữ tuyến quản trị Wazuh)",
                "command": (
                    f"netsh advfirewall firewall add rule name=\"TH_REMOTE_ALLOW_MGMT\" dir=out action=allow remoteip={WAZUH_MANAGER_IP} && "
                    f"netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound"
                ),
            })
            rollback_cmds.append({
                "code": "REMOTE_RESTORE_FIREWALL",
                "title": "Khôi phục kết nối mạng cho máy Remote",
                "command": (
                    "netsh advfirewall firewall delete rule name=\"TH_REMOTE_ALLOW_MGMT\" && "
                    "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
                ),
            })
            if allow_logoff:
                actions.append({
                    "code": "REMOTE_TERMINATE_SESSION",
                    "title": "Ngắt phiên đăng nhập từ xa nhưng giữ dịch vụ giám sát chạy",
                    "command": "for /f \"skip=1 tokens=2\" %i in ('query session ^| findstr /i Active') do logoff %i",
                })

    if allow_disable:
        code = "DISABLE_LOCAL_USER" if zone == "LAN_NOI_BO" else "RESTRICT_REMOTE_USER"
        r_code = "ENABLE_LOCAL_USER" if zone == "LAN_NOI_BO" else "RESTORE_REMOTE_USER"
        actions.append({
            "code": code,
            "title": f"Tạm khóa tài khoản nghi ngờ ({u_info})",
            "command": f"net user \"{u_info}\" /active:no",
        })
        rollback_cmds.append({
            "code": r_code,
            "title": f"Mở khóa lại tài khoản ({u_info})",
            "command": f"net user \"{u_info}\" /active:yes",
        })

    guardrail_parts = []
    if not can_lock_u:
        guardrail_parts.append(u_info)
    elif role == "ADMIN":
        guardrail_parts.append("Tài khoản quản trị viên: ưu tiên phê duyệt thủ công trước khi khóa hoặc ngắt phiên")
    if skip_host_isolation:
        guardrail_parts.append("Máy đã được cô lập trước đó, bỏ qua lệnh tường lửa/ngắt phiên trùng lặp")

    return actions, rollback_cmds, (" • ".join(guardrail_parts) if guardrail_parts else None)



def _perimeter_iptables(ip_addr, action="block"):
    """Chặn / gỡ chặn IP từ xa tại tường lửa cửa ngõ Kali (không cần quyền trên máy remote)."""
    import ipaddress, subprocess
    ip_str = str(ip_addr or "").strip()
    try:
        ipaddress.IPv4Address(ip_str)
    except Exception:
        return False, f"IP không hợp lệ để chặn cửa ngõ: {ip_str}"
    if ip_str.startswith("127.") or ip_str == "192.168.164.137":
        return False, f"Bỏ qua chặn IP bảo vệ: {ip_str}"
    try:
        if action == "block":
            chk = subprocess.run(["sudo", "-n", "iptables", "-C", "INPUT", "-s", ip_str, "-j", "DROP"], capture_output=True)
            if chk.returncode != 0:
                r = subprocess.run(["sudo", "-n", "iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"], capture_output=True, text=True)
                if r.returncode != 0:
                    return False, f"iptables DROP lỗi: {r.stderr.strip()}"
            return True, f"Đã chặn cửa ngõ (iptables DROP) mọi kết nối từ {ip_str}"
        else:
            subprocess.run(["sudo", "-n", "iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"], capture_output=True, text=True)
            return True, f"Đã gỡ chặn cửa ngõ (iptables) cho {ip_str}"
    except Exception as exc:
        return False, f"Lỗi thực thi iptables: {exc}"


def _dispatch_wazuh_ar(agent_id, command_name, arguments=None):
    try:
        auth_resp = requests.post(
            f"{WAZUH_API_URL}/security/user/authenticate",
            auth=(WAZUH_API_USER, WAZUH_API_PASS),
            verify=False,
            timeout=8,
        )
        auth_resp.raise_for_status()
        token = auth_resp.json()["data"]["token"]

        ar_resp = requests.put(
            f"{WAZUH_API_URL}/active-response",
            params={"agents_list": str(agent_id)},
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"command": command_name, "arguments": arguments or []},
            verify=False,
            timeout=10,
        )
        return ar_resp.status_code == 200, f"HTTP {ar_resp.status_code}: {ar_resp.text[:160]}"
    except Exception as exc:
        return False, f"Lỗi gọi Wazuh API: {exc}"



def _parse_ts_local(ts_val):
    """Chuẩn hóa mốc thời gian (ISO/UTC hoặc local) về datetime cùng múi giờ LOCAL_TZ."""
    s = str(ts_val or "").strip()
    if not s:
        return None
    try:
        s_norm = s.replace("Z", "+00:00").replace(" ", "T")
        dt = datetime.fromisoformat(s_norm)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=LOCAL_TZ)
        return dt.astimezone(LOCAL_TZ)
    except Exception:
        return None


def execute_containment(case_obj, agent_id="N/A", agent_ip="", trigger_by="AUTO"):
    state = load_response_state()
    cid = case_obj["case_id"]
    agent = case_obj["agent"]
    user = case_obj["user"]
    role = _resolve_role(user)
    ag_norm = _norm_target(agent)
    us_norm = _norm_target(user)
    has_k1_hr = _case_has_high_risk_k1(case_obj)

    active_hosts, active_host_users, _, restored_host_ts, restored_host_user_ts = _get_active_and_restored_index()
    can_lock_u, _ = _can_lock_account(user)

    is_priv_review = (role in {"ADMIN", "SYSTEM"}) and (
        (role == "ADMIN" and not AUTO_RESPONSE_CONFIG.get("admin_auto_contain", False))
        or (role == "SYSTEM" and not AUTO_RESPONSE_CONFIG.get("system_auto_contain", False))
    )

    if trigger_by == "AUTO":
        if AUTO_RESPONSE_CONFIG.get("require_high_risk_k1_for_auto", True) and not has_k1_hr and not is_priv_review:
            return {
                "status": "SKIPPED_LOW_CONFIDENCE",
                "case_id": cid,
                "agent": agent,
                "user": user,
                "actions_executed": [],
            }
        if (ag_norm, us_norm) in active_host_users:
            return {
                "status": "SKIPPED_DUPLICATE",
                "case_id": cid,
                "agent": agent,
                "user": user,
                "actions_executed": [],
            }
        if ag_norm in active_hosts and not can_lock_u and not is_priv_review:
            return {
                "status": "SKIPPED_DUPLICATE",
                "case_id": cid,
                "agent": agent,
                "user": user,
                "actions_executed": [],
            }
        case_ts = str(case_obj.get("last_seen") or case_obj.get("end_time") or case_obj.get("timestamp") or "")
        ref_restored = restored_host_user_ts.get((ag_norm, us_norm)) or (restored_host_ts.get(ag_norm) if (not can_lock_u and not is_priv_review) else "")
        dt_case = _parse_ts_local(case_ts)
        dt_restored = _parse_ts_local(ref_restored)
        if dt_restored and dt_case and dt_case <= dt_restored:
            return {
                "status": "SKIPPED_AFTER_RESTORE",
                "case_id": cid,
                "agent": agent,
                "user": user,
                "actions_executed": [],
            }

    zone, zone_reason = detect_network_zone(agent, agent_ip)
    skip_host_iso = (trigger_by == "AUTO" and ag_norm in active_hosts)
    actions, rollback_cmds, guardrail_note = build_response_playbook(
        case_obj, zone, agent_ip, skip_host_isolation=skip_host_iso
    )
    mode = AUTO_RESPONSE_CONFIG.get("mode", "SIMULATION")

    # Phân tách rạch ròi: SYSTEM & ADMIN không tự động khóa/cô lập khi trigger_by="AUTO"
    need_approval = False
    approval_reason = ""
    if trigger_by == "AUTO":
        if role == "SYSTEM" and not AUTO_RESPONSE_CONFIG.get("system_auto_contain", False):
            need_approval = True
            approval_reason = "Tài khoản hệ thống: chặn tự cô lập dịch vụ hoặc tắt phiên — chờ quản trị viên xác minh."
        elif role == "ADMIN" and not AUTO_RESPONSE_CONFIG.get("admin_auto_contain", False):
            need_approval = True
            approval_reason = "Tài khoản quản trị viên: chặn tự khóa để tránh mất quyền quản trị — chờ phê duyệt thủ công."
        elif role == "UNKNOWN":
            need_approval = True
            approval_reason = "Không rõ tài khoản thực thi: chờ quản trị viên phê duyệt trước khi cô lập."

    if need_approval:
        existing_rec = (state.get("cases") or {}).get(cid)
        if existing_rec and existing_rec.get("status") == "PENDING_APPROVAL":
            return existing_rec
        for _k, _v in (state.get("cases") or {}).items():
            if (
                _v.get("status") == "PENDING_APPROVAL"
                and _norm_target(_v.get("agent")) == ag_norm
                and _norm_target(_v.get("user")) == us_norm
            ):
                return _v
        record = {
            "case_id": cid,
            "status": "PENDING_APPROVAL",
            "trigger_by": trigger_by,
            "mode": mode,
            "agent": agent,
            "agent_id": agent_id,
            "agent_ip": agent_ip or "N/A",
            "user": user,
            "user_role": role,
            "priority_tier": case_obj.get("priority_tier", ""),
            "priority_score": case_obj.get("priority_score", 0),
            "network_zone": zone,
            "zone_reason": zone_reason,
            "triggered_at": _now_str(),
            "restored_at": None,
            "restored_by": None,
            "restore_note": "",
            "guardrail_note": approval_reason,
            "actions_executed": [],
            "proposed_actions": actions,
            "rollback_plan": rollback_cmds,
            "dispatch_results": [{"mode": "GUARDRAIL", "ok": True, "detail": approval_reason}],
        }
        state["cases"][cid] = record
        save_response_state(state)
        _append_response_audit({
            "time": record["triggered_at"],
            "event": "APPROVAL_REQUIRED",
            "case_id": cid,
            "agent": agent,
            "user": user,
            "user_role": role,
            "zone": zone,
            "reason": approval_reason,
        })
        return record

    dispatch_results = []
    if mode == "WAZUH_API" and agent_id and agent_id != "N/A" and actions:
        ar_cmd = "!th-isolate-lan.cmd" if zone == "LAN_NOI_BO" else "!th-isolate-remote.cmd"
        ok, msg = _dispatch_wazuh_ar(agent_id, ar_cmd, [cid, user])
        dispatch_results.append({"mode": "WAZUH_API", "ok": ok, "detail": msg})
        if zone != "LAN_NOI_BO":
            _tgt_ip = locals().get("agent_ip") or locals().get("ip") or ""
            if _tgt_ip:
                p_ok, p_msg = _perimeter_iptables(_tgt_ip, "block")
                dispatch_results.append({"mode": "PERIMETER_IPTABLES", "ok": p_ok, "detail": p_msg})
    else:
        dispatch_results.append({
            "mode": mode,
            "ok": True,
            "detail": f"Đã thực thi {len(actions)} hành động ứng phó ({clean_vi_text(zone)})",
        })

    record = {
        "case_id": cid,
        "status": "ACTIVE_CONTAINMENT",
        "trigger_by": trigger_by,
        "mode": mode,
        "agent": agent,
        "agent_id": agent_id,
        "agent_ip": agent_ip or "N/A",
        "user": user,
        "user_role": role,
        "priority_tier": case_obj.get("priority_tier", ""),
        "priority_score": case_obj.get("priority_score", 0),
        "network_zone": zone,
        "zone_reason": zone_reason,
        "triggered_at": _now_str(),
        "restored_at": None,
        "restored_by": None,
        "restore_note": "",
        "guardrail_note": guardrail_note,
        "actions_executed": actions,
        "rollback_plan": rollback_cmds,
        "dispatch_results": dispatch_results,
    }

    state["cases"][cid] = record
    save_response_state(state)
    _append_response_audit({
        "time": record["triggered_at"],
        "event": "CONTAINMENT_EXECUTED",
        "case_id": cid,
        "agent": agent,
        "user": user,
        "user_role": role,
        "zone": zone,
        "trigger_by": trigger_by,
        "mode": mode,
        "actions": [a["code"] for a in actions],
    })
    return record


def rollback_containment(case_id, note="", admin_name="Admin"):
    cid = case_id.strip().upper()
    state = load_response_state()
    rec = state.get("cases", {}).get(cid)
    if not rec:
        return None, f"Không tìm thấy bản ghi ứng phó cho hồ sơ {cid}"
    if rec.get("status") == "RESTORED":
        return rec, None

    was_contained = (rec.get("status") == "ACTIVE_CONTAINMENT" and bool(rec.get("actions_executed")))
    mode = AUTO_RESPONSE_CONFIG.get("mode", "SIMULATION")
    restore_dispatch = []
    if not was_contained:
        restore_dispatch.append({
            "mode": "GUARDRAIL",
            "ok": True,
            "detail": "Hồ sơ đang chờ duyệt (chưa cô lập thực tế), đã đóng yêu cầu ứng phó.",
        })
    elif mode == "WAZUH_API" and rec.get("agent_id") not in {None, "", "N/A"}:
        ok, msg = _dispatch_wazuh_ar(rec["agent_id"], "!th-restore-host.cmd", [cid, rec["user"]])
        restore_dispatch.append({"mode": "WAZUH_API", "ok": ok, "detail": msg})
        _tgt_ip = rec.get("agent_ip") or rec.get("ip") or ""
        if _tgt_ip:
            p_ok, p_msg = _perimeter_iptables(_tgt_ip, "unblock")
            restore_dispatch.append({"mode": "PERIMETER_IPTABLES", "ok": p_ok, "detail": p_msg})
    else:
        restore_dispatch.append({
            "mode": "SIMULATION",
            "ok": True,
            "detail": f"Đã chạy {len(rec.get('rollback_plan', []))} lệnh mở khóa & khôi phục",
        })

    rec["status"] = "RESTORED"
    rec["restored_at"] = _now_str()
    rec["restored_by"] = admin_name
    rec["restore_note"] = (note or "").strip() or (
        "Quản trị viên xác nhận an toàn và mở khóa" if was_contained else "Quản trị viên xác nhận bỏ qua cảnh báo"
    )
    rec["restore_dispatch"] = restore_dispatch

    state["cases"][cid] = rec
    save_response_state(state)
    _append_response_audit({
        "time": rec["restored_at"],
        "event": "CONTAINMENT_RESTORED" if was_contained else "APPROVAL_DISMISSED",
        "case_id": cid,
        "agent": rec["agent"],
        "user": rec["user"],
        "zone": rec["network_zone"],
        "restored_by": admin_name,
        "note": rec["restore_note"],
    })
    return rec, None


def run_auto_response(result, records):
    state = load_response_state()
    if not AUTO_RESPONSE_CONFIG.get("enabled", True):
        return {"response_state": state, "newly_contained": []}

    agent_meta = {}
    for r in records:
        ag = r.get("agent")
        if ag and ag not in agent_meta:
            agent_meta[ag] = {
                "agent_id": r.get("agent_id", "N/A"),
                "agent_ip": r.get("agent_ip", ""),
            }
        elif ag and not agent_meta[ag].get("agent_ip") and r.get("agent_ip"):
            agent_meta[ag]["agent_ip"] = r.get("agent_ip", "")

    trigger_tiers = set(AUTO_RESPONSE_CONFIG.get("trigger_tiers", ("P1-KHẨN CẤP",)))
    newly_contained = []

    for c in result.get("prioritized_cases", []):
        cid = c["case_id"]
        val = c.get("validation") or {}
        if val.get("verdict") in {"BENIGN_ADMIN", "FALSE_POSITIVE"}:
            continue
        existing = state.get("cases", {}).get(cid)
        if existing and existing.get("status") != "RESTORED":
            continue
        role = _resolve_role(c.get("user"))
        allowed_tiers = (trigger_tiers | {"P2-CAO"}) if role in {"ADMIN", "SYSTEM"} else trigger_tiers
        if c.get("priority_tier") not in allowed_tiers:
            continue

        meta = agent_meta.get(c["agent"], {})
        rec = execute_containment(
            c,
            agent_id=meta.get("agent_id", "N/A"),
            agent_ip=meta.get("agent_ip", ""),
            trigger_by="AUTO",
        )
        if rec.get("status") == "ACTIVE_CONTAINMENT":
            newly_contained.append(rec)

    latest_state = load_response_state()
    return {
        "response_state": latest_state,
        "newly_contained": newly_contained,
    }

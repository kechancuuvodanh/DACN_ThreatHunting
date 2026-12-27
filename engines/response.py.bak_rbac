import ipaddress
import json
import os
from datetime import datetime

import requests
import urllib3

from config.settings import (
    AGENT_ZONE_FALLBACK,
    AUTO_RESPONSE_CONFIG,
    EVIDENCE_DIR,
    LOCAL_TZ,
    MANAGEMENT_SUBNET,
    RESPONSE_AUDIT_FILE,
    RESPONSE_STATE_FILE,
    WAZUH_API_PASS,
    WAZUH_API_URL,
    WAZUH_API_USER,
    WAZUH_MANAGER_IP,
)
from core.rbac import classify_account_role

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _now_str():
    return datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")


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
    with open(RESPONSE_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def _append_response_audit(entry):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    with open(RESPONSE_AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def detect_network_zone(agent_name, agent_ip=""):
    """Xác định máy thuộc cùng lớp mạng quản trị (LAN_NOI_BO) hay khác lớp mạng (REMOTE_NGOAI_MANG)."""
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
        desc = "Cấu hình lớp mạng nội bộ" if zone == "LAN_NOI_BO" else "Cấu hình máy từ xa (Remote)"
        return zone, desc

    if "remote" in (agent_name or "").lower():
        return "REMOTE_NGOAI_MANG", "Nhận diện máy từ xa theo tên thiết bị"
    return "LAN_NOI_BO", "Mặc định lớp mạng nội bộ"


def _can_lock_account(user_str):
    short_u = (user_str or "").strip().split("\\")[-1].lower()
    role = classify_account_role(user_str)
    if not short_u or short_u == "n/a" or role == "SYSTEM":
        return False, "Không khóa tài khoản hệ thống (SYSTEM)"
    if short_u in AUTO_RESPONSE_CONFIG.get("protected_users", ()):
        return False, f"Tài khoản '{short_u}' thuộc danh sách bất khả xâm phạm"
    return True, short_u


def build_response_playbook(case_obj, zone, agent_ip):
    """Sinh kế hoạch ứng phó & lệnh hoàn tác (Rollback) phù hợp với từng lớp mạng."""
    user = case_obj.get("user", "N/A")
    can_lock_u, u_info = _can_lock_account(user)
    actions = []
    rollback_cmds = []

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
        actions.append({
            "code": "LOCK_WORKSTATION",
            "title": "Khóa phiên màn hình máy trạm cục bộ",
            "command": "rundll32.exe user32.dll,LockWorkStation",
        })
        if can_lock_u:
            actions.append({
                "code": "DISABLE_LOCAL_USER",
                "title": f"Tạm khóa tài khoản nghi ngờ ({u_info})",
                "command": f"net user \"{u_info}\" /active:no",
            })
            rollback_cmds.append({
                "code": "ENABLE_LOCAL_USER",
                "title": f"Mở khóa lại tài khoản ({u_info})",
                "command": f"net user \"{u_info}\" /active:yes",
            })
    else:
        # REMOTE_NGOAI_MANG: Tuyệt đối giữ kênh quản trị từ xa để có thể mở khóa lại
        actions.append({
            "code": "REMOTE_SAFE_ISOLATION",
            "title": "Cô lập kiểu Remote (chặn C2/Internet, bảo toàn tuyến quản trị Wazuh)",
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
        actions.append({
            "code": "REMOTE_TERMINATE_SESSION",
            "title": "Ngắt phiên đăng nhập từ xa (Force Logoff) nhưng giữ Agent chạy",
            "command": "for /f \"skip=1 tokens=2\" %i in ('query session ^| findstr /i Active') do logoff %i",
        })
        if can_lock_u:
            actions.append({
                "code": "RESTRICT_REMOTE_USER",
                "title": f"Tạm khóa quyền đăng nhập tài khoản ({u_info})",
                "command": f"net user \"{u_info}\" /active:no",
            })
            rollback_cmds.append({
                "code": "RESTORE_REMOTE_USER",
                "title": f"Mở khóa lại tài khoản Remote ({u_info})",
                "command": f"net user \"{u_info}\" /active:yes",
            })

    return actions, rollback_cmds, (None if can_lock_u else u_info)


def _dispatch_wazuh_ar(agent_id, command_name, arguments=None):
    """Gửi lệnh thực thi thật qua Wazuh Manager Active Response API (khi bật mode=WAZUH_API)."""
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


def execute_containment(case_obj, agent_id="N/A", agent_ip="", trigger_by="AUTO"):
    state = load_response_state()
    cid = case_obj["case_id"]
    agent = case_obj["agent"]
    user = case_obj["user"]

    zone, zone_reason = detect_network_zone(agent, agent_ip)
    actions, rollback_cmds, guardrail_note = build_response_playbook(case_obj, zone, agent_ip)
    mode = AUTO_RESPONSE_CONFIG.get("mode", "SIMULATION")

    dispatch_results = []
    if mode == "WAZUH_API" and agent_id and agent_id != "N/A":
        ar_cmd = "!th-isolate-lan.cmd" if zone == "LAN_NOI_BO" else "!th-isolate-remote.cmd"
        ok, msg = _dispatch_wazuh_ar(agent_id, ar_cmd, [cid, user])
        dispatch_results.append({"mode": "WAZUH_API", "ok": ok, "detail": msg})
    else:
        dispatch_results.append({
            "mode": "SIMULATION",
            "ok": True,
            "detail": f"Đã thực thi mô phỏng {len(actions)} hành động ứng phó ({zone})",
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
        "zone": zone,
        "trigger_by": trigger_by,
        "mode": mode,
        "actions": [a["code"] for a in actions],
    })
    return record


def rollback_containment(case_id, note="", admin_name="Admin"):
    """Mở khóa / khôi phục lại mạng & tài khoản sau khi quản trị viên xác nhận không nguy hiểm."""
    cid = case_id.strip().upper()
    state = load_response_state()
    rec = state.get("cases", {}).get(cid)
    if not rec:
        return None, f"Không tìm thấy bản ghi ứng phó cho hồ sơ {cid}"
    if rec.get("status") == "RESTORED":
        return rec, None

    mode = AUTO_RESPONSE_CONFIG.get("mode", "SIMULATION")
    restore_dispatch = []
    if mode == "WAZUH_API" and rec.get("agent_id") not in {None, "", "N/A"}:
        ok, msg = _dispatch_wazuh_ar(rec["agent_id"], "!th-restore-host.cmd", [cid, rec["user"]])
        restore_dispatch.append({"mode": "WAZUH_API", "ok": ok, "detail": msg})
    else:
        restore_dispatch.append({
            "mode": "SIMULATION",
            "ok": True,
            "detail": f"Đã chạy {len(rec.get('rollback_plan', []))} lệnh mở khóa & khôi phục",
        })

    rec["status"] = "RESTORED"
    rec["restored_at"] = _now_str()
    rec["restored_by"] = admin_name
    rec["restore_note"] = (note or "").strip() or "Quản trị viên xác nhận an toàn và mở khóa"
    rec["restore_dispatch"] = restore_dispatch

    state["cases"][cid] = rec
    save_response_state(state)
    _append_response_audit({
        "time": rec["restored_at"],
        "event": "CONTAINMENT_RESTORED",
        "case_id": cid,
        "agent": rec["agent"],
        "user": rec["user"],
        "zone": rec["network_zone"],
        "restored_by": admin_name,
        "note": rec["restore_note"],
    })
    return rec, None


def run_auto_response(result, records):
    """Tự động kích hoạt ứng phó cho hồ sơ P1/P2 chưa từng xử lý và chưa xác nhận an toàn."""
    state = load_response_state()
    if not AUTO_RESPONSE_CONFIG.get("enabled", True):
        return {"response_state": state, "newly_contained": []}

    # Lấy agent_id và agent_ip mới nhất từ log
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

    trigger_tiers = set(AUTO_RESPONSE_CONFIG.get("trigger_tiers", ("P1-KHẨN CẤP", "P2-CAO")))
    newly_contained = []

    for c in result.get("prioritized_cases", []):
        cid = c["case_id"]
        val = c.get("validation") or {}
        # Bỏ qua nếu đã được admin xác nhận an toàn/cảnh báo sai
        if val.get("verdict") in {"BENIGN_ADMIN", "FALSE_POSITIVE"}:
            continue
        # Bỏ qua nếu đã có trạng thái ứng phó (đang khóa hoặc đã được admin mở khóa trước đó)
        if cid in state.get("cases", {}):
            continue
        if c.get("priority_tier") not in trigger_tiers:
            continue

        meta = agent_meta.get(c["agent"], {})
        rec = execute_containment(
            c,
            agent_id=meta.get("agent_id", "N/A"),
            agent_ip=meta.get("agent_ip", ""),
            trigger_by="AUTO",
        )
        newly_contained.append(rec)

    latest_state = load_response_state()
    return {
        "response_state": latest_state,
        "newly_contained": newly_contained,
    }


# --- BỘ LỌC CHỐNG ỨNG PHÓ TRÙNG LẶP V2 (THEO MÁY + TÀI KHOẢN + HÀNH ĐỘNG) ---
_SOAR_DEDUP_V2 = True

def _norm_target(val):
    return str(val or "").replace("\\\\", "\\").replace("\\", "\\").strip().lower()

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

_ORIG_BUILD_PLAYBOOK = build_response_playbook
_ORIG_EXECUTE_CONTAINMENT = execute_containment

def build_response_playbook(case_obj, zone, agent_ip):
    """Nếu máy đã bị cô lập sẵn, lược bỏ các lệnh cô lập mạng/khóa màn hình để không thực thi lặp."""
    playbook = _ORIG_BUILD_PLAYBOOK(case_obj, zone, agent_ip)
    ag = _norm_target((case_obj or {}).get("agent"))
    active_hosts, _, active_host_actions, _, _ = _get_active_and_restored_index()
    if ag in active_hosts and isinstance(playbook, dict):
        done_codes = active_host_actions.get(ag, set())
        host_level_keywords = ("ISOLAT", "LOCK_WORKSTATION", "TERMINATE_SESSION", "FIREWALL")
        for key in ("actions", "actions_executed"):
            if isinstance(playbook.get(key), list):
                playbook[key] = [
                    a for a in playbook[key]
                    if a.get("code") not in done_codes
                    and not any(k in str(a.get("code", "")).upper() for k in host_level_keywords)
                ]
    return playbook

def execute_containment(case_obj, agent_id="N/A", agent_ip="", trigger_by="AUTO"):
    """Chặn khóa/cô lập trùng khi máy hoặc tài khoản đã bị khóa, hoặc log cũ hơn mốc Mở khóa."""
    if trigger_by == "AUTO" and isinstance(case_obj, dict):
        ag = _norm_target(case_obj.get("agent"))
        us = _norm_target(case_obj.get("user"))
        active_hosts, active_host_users, _, restored_host_ts, restored_host_user_ts = _get_active_and_restored_index()

        # 1. Đã khóa đúng (máy, tài khoản) này rồi -> bỏ qua hoàn toàn
        if (ag, us) in active_host_users:
            return {"status": "SKIPPED_DUPLICATE", "case_id": case_obj.get("case_id", ""), "agent": case_obj.get("agent", ""), "user": case_obj.get("user", ""), "actions_executed": []}

        # 2. Máy đã bị cô lập sẵn và tài khoản mới không thể khóa (VD: SYSTEM) -> bỏ qua hoàn toàn
        if ag in active_hosts and not _can_lock_account(case_obj.get("user", "")):
            return {"status": "SKIPPED_DUPLICATE", "case_id": case_obj.get("case_id", ""), "agent": case_obj.get("agent", ""), "user": case_obj.get("user", ""), "actions_executed": []}

        # 3. Bỏ qua log cũ phát sinh trước thời điểm quản trị viên bấm Mở khóa (RESTORED)
        case_ts = str(case_obj.get("last_seen") or case_obj.get("end_time") or case_obj.get("timestamp") or "")
        ref_restored = restored_host_user_ts.get((ag, us)) or (restored_host_ts.get(ag) if not _can_lock_account(case_obj.get("user", "")) else "")
        if ref_restored and case_ts and case_ts <= ref_restored:
            return {"status": "SKIPPED_AFTER_RESTORE", "case_id": case_obj.get("case_id", ""), "agent": case_obj.get("agent", ""), "user": case_obj.get("user", ""), "actions_executed": []}

    return _ORIG_EXECUTE_CONTAINMENT(case_obj, agent_id=agent_id, agent_ip=agent_ip, trigger_by=trigger_by)

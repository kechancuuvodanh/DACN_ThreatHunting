import ipaddress
import json
import os
import re
from datetime import datetime, timedelta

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
from core.storage import exclusive, write_json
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


_STATE_BACKUP_FILE = RESPONSE_STATE_FILE + ".bak"


def _state_lock():
    return exclusive(RESPONSE_STATE_FILE + ".lock")


def load_response_state():
    """Đọc trạng thái khóa, tệp chính hỏng thì dùng bản sao gần nhất."""
    for path in (RESPONSE_STATE_FILE, _STATE_BACKUP_FILE):
        try:
            with open(path, "r", encoding="utf-8") as f:
                state = json.load(f)
            if isinstance(state.get("cases"), dict):
                return state
        except FileNotFoundError:
            continue
        except Exception as exc:
            print(f"[!] Không đọc được {path}: {exc}")
    return {"updated_at": None, "cases": {}}


def save_response_state(state):
    state["updated_at"] = _now_str()
    write_json(RESPONSE_STATE_FILE, state)
    write_json(_STATE_BACKUP_FILE, state)


def _append_response_audit(entry):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    with open(RESPONSE_AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def log_admin_action(event, operator, **details):
    """Ghi nhật ký thao tác của quản trị viên ngoài khóa/mở khóa."""
    _append_response_audit({"time": _now_str(), "event": event, "operator": operator, **details})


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
            # Tài khoản đã được xác nhận an toàn mà tái phạm thì phải xử lý như lần mới
            if not rec.get("release_requested"):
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
    import subprocess
    ip_str = str(ip_addr or "").strip()
    try:
        ipaddress.IPv4Address(ip_str)
    except Exception:
        return False, f"IP không hợp lệ để chặn cửa ngõ: {ip_str}"
    if ip_str.startswith("127.") or ip_str == WAZUH_MANAGER_IP:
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
            r = subprocess.run(["sudo", "-n", "iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"], capture_output=True, text=True)
            if r.returncode != 0 and "sudo" in r.stderr:  # Luật không tồn tại thì coi như đã gỡ
                return False, f"Chưa gỡ được chặn cửa ngõ: {r.stderr.strip()}"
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
        if ar_resp.status_code != 200:
            return False, f"Wazuh từ chối lệnh (HTTP {ar_resp.status_code})"
        # Wazuh vẫn trả HTTP 200 khi máy trạm mất kết nối, phải xem kết quả từng máy
        body = ar_resp.json()
        failed = (body.get("data") or {}).get("failed_items") or []
        if body.get("error") or failed:
            reason = ((failed[0].get("error") or {}).get("message") if failed else "") or body.get("message") or "không rõ lý do"
            return False, f"Máy trạm chưa nhận được lệnh: {reason}"
        return True, "Wazuh đã chuyển lệnh tới máy trạm"
    except requests.exceptions.HTTPError as exc:
        return False, f"Wazuh từ chối đăng nhập (HTTP {exc.response.status_code}), kiểm tra WAZUH_API_PASS"
    except requests.exceptions.RequestException as exc:
        return False, f"Không kết nối được Wazuh ({type(exc).__name__})"
    except Exception as exc:
        return False, f"Wazuh trả về dữ liệu không đọc được ({type(exc).__name__})"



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


def _too_many_auto_hosts(state, ag_norm):
    """Đã tự khóa quá nhiều máy trong thời gian ngắn, nhiều khả năng luật đang báo sai."""
    since = (datetime.now(LOCAL_TZ) - timedelta(minutes=AUTO_RESPONSE_CONFIG["auto_window_minutes"])).strftime("%Y-%m-%d %H:%M:%S")
    hosts = {
        _norm_target(r.get("agent")) for r in state["cases"].values()
        if r.get("trigger_by") == "AUTO" and r.get("status") == "ACTIVE_CONTAINMENT"
        and str(r.get("triggered_at") or "") >= since
    }
    return ag_norm not in hosts and len(hosts) >= AUTO_RESPONSE_CONFIG["auto_max_hosts"]


def execute_containment(case_obj, agent_id="N/A", agent_ip="", trigger_by="AUTO", operator="", current_ids=None):
    """current_ids: mã các hồ sơ của lần quét này, để nhận ra yêu cầu duyệt trỏ tới hồ sơ không còn nữa."""
    with _state_lock():
        return _execute_containment(case_obj, agent_id, agent_ip, trigger_by, operator, current_ids)


def _drop_replaced_pending(state, case_obj, current_ids=()):
    """Bỏ yêu cầu duyệt cũ của cùng tài khoản khi hồ sơ mới đã thay thế nó."""
    for cid, rec in list(state["cases"].items()):
        if (
            rec.get("status") == "PENDING_APPROVAL" and not _is_holding(rec)
            and cid != case_obj["case_id"] and cid not in current_ids
            and _norm_target(rec.get("agent")) == _norm_target(case_obj["agent"])
            and _norm_target(rec.get("user")) == _norm_target(case_obj["user"])
        ):
            del state["cases"][cid]
            _append_response_audit({
                "time": _now_str(), "event": "APPROVAL_REPLACED", "case_id": cid,
                "agent": rec.get("agent"), "user": rec.get("user"), "replaced_by": case_obj["case_id"],
            })


def _execute_containment(case_obj, agent_id, agent_ip, trigger_by, operator, current_ids):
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
        # Dùng lúc có dấu hiệu nguy hiểm, để việc bình thường sau khi mở khóa không làm khóa lại
        case_ts = str(case_obj.get("last_high_risk_at") or case_obj.get("last_seen") or case_obj.get("end_time") or case_obj.get("timestamp") or "")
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
        elif case_obj.get("chain_kind"):
            need_approval = True
            approval_reason = (
                "Nghi tấn công chậm: các dấu hiệu cách xa nhau nên chưa chắc cùng một cuộc tấn công — "
                "chờ quản trị viên xác minh trước khi cô lập."
                if case_obj["chain_kind"] == "SLOW" else
                "Mới có một kỹ thuật nguy hiểm và dễ nhầm với việc hợp lệ — chờ quản trị viên xác minh trước khi cô lập."
            )
        elif _too_many_auto_hosts(state, ag_norm):
            need_approval = True
            approval_reason = (
                f"Đã tự khóa {AUTO_RESPONSE_CONFIG['auto_max_hosts']} máy trong {AUTO_RESPONSE_CONFIG['auto_window_minutes']} phút: "
                "tạm dừng tự khóa để tránh khóa nhầm hàng loạt, chờ quản trị viên phê duyệt."
            )

    if need_approval:
        existing_rec = (state.get("cases") or {}).get(cid)
        if existing_rec and existing_rec.get("status") == "PENDING_APPROVAL":
            return existing_rec
        if current_ids is not None:
            _drop_replaced_pending(state, case_obj, current_ids)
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
    sent_ok, sent_msg, command_sent, perimeter_blocked = True, "", False, False
    if mode == "WAZUH_API" and agent_id in {None, "", "N/A"}:
        sent_ok, sent_msg = False, "Chưa biết mã máy trạm trong Wazuh"
        dispatch_results.append({"mode": "WAZUH_API", "ok": False, "detail": sent_msg})
    elif mode == "WAZUH_API" and actions:
        ar_cmd = "!th-isolate-lan.cmd" if zone == "LAN_NOI_BO" else "!th-isolate-remote.cmd"
        sent_ok, sent_msg = _dispatch_wazuh_ar(agent_id, ar_cmd, [cid, user])
        command_sent = True
        dispatch_results.append({"mode": "WAZUH_API", "ok": sent_ok, "detail": sent_msg})
        # Lớp chặn này độc lập với máy trạm: agent bị tắt thì vẫn chặn được
        if zone != "LAN_NOI_BO" and agent_ip:
            p_ok, p_msg = _perimeter_iptables(agent_ip, "block")
            dispatch_results.append({"mode": "PERIMETER_IPTABLES", "ok": p_ok, "detail": p_msg})
            perimeter_blocked = p_ok
            if not p_ok:
                guardrail_note = " • ".join(x for x in (guardrail_note, p_msg) if x)
    else:
        dispatch_results.append({
            "mode": mode,
            "ok": True,
            "detail": f"Đã thực thi {len(actions)} hành động ứng phó ({clean_vi_text(zone)})",
        })

    prev = state["cases"].get(cid) or {}
    attempts = (prev.get("attempts", 0) if prev.get("dispatch_failed") else 0) + 1
    if not sent_ok:
        guardrail_note = f"CÔ LẬP THẤT BẠI (lần {attempts}): {sent_msg}. Máy có thể chưa bị khóa, bấm Cô lập để thử lại."
        if perimeter_blocked:
            guardrail_note += " Đã chặn IP của máy tại cửa ngõ Kali."

    record = {
        "case_id": cid,
        "status": "ACTIVE_CONTAINMENT" if sent_ok else "PENDING_APPROVAL",
        "dispatch_failed": not sent_ok,
        "command_sent": command_sent,
        "attempts": attempts,
        "operator": operator,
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
        "actions_executed": actions if sent_ok else [],
        "proposed_actions": [] if sent_ok else actions,
        "rollback_plan": rollback_cmds,
        "dispatch_results": dispatch_results,
    }

    state["cases"][cid] = record
    if sent_ok:
        _drop_replaced_pending(state, case_obj)
    save_response_state(state)
    _append_response_audit({
        "time": record["triggered_at"],
        "event": "CONTAINMENT_EXECUTED" if sent_ok else "CONTAINMENT_FAILED",
        "case_id": cid,
        "agent": agent,
        "user": user,
        "user_role": role,
        "zone": zone,
        "trigger_by": trigger_by,
        "operator": operator,
        "mode": mode,
        "actions": [a["code"] for a in actions],
        "detail": sent_msg,
    })
    return record


def _is_holding(rec):
    """Máy của hồ sơ này đang bị khóa, hoặc có thể đã bị khóa dù Wazuh báo lỗi."""
    return rec.get("status") == "ACTIVE_CONTAINMENT" or bool(rec.get("dispatch_failed") and rec.get("command_sent"))


def rollback_containment(case_id, note="", admin_name="Admin"):
    with _state_lock():
        return _rollback_containment(case_id, note, admin_name)


def _rollback_containment(case_id, note, admin_name):
    cid = case_id.strip().upper()
    state = load_response_state()
    rec = state["cases"].get(cid)
    if not rec:
        return None, f"Không tìm thấy bản ghi ứng phó cho hồ sơ {cid}"
    if rec.get("status") == "RESTORED":
        return rec, None

    note = (note or "").strip()
    was_contained = _is_holding(rec)
    dispatch = []
    released = [rec]
    if was_contained:
        same_host = [
            r for r in state["cases"].values()
            if r is not rec and _is_holding(r) and _norm_target(r.get("agent")) == _norm_target(rec.get("agent"))
        ]
        waiting = [r["case_id"] for r in same_host if not r.get("release_requested")]
        if waiting:
            # Lệnh mở khóa gỡ chặn mạng cả máy, nên phải chờ mọi hồ sơ trên máy được xác nhận
            message = f"Đã xác nhận {cid} an toàn. Máy {rec['agent']} vẫn bị khóa vì còn hồ sơ {', '.join(waiting)} chưa xử lý."
            rec.update(release_requested=True, release_note=note, release_by=admin_name, guardrail_note=message)
            save_response_state(state)
            _append_response_audit({
                "time": _now_str(), "event": "RELEASE_REQUESTED", "case_id": cid,
                "agent": rec["agent"], "user": rec["user"], "restored_by": admin_name, "waiting_for": waiting,
            })
            return {**rec, "message": message}, None

        released += same_host
        ok, dispatch = _send_restore(released)
        if not ok:
            reason = "; ".join(d["detail"] for d in dispatch if not d["ok"])
            _append_response_audit({
                "time": _now_str(), "event": "RESTORE_FAILED", "case_id": cid,
                "agent": rec["agent"], "user": rec["user"], "restored_by": admin_name, "detail": reason,
            })
            return None, f"Mở khóa {cid} thất bại: {reason}. Máy vẫn đang bị khóa, hãy thử lại."
    else:
        dispatch.append({
            "mode": "GUARDRAIL", "ok": True,
            "detail": "Hồ sơ đang chờ duyệt (chưa cô lập thực tế), đã đóng yêu cầu ứng phó.",
        })

    default_note = "Quản trị viên xác nhận an toàn và mở khóa" if was_contained else "Quản trị viên xác nhận bỏ qua cảnh báo"
    for r in released:
        r.update(
            status="RESTORED",
            dispatch_failed=False,
            restored_at=_now_str(),
            restored_by=r.pop("release_by", None) or admin_name,
            restore_note=(r.pop("release_note", "") if r is not rec else note) or default_note,
            restore_dispatch=dispatch,
        )
        r.pop("release_requested", None)
        _append_response_audit({
            "time": r["restored_at"],
            "event": "CONTAINMENT_RESTORED" if was_contained else "APPROVAL_DISMISSED",
            "case_id": r["case_id"],
            "agent": r["agent"],
            "user": r["user"],
            "zone": r["network_zone"],
            "restored_by": r["restored_by"],
            "note": r["restore_note"],
        })
    save_response_state(state)
    return rec, None


def _send_restore(records):
    """Gửi lệnh mở khóa cho từng tài khoản trên máy, báo thất bại nếu có lệnh nào lỗi."""
    real = [r for r in records if r.get("mode") == "WAZUH_API" and r.get("agent_id") not in {None, "", "N/A"}]
    if not real:
        return True, [{"mode": "SIMULATION", "ok": True, "detail": "Khóa mô phỏng, không cần gửi lệnh mở khóa"}]
    if AUTO_RESPONSE_CONFIG.get("mode") != "WAZUH_API":
        return False, [{"mode": "GUARDRAIL", "ok": False, "detail": "Máy bị khóa bằng lệnh thật nhưng hệ thống đang ở chế độ mô phỏng, hãy đặt RESPONSE_MODE=WAZUH_API"}]

    results, done = [], set()
    for r in real:
        if _norm_target(r["user"]) in done:
            continue
        done.add(_norm_target(r["user"]))
        ok, msg = _dispatch_wazuh_ar(r["agent_id"], "!th-restore-host.cmd", [r["case_id"], r["user"]])
        results.append({"mode": "WAZUH_API", "ok": ok, "detail": msg})
    if not all(x["ok"] for x in results):
        return False, results  # Giữ lớp chặn cửa ngõ cho tới khi máy trạm mở khóa được
    for ip in {r.get("agent_ip") for r in real if r.get("network_zone") != "LAN_NOI_BO"} - {None, "", "N/A"}:
        ok, msg = _perimeter_iptables(ip, "unblock")
        results.append({"mode": "PERIMETER_IPTABLES", "ok": ok, "detail": msg})
    return all(x["ok"] for x in results), results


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
    current_ids = {c["case_id"] for c in result.get("prioritized_cases", [])}

    for c in result.get("prioritized_cases", []):
        cid = c["case_id"]
        val = c.get("validation") or {}
        if val.get("verdict") in {"BENIGN_ADMIN", "FALSE_POSITIVE"}:
            continue
        existing = state.get("cases", {}).get(cid)
        can_retry = existing and existing.get("dispatch_failed") and existing.get("trigger_by") == "AUTO" \
            and existing.get("attempts", 0) < AUTO_RESPONSE_CONFIG["auto_max_attempts"]
        if existing and existing.get("status") != "RESTORED" and not can_retry:
            continue
        role = _resolve_role(c.get("user"))
        allowed_tiers = (trigger_tiers | {"P2-CAO"}) if role in {"ADMIN", "SYSTEM"} or c.get("chain_kind") == "SLOW" else trigger_tiers
        if c.get("priority_tier") not in allowed_tiers:
            continue

        meta = agent_meta.get(c["agent"], {})
        rec = execute_containment(
            c,
            agent_id=meta.get("agent_id", "N/A"),
            agent_ip=meta.get("agent_ip", ""),
            trigger_by="AUTO",
            current_ids=current_ids,
        )
        if rec.get("status") == "ACTIVE_CONTAINMENT":
            newly_contained.append(rec)

    latest_state = load_response_state()
    return {
        "response_state": latest_state,
        "newly_contained": newly_contained,
    }

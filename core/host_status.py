import json
import os
import re
import time
from collections import defaultdict
from datetime import datetime

import requests
import urllib3

import config.settings as _settings
from config.settings import (
    AGENT_ZONE_FALLBACK,
    ASSET_CRITICALITY,
    DEFAULT_ASSET_CRITICALITY,
    EVIDENCE_DIR,
    LOCAL_TZ,
)
from core.parser import normalize_baseline, unescape_log_text
from core.rbac import classify_account_role, role_label_vn
from core.storage import write_json
from engines.response import detect_network_zone

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_resp_cfg = getattr(_settings, "RESPONSE_CONFIG", {}) or {}
WAZUH_API_URL = getattr(_settings, "WAZUH_API_URL", _resp_cfg.get("wazuh_api_url", "https://192.168.164.137:55000"))
WAZUH_API_USER = getattr(_settings, "WAZUH_API_USER", _resp_cfg.get("wazuh_api_user", "wazuh-wui"))
WAZUH_API_PASS = getattr(_settings, "WAZUH_API_PASS", _resp_cfg.get("wazuh_api_pass", ""))

HOST_USERS_HISTORY_FILE = os.path.join(EVIDENCE_DIR, "host_users_history.json")
PRESENCE_LIVE_FILE = os.path.join(EVIDENCE_DIR, "presence_live.json")

ACTIVE_USER_WINDOW_MINUTES = 10
FALLBACK_IDLE_WINDOW_MINUTES = 15
PRESENCE_IDLE_THRESHOLD_SEC = 60  # Không đụng chuột/phím quá 60 giây -> Treo máy
PRESENCE_STALE_SEC = 25           # Quá 25 giây không nhận nhịp tim phiên user -> Treo máy

_AGENT_API_CACHE = {"ts": 0.0, "agents": {}, "ok": False, "error": ""}


def _fetch_wazuh_agents_status(cache_ttl=3):
    """Lấy trạng thái kết nối trực tiếp (active/disconnected) của các Agent từ Wazuh Manager API."""
    now_ts = time.time()
    if now_ts - _AGENT_API_CACHE["ts"] < cache_ttl:
        return _AGENT_API_CACHE["agents"], _AGENT_API_CACHE["ok"]

    try:
        auth_resp = requests.post(
            f"{WAZUH_API_URL}/security/user/authenticate",
            auth=(WAZUH_API_USER, WAZUH_API_PASS),
            verify=False,
            timeout=3,
        )
        auth_resp.raise_for_status()
        token = auth_resp.json()["data"]["token"]

        ag_resp = requests.get(
            f"{WAZUH_API_URL}/agents",
            params={"limit": 500},
            headers={"Authorization": f"Bearer {token}"},
            verify=False,
            timeout=3,
        )
        ag_resp.raise_for_status()
        items = ag_resp.json().get("data", {}).get("affected_items", [])

        agents_map = {}
        for it in items:
            if str(it.get("id", "")) == "000":
                continue
            name = it.get("name")
            if not name:
                continue
            agents_map[name] = {
                "id": str(it.get("id", "N/A")),
                "ip": it.get("ip", ""),
                "status": (it.get("status") or "").lower(),
                "last_keep_alive": it.get("lastKeepAlive", ""),
            }

        _AGENT_API_CACHE.update({"ts": now_ts, "agents": agents_map, "ok": True, "error": ""})
        return agents_map, True
    except Exception as exc:
        _AGENT_API_CACHE.update({"ts": now_ts, "agents": {}, "ok": False, "error": str(exc)})
        return {}, False


def _load_presence_live():
    if not os.path.exists(PRESENCE_LIVE_FILE):
        return {}
    try:
        with open(PRESENCE_LIVE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _load_user_history():
    if not os.path.exists(HOST_USERS_HISTORY_FILE):
        return {}
    try:
        with open(HOST_USERS_HISTORY_FILE, "r", encoding="utf-8") as f:
            history = json.load(f)
    except Exception:
        return {}

    # Bản ghi cũ lưu WIN10\\\\TTT, gộp về WIN10\\TTT để một tài khoản không hiện hai lần
    for agent, users in history.items():
        merged = {}
        for name, info in users.items():
            name = unescape_log_text(name)
            info = {**info, "user": name}
            old = merged.get(name)
            if old:
                newer, older = (info, old) if info.get("last_seen", "") >= old.get("last_seen", "") else (old, info)
                info = {**newer, "total_events": newer.get("total_events", 0) + older.get("total_events", 0)}
                first = [x for x in (newer.get("first_seen"), older.get("first_seen")) if x]
                if first:
                    info["first_seen"] = min(first)
            merged[name] = info
        history[agent] = merged
    return history


def _save_user_history(history):
    write_json(HOST_USERS_HISTORY_FILE, history)


def _minutes_since(ts_str, now_dt):
    if not ts_str:
        return None
    try:
        dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=LOCAL_TZ)
        return max(0, int((now_dt - dt).total_seconds() // 60))
    except Exception:
        return None


def collect_agent_telemetry(records):
    """Tổng hợp trạng thái từng máy và cập nhật lịch sử đăng nhập các tài khoản."""
    history = _load_user_history()
    stats = {}

    for r in records:
        ag = r.get("agent")
        if not ag or ag == "Unknown":
            continue

        item = stats.get(ag)
        if not item:
            item = {
                "agent": ag,
                "agent_id": r.get("agent_id", "N/A"),
                "agent_ip": r.get("agent_ip", ""),
                "event_count": 0,
                "last_seen": None,
                "event_ids": set(),
                "user_sessions": {},
            }
            stats[ag] = item

        item["event_count"] += 1
        if (not item["agent_id"] or item["agent_id"] == "N/A") and r.get("agent_id") not in {None, "", "N/A"}:
            item["agent_id"] = r.get("agent_id")
        if not item["agent_ip"] and r.get("agent_ip"):
            item["agent_ip"] = r.get("agent_ip")

        eid = r.get("event_id")
        if eid:
            item["event_ids"].add(str(eid))

        dt = r.get("dt")
        ts_str = dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None
        if ts_str and (not item["last_seen"] or ts_str > item["last_seen"]):
            item["last_seen"] = ts_str

        user = (r.get("user") or "").strip()
        if not user or user == "N/A":
            path_hint = r.get("target_filename") or r.get("image") or r.get("process") or ""
            m = re.search(r"(?i)\\users\\([^\\]+)\\", path_hint)
            if m and m.group(1).lower() not in {"public", "default", "default user", "all users"}:
                user = m.group(1)

        role = classify_account_role(user)
        if user and user != "N/A" and role not in {"SYSTEM", "UNKNOWN"}:
            logon_id = (r.get("logon_id") or "").strip()
            sess = item["user_sessions"].get(user)
            if not sess:
                sess = {
                    "user": user,
                    "role": role,
                    "last_seen": ts_str or "",
                    "first_seen": ts_str or "",
                    "logon_id": logon_id,
                    "event_count": 0,
                }
                item["user_sessions"][user] = sess
            sess["event_count"] += 1
            if ts_str:
                if not sess["last_seen"] or ts_str > sess["last_seen"]:
                    sess["last_seen"] = ts_str
                    if logon_id:
                        sess["logon_id"] = logon_id
                if not sess["first_seen"] or ts_str < sess["first_seen"]:
                    sess["first_seen"] = ts_str

            ag_hist = history.setdefault(ag, {})
            h_entry = ag_hist.get(user)
            if not h_entry:
                ag_hist[user] = {
                    "user": user,
                    "role": role,
                    "first_seen": ts_str or "",
                    "last_seen": ts_str or "",
                    "logon_id": logon_id,
                    "total_events": 1,
                }
            else:
                h_entry["role"] = role
                h_entry["total_events"] = max(h_entry.get("total_events", 0), sess["event_count"])
                if ts_str:
                    if not h_entry.get("last_seen") or ts_str > h_entry["last_seen"]:
                        h_entry["last_seen"] = ts_str
                        if logon_id:
                            h_entry["logon_id"] = logon_id
                    if not h_entry.get("first_seen") or ts_str < h_entry["first_seen"]:
                        h_entry["first_seen"] = ts_str

    _save_user_history(history)

    result = {}
    for ag, item in stats.items():
        sorted_users = sorted(
            item["user_sessions"].values(),
            key=lambda u: u.get("last_seen", ""),
            reverse=True,
        )
        result[ag] = {
            "agent": ag,
            "agent_id": item["agent_id"],
            "agent_ip": item["agent_ip"],
            "event_count": item["event_count"],
            "last_seen": item["last_seen"],
            "event_ids": sorted(item["event_ids"], key=lambda x: int(x) if x.isdigit() else 999),
            "users": [u["user"] for u in sorted_users[:5]],
            "user_sessions": item["user_sessions"],
        }
    return result


def build_monitored_hosts_view(evidence, cases_index, response_state, baseline_profile=None):
    """Ghép trạng thái Wazuh API 55000 + tín hiệu chuột/bàn phím Windows thành 3 trạng thái rõ ràng."""
    now_dt = datetime.now(LOCAL_TZ)
    now_epoch = time.time()
    monitored_raw = (evidence or {}).get("monitored_agents") or {}
    by_agent_counts = ((evidence or {}).get("telemetry_breakdown") or {}).get("by_agent") or {}
    base_agents = (normalize_baseline(baseline_profile) or {}).get("agents") or {}
    resp_cases = (response_state or {}).get("cases") or {}
    all_cases = (cases_index or {}).get("cases") or []
    persisted_history = _load_user_history()
    live_agents, wazuh_api_ok = _fetch_wazuh_agents_status()
    presence_map = _load_presence_live()

    all_hosts = (
        set(live_agents.keys())
        | set(monitored_raw.keys())
        | set(by_agent_counts.keys())
        | set(base_agents.keys())
        | set(persisted_history.keys())
        | set(AGENT_ZONE_FALLBACK.keys())
        | set(ASSET_CRITICALITY.keys())
    )
    all_hosts.discard("Unknown")

    cases_by_host = defaultdict(list)
    for c in all_cases:
        cases_by_host[c.get("agent", "")].append(c)

    locked_by_host = defaultdict(list)
    for r in resp_cases.values():
        if r.get("status") == "ACTIVE_CONTAINMENT":
            locked_by_host[r.get("agent", "")].append(r)

    tier_rank = {"P1-KHẨN CẤP": 4, "P2-CAO": 3, "P3-TRUNG BÌNH": 2, "P4-THẤP": 1}
    hosts_list = []

    for ag in sorted(all_hosts):
        raw = monitored_raw.get(ag, {})
        live = live_agents.get(ag, {})
        ev_count = raw.get("event_count", by_agent_counts.get(ag, 0))
        agent_ip = raw.get("agent_ip") or live.get("ip", "")
        agent_id = raw.get("agent_id") if raw.get("agent_id") not in {None, "", "N/A"} else live.get("id", "N/A")
        last_seen = raw.get("last_seen")
        eids = raw.get("event_ids", [])

        merged_users = {}
        for u_name, u_info in (persisted_history.get(ag) or {}).items():
            merged_users[u_name] = {
                "user": u_name,
                "role": u_info.get("role") or classify_account_role(u_name),
                "last_seen": u_info.get("last_seen", ""),
                "first_seen": u_info.get("first_seen", ""),
                "logon_id": u_info.get("logon_id", ""),
                "event_count": u_info.get("total_events", 0),
                "source": "Lịch sử Sysmon",
            }

        for u_name, u_info in (raw.get("user_sessions") or {}).items():
            cur = merged_users.get(u_name)
            if not cur or (u_info.get("last_seen", "") >= cur.get("last_seen", "")):
                merged_users[u_name] = {
                    "user": u_name,
                    "role": u_info.get("role") or classify_account_role(u_name),
                    "last_seen": u_info.get("last_seen", ""),
                    "first_seen": (cur.get("first_seen") if cur and cur.get("first_seen") else u_info.get("first_seen", "")),
                    "logon_id": u_info.get("logon_id") or (cur.get("logon_id", "") if cur else ""),
                    "event_count": u_info.get("event_count", 0),
                    "source": "Chu kỳ hiện tại",
                }

        for up_key, cnt in (base_agents.get(ag, {}).get("known_user_procs") or {}).items():
            if " -> " not in up_key:
                continue
            u_name = up_key.split(" -> ", 1)[0].strip()
            role = classify_account_role(u_name)
            if not u_name or u_name == "N/A" or role in {"SYSTEM", "UNKNOWN"}:
                continue
            if u_name not in merged_users:
                merged_users[u_name] = {
                    "user": u_name,
                    "role": role,
                    "last_seen": "",
                    "first_seen": "",
                    "logon_id": "",
                    "event_count": cnt,
                    "source": "Baseline lịch sử",
                }

        user_history = []
        active_users = []
        for u_obj in merged_users.values():
            u_mins = _minutes_since(u_obj["last_seen"], now_dt)
            is_active = u_mins is not None and u_mins <= ACTIVE_USER_WINDOW_MINUTES
            entry = {
                "user": u_obj["user"],
                "role": u_obj["role"],
                "role_vn": role_label_vn(u_obj["role"]),
                "is_active": is_active,
                "status_label": "Đang sử dụng" if is_active else "Đã từng đăng nhập",
                "last_seen": u_obj["last_seen"] or "Ghi nhận trong Baseline",
                "last_seen_sort": u_obj["last_seen"] or "",
                "minutes_ago": u_mins,
                "logon_id": u_obj["logon_id"] or "--",
                "event_count": u_obj["event_count"],
                "source": u_obj["source"],
            }
            user_history.append(entry)
            if is_active:
                active_users.append(entry)

        user_history.sort(key=lambda u: (1 if u["is_active"] else 0, u["last_seen_sort"]), reverse=True)
        active_users.sort(key=lambda u: u["last_seen_sort"], reverse=True)

        any_log_mins = _minutes_since(last_seen, now_dt)
        has_active_user = len(active_users) > 0
        wazuh_status = live.get("status", "")

        pres = presence_map.get(ag)
        if not pres:
            for p_item in presence_map.values():
                if (p_item.get("agent") or "").lower() == ag.lower() or (agent_ip and p_item.get("ip") == agent_ip):
                    pres = p_item
                    break
        pres_fresh = bool(pres and (now_epoch - float(pres.get("ts", 0)) <= PRESENCE_STALE_SEC))

        # --- LOGIC 3 TRẠNG THÁI (WAZUH API 55000 + CHUỘT/BÀN PHÍM WINDOWS) ---
        if wazuh_api_ok and wazuh_status:
            if wazuh_status != "active":
                status_code = "OFFLINE"
                status_label = "Tắt máy / Mất kết nối"
            elif pres_fresh:
                if pres.get("screen_locked") or int(pres.get("idle_seconds", 0)) >= PRESENCE_IDLE_THRESHOLD_SEC:
                    status_code = "IDLE"
                    status_label = "Đang treo máy"
                else:
                    status_code = "ONLINE"
                    status_label = "Đang hoạt động"
            elif has_active_user:
                status_code = "ONLINE"
                status_label = "Đang hoạt động"
            else:
                status_code = "IDLE"
                status_label = "Đang treo máy"
        else:
            if pres_fresh:
                if pres.get("screen_locked") or int(pres.get("idle_seconds", 0)) >= PRESENCE_IDLE_THRESHOLD_SEC:
                    status_code = "IDLE"
                    status_label = "Đang treo máy"
                else:
                    status_code = "ONLINE"
                    status_label = "Đang hoạt động"
            elif has_active_user:
                status_code = "ONLINE"
                status_label = "Đang hoạt động"
            elif any_log_mins is not None and any_log_mins <= FALLBACK_IDLE_WINDOW_MINUTES:
                status_code = "IDLE"
                status_label = "Đang treo máy"
            else:
                status_code = "OFFLINE"
                status_label = "Tắt máy / Mất kết nối"

        zone, zone_reason = detect_network_zone(ag, agent_ip)
        asset_ctx = ASSET_CRITICALITY.get(ag, DEFAULT_ASSET_CRITICALITY)
        host_cases = cases_by_host.get(ag, [])
        host_locks = locked_by_host.get(ag, [])

        max_tier = "Bình thường"
        if host_cases:
            top_case = max(host_cases, key=lambda x: tier_rank.get(x.get("priority_tier", ""), 0))
            max_tier = top_case.get("priority_tier", "P4-THẤP")

        hosts_list.append({
            "agent": ag,
            "agent_id": agent_id,
            "agent_ip": agent_ip or "Chưa ghi nhận IP",
            "network_zone": zone,
            "zone_reason": zone_reason,
            "asset_tier": asset_ctx.get("tier", "Standard"),
            "status_code": status_code,
            "status_label": status_label,
            "wazuh_agent_status": wazuh_status or "fallback_sysmon",
            "last_seen": last_seen or "Chưa có log trong cửa sổ quét",
            "minutes_ago": any_log_mins,
            "event_count": ev_count,
            "event_ids": eids,
            "active_users": active_users,
            "user_history": user_history,
            "cases_count": len(host_cases),
            "max_tier": max_tier,
            "is_locked": bool(host_locks),
            "locked_cases": [lk.get("case_id") for lk in host_locks],
            "has_baseline": ag in base_agents,
        })

    order = {"ONLINE": 0, "IDLE": 1, "OFFLINE": 2}
    hosts_list.sort(key=lambda h: (order.get(h["status_code"], 9), -h["event_count"], h["agent"]))
    return hosts_list

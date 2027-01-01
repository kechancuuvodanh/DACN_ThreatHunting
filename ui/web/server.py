#!/usr/bin/env python3
import base64
import hmac
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
os.chdir(PROJECT_ROOT)

from config.settings import (
    AUDIT_LOG_FILE,
    BASELINE_FILE,
    AUTO_RESPONSE_CONFIG,
    CASES_DIR,
    CASES_INDEX_FILE,
    DASHBOARD_PASSWORD,
    DASHBOARD_USER,
    EVIDENCE_DIR,
    LATEST_EVIDENCE_FILE,
    LOCAL_TZ,
    RESPONSE_AUDIT_FILE,
    VALIDATION_FILE,
)
from core.host_status import PRESENCE_LIVE_FILE, build_monitored_hosts_view
from core.service import rebuild_baseline, run_hunting_cycle
from core.storage import exclusive, write_json
from engines.response import (
    execute_containment,
    load_response_state,
    log_admin_action,
    rollback_containment,
)

HUNT_LOCK = threading.Lock()
HUNT_STATUS = {"last_success": None, "last_error": "", "failed_count": 0}
HUNT_ERROR_LOG = os.path.join(EVIDENCE_DIR, "hunt_errors.log")
MAX_BODY_BYTES = 1024 * 1024
INDEX_HTML_PATH = os.path.join(PROJECT_ROOT, "ui", "web", "index.html")


def _read_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _read_recent_jsonl(path, limit=15):
    if not os.path.exists(path):
        return []
    entries = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except Exception:
                        pass
    except Exception:
        return []
    return list(reversed(entries[-limit:]))


def _find_case_files(case_id):
    cid = case_id.upper()
    idx = _read_json(CASES_INDEX_FILE, {"cases": []})
    for c in idx.get("cases", []):
        if c.get("case_id", "").upper() == cid:
            return c.get("data_json"), c.get("report_txt")
    if os.path.isdir(CASES_DIR):
        for fname in os.listdir(CASES_DIR):
            if fname.upper().startswith(cid + "_") and fname.endswith(".json"):
                jpath = os.path.join(CASES_DIR, fname)
                tpath = jpath[:-5] + ".txt"
                return jpath, tpath if os.path.exists(tpath) else None
    return None, None


def _save_validation(case_id, verdict, note, operator=""):
    with exclusive(VALIDATION_FILE + ".lock"):
        return _write_validation(case_id, verdict, note, operator)


def _write_validation(case_id, verdict, note, operator):
    cid = case_id.strip().upper()
    validations = _read_json(VALIDATION_FILE, {})
    now_str = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")
    val_obj = {
        "verdict": verdict,
        "note": (note or "").strip() or "Đã kiểm chứng qua giao diện quản trị Web",
        "validated_at": now_str,
        "validated_by": operator,
    }
    validations[cid] = val_obj
    write_json(VALIDATION_FILE, validations)

    jpath, _ = _find_case_files(cid)
    if jpath and os.path.exists(jpath):
        dossier = _read_json(jpath, None)
        if dossier:
            dossier["validation"] = val_obj
            write_json(jpath, dossier)

    idx = _read_json(CASES_INDEX_FILE, None)
    if idx and "cases" in idx:
        for item in idx["cases"]:
            if item.get("case_id", "").upper() == cid:
                item["validation"] = verdict
        write_json(CASES_INDEX_FILE, idx)

    log_admin_action("CASE_VALIDATED", operator, case_id=cid, verdict=verdict, note=val_obj["note"])

    return val_obj


def _run_hunt(hours_back=None):
    """Chạy một chu kỳ quét và ghi lại kết quả, để mất kết nối không bị bỏ qua trong im lặng."""
    try:
        res = run_hunting_cycle(hours_back=hours_back)
        error = res.get("fetch_err") or ""
    except Exception as exc:
        res, error = None, f"{type(exc).__name__}: {exc}"

    now_str = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")
    if not error:
        HUNT_STATUS.update(last_success=now_str, last_error="", failed_count=0)
        return res, ""

    # Lỗi lặp lại mỗi chu kỳ thì chỉ ghi lần đầu và mỗi 30 lần
    if HUNT_STATUS["last_error"] != error or HUNT_STATUS["failed_count"] % 30 == 0:
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        with open(HUNT_ERROR_LOG, "a", encoding="utf-8") as f:
            f.write(f"{now_str} {error}\n")
    HUNT_STATUS.update(last_error=error, failed_count=HUNT_STATUS["failed_count"] + 1)
    return res, error


def _is_local_name(host):
    """Chỉ nhận địa chỉ IP hoặc tên máy này, chặn trang web lạ trỏ tên miền về dashboard."""
    try:
        name = urlparse(f"//{host}").hostname or ""
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return name.lower() in {"localhost", socket.gethostname().lower()}


class DashboardHandler(BaseHTTPRequestHandler):
    timeout = 30
    operator = ""

    def _deny(self, status, error, login=False):
        # Đọc nốt nội dung để trình duyệt nhận được câu trả lời
        length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY_BYTES)
        if length > 0:
            self.rfile.read(length)
        body = json.dumps({"ok": False, "error": error}, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if login:
            self.send_header("WWW-Authenticate", 'Basic realm="Threat Hunting", charset="UTF-8"')
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return False

    def _authorized(self):
        """Kiểm tra đăng nhập và nguồn gửi trước khi xử lý bất kỳ yêu cầu nào."""
        try:
            too_big = int(self.headers.get("Content-Length") or 0) > MAX_BODY_BYTES
        except ValueError:
            too_big = True
        if too_big:
            self.send_error(413)
            return False

        client_ip = self.client_address[0]
        if self.command == "POST" and urlparse(self.path).path == "/api/presence":
            return True  # Máy trạm báo trạng thái bàn phím/chuột, không có tài khoản
        if not _is_local_name(self.headers.get("Host") or ""):
            return self._deny(403, "Địa chỉ truy cập không hợp lệ, hãy mở dashboard bằng IP của máy Kali")

        if DASHBOARD_PASSWORD:
            try:
                scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
                given = base64.b64decode(token) if scheme.lower() == "basic" else b""
            except ValueError:
                given = b""
            if not hmac.compare_digest(given, f"{DASHBOARD_USER}:{DASHBOARD_PASSWORD}".encode("utf-8")):
                if given:
                    time.sleep(1)  # Làm chậm việc dò mật khẩu
                return self._deny(401, "Cần đăng nhập", login=True)
            self.operator = f"{DASHBOARD_USER} ({client_ip})"
        elif ipaddress.ip_address(client_ip).is_loopback:
            self.operator = f"Admin ({client_ip})"
        else:
            return self._deny(403, "Chưa đặt mật khẩu nên dashboard chỉ mở được trên máy Kali. Đặt DASHBOARD_PASSWORD trong .env để mở từ máy khác")

        if self.command == "POST":
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
                return self._deny(403, "Yêu cầu gửi từ trang web khác bị từ chối")
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                return self._deny(415, "Chỉ nhận dữ liệu JSON")
        return True

    def log_message(self, fmt, *args):
        return

    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, path):
        if not os.path.exists(path):
            self.send_error(404, "index.html not found")
            return
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        if not self._authorized():
            return
        # === HOST AUTH EVENTS API ===
        if self.path.startswith("/api/host-auth-events"):
            import json as _json
            import os as _os
            import re as _re
            from urllib.parse import parse_qs as _parse_qs, urlparse as _urlparse
            from config.settings import EVIDENCE_DIR as _EV_DIR

            def _read_j(_p, _def):
                if not _os.path.exists(_p):
                    return _def
                try:
                    with open(_p, "r", encoding="utf-8") as _f:
                        return _json.load(_f)
                except Exception:
                    return _def

            def _norm_u(_v):
                return _re.sub(r"\\+", r"\\", str(_v or "").strip()).lower()

            def _short_u(_v):
                _nv = _norm_u(_v)
                return _nv.split("\\")[-1] if "\\" in _nv else _nv

            def _same_u(_a, _b):
                _na, _nb = _norm_u(_a), _norm_u(_b)
                if not _na or not _nb:
                    return False
                if _na == _nb:
                    return True
                return _na == _short_u(_nb) or _short_u(_na) == _nb

            from config.settings import (
                ADMIN_ACCOUNT_EXACT as _ADMIN_EXACT,
                SYSTEM_ACCOUNT_EXACT as _SYS_EXACT,
                SYSTEM_ACCOUNT_PREFIXES as _SYS_PREF,
            )

            def _infer_role(_u, _hint=""):
                _nu = _norm_u(_u)
                _su = _short_u(_u)
                if not _nu or _nu in {"n/a", "unknown", "none", "-"}:
                    return "UNKNOWN"
                if (
                    _nu in _SYS_EXACT
                    or _su in {"system", "local service", "network service", "trustedinstaller"}
                    or any(_nu.startswith(_p.lower()) for _p in _SYS_PREF)
                    or _su.endswith("$")
                ):
                    return "SYSTEM"
                _adm_set = {_norm_u(_x) for _x in _ADMIN_EXACT}
                if _nu in _adm_set or _su in _adm_set or str(_hint or "").upper() in {"ADMIN", "ADMINISTRATOR"}:
                    return "ADMIN"
                return "STANDARD_USER"

            _role_map = {
                "ADMIN": "Quản trị viên",
                "ADMINISTRATOR": "Quản trị viên",
                "STANDARD_USER": "Người dùng thường",
                "SYSTEM": "Hệ thống / Dịch vụ",
                "UNKNOWN": "Chưa rõ quyền",
            }

            try:
                _qs = _parse_qs(_urlparse(self.path).query)
                _agent = (_qs.get("agent") or [""])[0].strip()
                _agent_low = _agent.lower()

                _hist_all = _read_j(_os.path.join(_EV_DIR, "host_users_history.json"), {})
                _host_hist = {}
                for _hk, _hv in (_hist_all.items() if isinstance(_hist_all, dict) else []):
                    if str(_hk).strip().lower() == _agent_low and isinstance(_hv, dict):
                        _host_hist = _hv
                        break

                _resp_all = _read_j(_os.path.join(_EV_DIR, "response_state.json"), {})
                _resp_cases = _resp_all.get("cases") if isinstance(_resp_all, dict) and isinstance(_resp_all.get("cases"), dict) else {}

                _all_cases = []
                for _fname in ("cases_index.json", "latest_hunt_evidence.json"):
                    _d = _read_j(_os.path.join(_EV_DIR, _fname), {})
                    if isinstance(_d, dict):
                        _items = _d.get("cases") or _d.get("incidents") or []
                        if isinstance(_items, list) and _items:
                            _all_cases = _items
                            break

                _host_cases = [
                    _c for _c in _all_cases
                    if isinstance(_c, dict) and str(_c.get("agent") or "").strip().lower() == _agent_low
                ]
                _host_resp = {
                    _cid: _rec for _cid, _rec in _resp_cases.items()
                    if isinstance(_rec, dict) and str(_rec.get("agent") or "").strip().lower() == _agent_low
                }

                # Gom tất cả tài khoản xuất hiện trong lịch sử, hồ sơ hoặc SOAR trên máy
                _known_users = {}
                for _uk, _uv in _host_hist.items():
                    if not isinstance(_uv, dict):
                        continue
                    _u_disp = str(_uv.get("user") or _uk)
                    _nu = _norm_u(_u_disp)
                    _role = _infer_role(_u_disp, _uv.get("role"))
                    _known_users[_nu] = {
                        "user": _u_disp,
                        "role": _role,
                        "role_vn": _role_map.get(_role, _role),
                        "first_seen": str(_uv.get("first_seen") or ""),
                        "last_seen": str(_uv.get("last_seen") or ""),
                        "logon_id": str(_uv.get("logon_id") or "") or "--",
                        "event_count": int(_uv.get("total_events") or 0),
                    }

                for _c in _host_cases:
                    _u_disp = str(_c.get("user") or "").strip()
                    if _u_disp and _norm_u(_u_disp) not in _known_users:
                        _known_users[_norm_u(_u_disp)] = {
                            "user": _u_disp, "role": _infer_role(_u_disp), "role_vn": _role_map.get(_infer_role(_u_disp), "Chưa rõ quyền"),
                            "first_seen": "", "last_seen": str(_c.get("last_seen") or _c.get("timestamp") or ""),
                            "logon_id": "--", "event_count": 0,
                        }

                for _rec in _host_resp.values():
                    _u_disp = str(_rec.get("user") or "").strip()
                    if _u_disp and _norm_u(_u_disp) not in _known_users:
                        _known_users[_norm_u(_u_disp)] = {
                            "user": _u_disp, "role": _infer_role(_u_disp), "role_vn": _role_map.get(_infer_role(_u_disp), "Chưa rõ quyền"),
                            "first_seen": "", "last_seen": str(_rec.get("triggered_at") or ""),
                            "logon_id": "--", "event_count": 0,
                        }

                # Tính trạng thái từng tài khoản: blocked / monitoring / safe
                _safe_tokens = ("FALSE_POSITIVE", "FP", "BENIGN", "ADMIN_LEGIT", "RESOLVED", "CLOSED", "RESTORED", "AN TOÀN", "HỢP LỆ")

                def _eval_status(_u_disp):
                    _blocked_cids = []
                    for _cid, _rec in _host_resp.items():
                        if _same_u(_rec.get("user"), _u_disp):
                            if str(_rec.get("status") or "").upper() == "ACTIVE_CONTAINMENT" and not _rec.get("restored_at"):
                                _blocked_cids.append(_cid)

                    _open_cids = []
                    _total_cids = []
                    for _c in _host_cases:
                        if not _same_u(_c.get("user"), _u_disp):
                            continue
                        _cid = str(_c.get("case_id") or "")
                        if _cid and _cid not in _total_cids:
                            _total_cids.append(_cid)
                        _rc = _host_resp.get(_cid)
                        _is_restored = bool(_rc and (str(_rc.get("status") or "").upper() != "ACTIVE_CONTAINMENT" or _rc.get("restored_at")))
                        _st_txt = " ".join(str(_c.get(_k) or "") for _k in ("status", "verdict", "resolution", "review_status", "soar_status")).upper()
                        _is_safe_closed = any(_t in _st_txt for _t in _safe_tokens) or _is_restored
                        if not _is_safe_closed and _cid not in _open_cids:
                            _open_cids.append(_cid)

                    if _blocked_cids:
                        return {
                            "status_key": "blocked",
                            "status_label": "Bị chặn",
                            "status_reason": f"Đang bị cô lập/khóa (SOAR): {', '.join(_blocked_cids[:3])}",
                            "open_cases": len(_open_cids),
                            "total_cases": len(_total_cids),
                        }
                    if len(_open_cids) >= 1:
                        return {
                            "status_key": "monitoring",
                            "status_label": "Đang theo dõi",
                            "status_reason": f"Đang có {len(_open_cids)} hồ sơ mở: {', '.join(_open_cids[:3])}",
                            "open_cases": len(_open_cids),
                            "total_cases": len(_total_cids),
                        }
                    return {
                        "status_key": "safe",
                        "status_label": "An toàn",
                        "status_reason": "Không có hồ sơ theo dõi đang mở" if not _total_cids else f"{len(_total_cids)} hồ sơ đã xử lý/an toàn",
                        "open_cases": 0,
                        "total_cases": len(_total_cids),
                    }

                _users_out = []
                _status_lookup = {}
                for _nu, _info in _known_users.items():
                    _st = _eval_status(_info["user"])
                    _row = dict(_info)
                    _row.update(_st)
                    _users_out.append(_row)
                    _status_lookup[_nu] = _st
                _users_out.sort(key=lambda _x: _x.get("last_seen") or "", reverse=True)

                # Dựng bảng 2: Lịch sử đăng nhập / hoạt động / đăng xuất cưỡng bức (SOAR)
                _events = []
                for _nu, _info in _known_users.items():
                    _st = _status_lookup[_nu]
                    _fs = _info.get("first_seen") or ""
                    _ls = _info.get("last_seen") or ""
                    if _fs and _ls and _fs != _ls:
                        _events.append({
                            "time": _fs,
                            "user": _info["user"],
                            "event_type": "Đăng nhập",
                            "event_key": "login",
                            "logon_id": _info["logon_id"],
                            "detail": "Bắt đầu phiên ghi nhận đầu tiên trên máy",
                            "status_key": _st["status_key"],
                            "status_label": _st["status_label"],
                            "status_reason": _st["status_reason"],
                        })
                        _events.append({
                            "time": _ls,
                            "user": _info["user"],
                            "event_type": "Hoạt động gần nhất",
                            "event_key": "activity",
                            "logon_id": _info["logon_id"],
                            "detail": f"Ghi nhận tổng {_info['event_count']} sự kiện Sysmon",
                            "status_key": _st["status_key"],
                            "status_label": _st["status_label"],
                            "status_reason": _st["status_reason"],
                        })
                    elif _ls or _fs:
                        _events.append({
                            "time": _ls or _fs,
                            "user": _info["user"],
                            "event_type": "Đăng nhập",
                            "event_key": "login",
                            "logon_id": _info["logon_id"],
                            "detail": f"Ghi nhận tổng {_info['event_count']} sự kiện Sysmon",
                            "status_key": _st["status_key"],
                            "status_label": _st["status_label"],
                            "status_reason": _st["status_reason"],
                        })

                for _cid, _rec in _host_resp.items():
                    _u_disp = str(_rec.get("user") or "N/A")
                    _st = _status_lookup.get(_norm_u(_u_disp)) or _eval_status(_u_disp)
                    _acts = _rec.get("actions_executed") if isinstance(_rec.get("actions_executed"), list) else []
                    _has_logoff = any(
                        "logoff" in str(_a.get("command") or "").lower()
                        or "terminate_session" in str(_a.get("code") or "").lower()
                        for _a in _acts if isinstance(_a, dict)
                    )
                    _has_lock = any(
                        "active:no" in str(_a.get("command") or "").lower()
                        or "lock" in str(_a.get("code") or "").lower()
                        or "disable" in str(_a.get("code") or "").lower()
                        or "isolat" in str(_a.get("code") or "").lower()
                        or "khóa" in str(_a.get("title") or "").lower()
                        or "cô lập" in str(_a.get("title") or "").lower()
                        for _a in _acts if isinstance(_a, dict)
                    ) or (str(_rec.get("status") or "").upper() == "ACTIVE_CONTAINMENT")
                    _rec_st = str(_rec.get("status") or "").upper()
                    _was_actually_contained = (_rec_st == "ACTIVE_CONTAINMENT") or (_rec_st == "RESTORED" and bool(_acts))
                    _t_at = str(_rec.get("triggered_at") or "")
                    if _t_at and _was_actually_contained:
                        if _has_lock or not _has_logoff:
                            _events.append({
                                "time": _t_at,
                                "user": _u_disp,
                                "event_type": "Bị khóa",
                                "event_key": "locked",
                                "logon_id": "--",
                                "detail": f"Khóa/cô lập từ hồ sơ {_cid}",
                                "status_key": _st["status_key"],
                                "status_label": _st["status_label"],
                                "status_reason": _st["status_reason"],
                            })
                        if _has_logoff:
                            _events.append({
                                "time": _t_at,
                                "user": _u_disp,
                                "event_type": "Đăng xuất",
                                "event_key": "logoff",
                                "logon_id": "--",
                                "detail": f"Ngắt phiên đăng nhập từ hồ sơ {_cid}",
                                "status_key": _st["status_key"],
                                "status_label": _st["status_label"],
                                "status_reason": _st["status_reason"],
                            })
                    if _rec.get("restored_at"):
                        _events.append({
                            "time": str(_rec.get("restored_at")),
                            "user": _u_disp,
                            "event_type": "Mở khóa",
                            "event_key": "restore",
                            "logon_id": "--",
                            "detail": f"Mở khóa hồ sơ {_cid} ({_rec.get('restored_by') or 'Quản trị'})",
                            "status_key": _st["status_key"],
                            "status_label": _st["status_label"],
                            "status_reason": _st["status_reason"],
                        })

                _events.sort(key=lambda _e: _e.get("time") or "", reverse=True)
                _out = {
                    "ok": True,
                    "agent": _agent,
                    "has_os_logoff_events": False,
                    "users": _users_out,
                    "auth_events": _events,
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps(_out, ensure_ascii=False).encode("utf-8"))
            except Exception as _exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps({"ok": False, "error": str(_exc)}, ensure_ascii=False).encode("utf-8"))
            return
        # === END HOST AUTH EVENTS API ===
        path = urlparse(self.path).path

        if path in {"/", "/index.html"}:
            self._send_html(INDEX_HTML_PATH)
            return

        if path == "/api/overview":
            evidence = _read_json(LATEST_EVIDENCE_FILE, {})
            cases_idx = _read_json(CASES_INDEX_FILE, {"updated_at": None, "total_cases": 0, "cases": []})
            validations = _read_json(VALIDATION_FILE, {})
            resp_state = load_response_state()
            self._send_json({
                "ok": True,
                "server_time": datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S"),
                "hunt_running": HUNT_LOCK.locked(),
                "hunt_status": dict(HUNT_STATUS),
                "response_mode": AUTO_RESPONSE_CONFIG.get("mode", "SIMULATION"),
                "evidence": evidence,
                "cases_index": cases_idx,
                "validated_count": len(validations),
                "response_state": resp_state,
                "monitored_hosts": build_monitored_hosts_view(evidence, cases_idx, resp_state, _read_json(BASELINE_FILE, {})),
                "audit_log": _read_recent_jsonl(AUDIT_LOG_FILE, 12),
                "response_audit": _read_recent_jsonl(RESPONSE_AUDIT_FILE, 12),
            })
            return

        if path.startswith("/api/case/"):
            case_id = path.split("/api/case/", 1)[1].strip("/")
            jpath, tpath = _find_case_files(case_id)
            if not jpath or not os.path.exists(jpath):
                self._send_json({"ok": False, "error": f"Không tìm thấy hồ sơ {case_id}"}, status=404)
                return
            dossier = _read_json(jpath, {})
            report_txt = ""
            if tpath and os.path.exists(tpath):
                try:
                    with open(tpath, "r", encoding="utf-8") as f:
                        report_txt = f.read()
                except Exception:
                    report_txt = ""
            resp_state = load_response_state()
            resp_rec = resp_state.get("cases", {}).get(case_id.upper())
            self._send_json({
                "ok": True,
                "dossier": dossier,
                "report_txt": report_txt,
                "response_record": resp_rec,
            })
            return

        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        if not self._authorized():
            return
        if self.path == "/api/ai/chat":
            import json as _json
            from engines.ai_chat import chat_with_soc_assistant
            try:
                _len = int(self.headers.get("Content-Length", "0"))
                _req = _json.loads(self.rfile.read(_len).decode("utf-8"))
                _msg = str(_req.get("message") or "").strip()
                _cid = str(_req.get("active_case_id") or "").strip()
                _hist = _req.get("history") if isinstance(_req.get("history"), list) else []
                _ui_ctx = _req.get("ui_context") if isinstance(_req.get("ui_context"), dict) else {}
                _out = chat_with_soc_assistant(_msg, active_case_id=_cid, history=_hist, ui_context=_ui_ctx)
                self.send_response(200 if _out.get("ok") else 400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps(_out, ensure_ascii=False).encode("utf-8"))
            except Exception as _exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps({"ok": False, "error": str(_exc)}, ensure_ascii=False).encode("utf-8"))
            return
        if self.path == "/api/case/ai-analyze":
            import json as _json
            from engines.ai_analyst import analyze_case_with_ai, load_case_anywhere
            try:
                _len = int(self.headers.get("Content-Length", "0"))
                _req = _json.loads(self.rfile.read(_len).decode("utf-8"))
                _cid = str(_req.get("case_id") or "").strip()
                _force = bool(_req.get("force", False))
                _case_obj = load_case_anywhere(_cid)
                _out = analyze_case_with_ai(_case_obj, force=_force) if _case_obj else {"ok": False, "error": f"Không tìm thấy hồ sơ {_cid}"}
                self.send_response(200 if _out.get("ok") else 400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps(_out, ensure_ascii=False).encode("utf-8"))
            except Exception as _exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps({"ok": False, "error": str(_exc)}, ensure_ascii=False).encode("utf-8"))
            return
        if self.path == "/api/agent/investigate":
            import json as _json
            from engines.ai_agent import run_soc_agent_investigation
            try:
                _len = int(self.headers.get("Content-Length", "0"))
                _req = _json.loads(self.rfile.read(_len).decode("utf-8"))
                _cid = str(_req.get("case_id") or "").strip()
                _force = bool(_req.get("force", False))
                _out = run_soc_agent_investigation(_cid, force=_force)
                self.send_response(200 if _out.get("ok") else 400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps(_out, ensure_ascii=False).encode("utf-8"))
            except Exception as _exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(_json.dumps({"ok": False, "error": str(_exc)}, ensure_ascii=False).encode("utf-8"))
            return
        if self.path == "/api/presence":
            import json as _json
            try:
                _len = int(self.headers.get("Content-Length", "0"))
                _payload = _json.loads(self.rfile.read(_len).decode("utf-8"))
                _agent = str(_payload.get("agent") or "").strip()[:64]
                _ip = str(_payload.get("ip") or self.client_address[0]).strip()[:45]
                _entry = {
                    "agent": _agent,
                    "ip": _ip,
                    "user": str(_payload.get("user") or "").strip()[:104],
                    "idle_seconds": int(_payload.get("idle_seconds", 0)),
                    "screen_locked": bool(_payload.get("screen_locked", False)),
                    "ts": time.time(),
                }
                with exclusive(PRESENCE_LIVE_FILE + ".lock"):
                    _store = _read_json(PRESENCE_LIVE_FILE, {})
                    # Bỏ bản ghi quá 1 ngày, tránh bị gửi tên máy giả làm đầy tệp
                    _store = {k: v for k, v in _store.items() if time.time() - float(v.get("ts") or 0) < 86400}
                    if (_agent or _ip) not in _store and len(_store) >= 500:
                        raise ValueError("Quá nhiều máy trạm")
                    _store[_agent or _ip] = _entry
                    write_json(PRESENCE_LIVE_FILE, _store)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
            except Exception as _exc:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(str(_exc).encode("utf-8"))
            return
        path = urlparse(self.path).path
        data = self._read_body_json()

        if path == "/api/validate":
            case_id = data.get("case_id", "")
            verdict = data.get("verdict", "")
            note = data.get("note", "")
            if not case_id or verdict not in {"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_ADMIN"}:
                self._send_json({"ok": False, "error": "Thiếu case_id hoặc verdict không hợp lệ"}, status=400)
                return
            val_obj = _save_validation(case_id, verdict, note, self.operator)
            self._send_json({"ok": True, "case_id": case_id.upper(), "validation": val_obj})
            return

        if path == "/api/response/rollback":
            case_id = data.get("case_id", "")
            note = data.get("note", "")
            mark_verdict = data.get("mark_verdict", "")
            if not case_id:
                self._send_json({"ok": False, "error": "Thiếu case_id"}, status=400)
                return
            rec, err = rollback_containment(case_id, note=note, admin_name=self.operator)
            if err:
                self._send_json({"ok": False, "error": err}, status=502)
                return
            if mark_verdict in {"BENIGN_ADMIN", "FALSE_POSITIVE"}:
                _save_validation(case_id, mark_verdict, note or "Đã mở khóa & xác nhận an toàn", self.operator)
            self._send_json({"ok": True, "message": rec.get("message", ""), "response_record": rec})
            return

        if path == "/api/response/trigger":
            case_id = (data.get("case_id") or "").strip().upper()
            jpath, _ = _find_case_files(case_id)
            if not jpath or not os.path.exists(jpath):
                self._send_json({"ok": False, "error": f"Không tìm thấy hồ sơ {case_id}"}, status=404)
                return
            dossier = _read_json(jpath, {})
            subj = dossier.get("subject", {})
            prio = dossier.get("priority", {})
            agent_name = subj.get("agent", "Unknown")
            case_obj = {
                "case_id": case_id,
                "agent": agent_name,
                "user": subj.get("user", "N/A"),
                "priority_tier": prio.get("tier", "P2-CAO"),
                "priority_score": prio.get("score", 0),
            }
            resp_state = load_response_state() or {}
            prev_rec = (resp_state.get("cases") or {}).get(case_id) or {}
            agent_id = prev_rec.get("agent_id") or subj.get("agent_id") or "N/A"
            agent_ip = prev_rec.get("agent_ip") or subj.get("agent_ip") or ""
            if agent_id in {"", "N/A", None} or agent_ip in {"", "N/A", None}:
                for _r in (resp_state.get("cases") or {}).values():
                    if str(_r.get("agent") or "").lower() == str(agent_name).lower():
                        if agent_id in {"", "N/A", None} and _r.get("agent_id") not in {"", "N/A", None}:
                            agent_id = _r.get("agent_id")
                        if agent_ip in {"", "N/A", None} and _r.get("agent_ip") not in {"", "N/A", None}:
                            agent_ip = _r.get("agent_ip")
            if agent_id in {"", "N/A", None} or agent_ip in {"", "N/A", None}:
                _ev = _read_json(os.path.join(EVIDENCE_DIR, "latest_hunt_evidence.json"), {})
                _ma = (_ev.get("monitored_agents") or {}).get(agent_name) or {}
                if agent_id in {"", "N/A", None} and _ma.get("agent_id"):
                    agent_id = _ma.get("agent_id")
                if agent_ip in {"", "N/A", None} and (_ma.get("ip") or _ma.get("agent_ip")):
                    agent_ip = _ma.get("ip") or _ma.get("agent_ip")
            rec = execute_containment(
                case_obj,
                agent_id=agent_id,
                agent_ip="" if agent_ip == "N/A" else agent_ip,
                trigger_by="MANUAL_ADMIN",
                operator=self.operator,
            )
            if rec.get("dispatch_failed"):
                self._send_json({"ok": False, "error": rec["guardrail_note"], "response_record": rec}, status=502)
                return
            self._send_json({"ok": True, "response_record": rec})
            return

        if path == "/api/hunt":
            if not HUNT_LOCK.acquire(timeout=60):  # Chờ vòng quét tự động xong lượt
                self._send_json({"ok": False, "error": "Một chu kỳ quét đang chạy, vui lòng đợi."}, status=409)
                return
            try:
                hours = data.get("hours_back")
                hours = int(hours) if hours else None
                res, hunt_error = _run_hunt(hours)
                if hunt_error:
                    self._send_json({"ok": False, "error": f"Quét thất bại: {hunt_error}"}, status=502)
                    return
                self._send_json({
                    "ok": True,
                    "total_events": res.get("total_events", 0),
                    "cases_count": len(res.get("prioritized_cases", [])),
                    "newly_contained": len(res.get("newly_contained", [])),
                })
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)
            finally:
                HUNT_LOCK.release()
            return

        if path == "/api/rebuild-baseline":
            if not HUNT_LOCK.acquire(timeout=60):
                self._send_json({"ok": False, "error": "Hệ thống đang bận, vui lòng đợi."}, status=409)
                return
            try:
                profile, err = rebuild_baseline()
                if err:
                    self._send_json({"ok": False, "error": err}, status=400)
                else:
                    log_admin_action("BASELINE_REBUILT", self.operator, generated_at=profile.get("generated_at"))
                    self._send_json({"ok": True, "generated_at": profile.get("generated_at")})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)
            finally:
                HUNT_LOCK.release()
            return

        self.send_error(404, "Endpoint not found")



def _start_realtime_hunt_loop():
    interval = int(os.environ.get("TH_HUNT_INTERVAL", "10"))
    def _worker():
        while True:
            with HUNT_LOCK:
                _run_hunt()
            time.sleep(interval)
    t = threading.Thread(target=_worker, daemon=True)
    t.start()

def main():
    host = os.environ.get("TH_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("TH_WEB_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"[✓] SOC Threat Hunting Web UI đang chạy tại: http://127.0.0.1:{port} (hoặc http://<IP-Kali>:{port})")
    if DASHBOARD_PASSWORD:
        print(f"    Đăng nhập bằng tài khoản '{DASHBOARD_USER}' và mật khẩu DASHBOARD_PASSWORD trong .env")
    else:
        print("[!] Chưa đặt DASHBOARD_PASSWORD trong .env: dashboard chỉ mở được trên chính máy này.")
    print("    Nhấn Ctrl+C để dừng giao diện web.")
    try:
        _start_realtime_hunt_loop()
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Đã dừng Web UI.")
        server.server_close()


if __name__ == "__main__":
    main()

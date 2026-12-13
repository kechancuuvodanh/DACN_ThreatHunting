#!/usr/bin/env python3
import json
import os
import sys
import threading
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
    EVIDENCE_DIR,
    LATEST_EVIDENCE_FILE,
    LOCAL_TZ,
    RESPONSE_AUDIT_FILE,
    VALIDATION_FILE,
)
from core.host_status import build_monitored_hosts_view
from core.service import rebuild_baseline, run_hunting_cycle
from engines.response import (
    execute_containment,
    load_response_state,
    rollback_containment,
)

HUNT_LOCK = threading.Lock()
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


def _save_validation(case_id, verdict, note):
    cid = case_id.strip().upper()
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    validations = _read_json(VALIDATION_FILE, {})
    now_str = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")
    val_obj = {
        "verdict": verdict,
        "note": (note or "").strip() or "Đã kiểm chứng qua giao diện quản trị Web",
        "validated_at": now_str,
    }
    validations[cid] = val_obj
    with open(VALIDATION_FILE, "w", encoding="utf-8") as f:
        json.dump(validations, f, ensure_ascii=False, indent=2)

    jpath, _ = _find_case_files(cid)
    if jpath and os.path.exists(jpath):
        dossier = _read_json(jpath, None)
        if dossier:
            dossier["validation"] = val_obj
            with open(jpath, "w", encoding="utf-8") as f:
                json.dump(dossier, f, ensure_ascii=False, indent=2)

    idx = _read_json(CASES_INDEX_FILE, None)
    if idx and "cases" in idx:
        for item in idx["cases"]:
            if item.get("case_id", "").upper() == cid:
                item["validation"] = verdict
        with open(CASES_INDEX_FILE, "w", encoding="utf-8") as f:
            json.dump(idx, f, ensure_ascii=False, indent=2)

    return val_obj


class DashboardHandler(BaseHTTPRequestHandler):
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
            import json as _json, os as _os, time as _time
            try:
                _len = int(self.headers.get("Content-Length", "0"))
                _payload = _json.loads(self.rfile.read(_len).decode("utf-8"))
                _pfile = "/home/kali/threat_hunting_project/data/evidence/presence_live.json"
                _os.makedirs(_os.path.dirname(_pfile), exist_ok=True)
                _store = {}
                if _os.path.exists(_pfile):
                    try:
                        with open(_pfile, "r", encoding="utf-8") as _pf:
                            _store = _json.load(_pf)
                    except Exception:
                        _store = {}
                _agent = str(_payload.get("agent") or "").strip()
                _ip = str(_payload.get("ip") or self.client_address[0]).strip()
                _key = _agent or _ip
                _store[_key] = {
                    "agent": _agent,
                    "ip": _ip,
                    "user": str(_payload.get("user") or "").strip(),
                    "idle_seconds": int(_payload.get("idle_seconds", 0)),
                    "screen_locked": bool(_payload.get("screen_locked", False)),
                    "ts": _time.time(),
                }
                with open(_pfile, "w", encoding="utf-8") as _pf:
                    _json.dump(_store, _pf, ensure_ascii=False, indent=2)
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
            val_obj = _save_validation(case_id, verdict, note)
            self._send_json({"ok": True, "case_id": case_id.upper(), "validation": val_obj})
            return

        if path == "/api/response/rollback":
            case_id = data.get("case_id", "")
            note = data.get("note", "")
            mark_verdict = data.get("mark_verdict", "")
            if not case_id:
                self._send_json({"ok": False, "error": "Thiếu case_id"}, status=400)
                return
            rec, err = rollback_containment(case_id, note=note)
            if err:
                self._send_json({"ok": False, "error": err}, status=404)
                return
            if mark_verdict in {"BENIGN_ADMIN", "FALSE_POSITIVE"}:
                _save_validation(case_id, mark_verdict, note or "Đã mở khóa & xác nhận an toàn")
            self._send_json({"ok": True, "response_record": rec})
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
            case_obj = {
                "case_id": case_id,
                "agent": subj.get("agent", "Unknown"),
                "user": subj.get("user", "N/A"),
                "priority_tier": prio.get("tier", "P2-CAO"),
                "priority_score": prio.get("score", 0),
            }
            rec = execute_containment(case_obj, trigger_by="MANUAL_ADMIN")
            self._send_json({"ok": True, "response_record": rec})
            return

        if path == "/api/hunt":
            if not HUNT_LOCK.acquire(blocking=False):
                self._send_json({"ok": False, "error": "Một chu kỳ quét đang chạy, vui lòng đợi."}, status=409)
                return
            try:
                hours = data.get("hours_back")
                hours = int(hours) if hours else None
                res = run_hunting_cycle(hours_back=hours)
                self._send_json({
                    "ok": True,
                    "fetch_err": res.get("fetch_err"),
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
            if not HUNT_LOCK.acquire(blocking=False):
                self._send_json({"ok": False, "error": "Hệ thống đang bận, vui lòng đợi."}, status=409)
                return
            try:
                profile, err = rebuild_baseline()
                if err:
                    self._send_json({"ok": False, "error": err}, status=400)
                else:
                    self._send_json({"ok": True, "generated_at": profile.get("generated_at")})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)
            finally:
                HUNT_LOCK.release()
            return

        self.send_error(404, "Endpoint not found")



def _start_realtime_hunt_loop():
    import os, threading, time
    interval = int(os.environ.get("TH_HUNT_INTERVAL", "10"))
    def _worker():
        while True:
            try:
                run_hunting_cycle()
            except Exception:
                pass
            time.sleep(interval)
    t = threading.Thread(target=_worker, daemon=True)
    t.start()

def main():
    host = os.environ.get("TH_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("TH_WEB_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"[✓] SOC Threat Hunting Web UI đang chạy tại: http://127.0.0.1:{port} (hoặc http://<IP-Kali>:{port})")
    print("    Nhấn Ctrl+C để dừng giao diện web.")
    try:
        _start_realtime_hunt_loop()
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Đã dừng Web UI.")
        server.server_close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Tự kiểm tra khóa/mở khóa, đăng nhập dashboard và AI. Dùng Wazuh giả, không gửi lệnh tới máy nào.

Cách dùng:  python3 scripts/test_phan_ung.py
"""
import base64
import http.client
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import requests

from core import host_status
from core.rbac import classify_account_role
from core.storage import write_json
from engines import ai_analyst, response
from ui.web import server

RESULTS = []
SENT = []
WAZUH = {"ok": True}
REAL_DISPATCH = response._dispatch_wazuh_ar


def check(name, ok, note=""):
    RESULTS.append(bool(ok))
    print(f"[{'ĐẠT' if ok else 'KHÔNG ĐẠT'}] {name}{' | ' + str(note) if note else ''}")


def fake_dispatch(agent_id, command, arguments=None):
    SENT.append((agent_id, command, arguments))
    return (True, "ok") if WAZUH["ok"] else (False, "Không kết nối được Wazuh (ConnectTimeout)")


def block_network(*args, **kwargs):
    raise requests.exceptions.ConnectionError("chặn mạng khi thử")


def case(cid, agent="Win10", user=r"WIN10\TTT"):
    return {"case_id": cid, "agent": agent, "user": user, "priority_tier": "P1-KHẨN CẤP", "priority_score": 150,
            "has_high_risk_k1": True, "last_seen": "2099-01-01 00:00:00"}


def contain(c, trigger_by="AUTO", agent_id="001"):
    return response.execute_containment(c, agent_id=agent_id, agent_ip="192.168.164.150", trigger_by=trigger_by)


def status(cid):
    return response.load_response_state()["cases"][cid]["status"]


def reset():
    response.save_response_state({"cases": {}})
    SENT.clear()
    WAZUH["ok"] = True


def test_response():
    print("== 1. Khóa và mở khóa ==")
    reset()
    WAZUH["ok"] = False
    rec = contain(case("CASE-A1"))
    check("Wazuh lỗi thì không báo đã cô lập", rec["status"] == "PENDING_APPROVAL" and rec["dispatch_failed"], rec["guardrail_note"])
    for _ in range(5):
        response.run_auto_response({"prioritized_cases": [case("CASE-A1")]}, [{"agent": "Win10", "agent_id": "001", "agent_ip": "192.168.164.150"}])
    check("Tự gửi tối đa 3 lần rồi chờ người", len(SENT) == 3, len(SENT))
    WAZUH["ok"] = True
    check("Bấm Cô lập lại thì khóa được", contain(case("CASE-A1"), "MANUAL_ADMIN")["status"] == "ACTIVE_CONTAINMENT")

    WAZUH["ok"] = False
    rec, err = response.rollback_containment("CASE-A1")
    check("Mở khóa thất bại thì vẫn ghi đang khóa", rec is None and status("CASE-A1") == "ACTIVE_CONTAINMENT", err)
    WAZUH["ok"] = True
    rec, err = response.rollback_containment("CASE-A1", admin_name="admin (10.0.0.5)")
    check("Mở khóa lại thành công, ghi đúng người làm", not err and rec["status"] == "RESTORED" and rec["restored_by"] == "admin (10.0.0.5)")
    check("Không có mã máy thì báo thất bại", contain(case("CASE-A2"), "MANUAL_ADMIN", "N/A")["dispatch_failed"])

    reset()
    contain(case("CASE-B1", user=r"WIN10\TTT"))
    contain(case("CASE-B2", user=r"WIN10\DTH"))
    SENT.clear()
    rec, err = response.rollback_containment("CASE-B1")
    check("Máy có 2 hồ sơ, mở 1 thì máy vẫn bị khóa", not err and not SENT and status("CASE-B1") == status("CASE-B2") == "ACTIVE_CONTAINMENT", rec["message"])
    check("Tài khoản vừa xác nhận mà tái phạm vẫn bị xử lý", contain(case("CASE-B3", user=r"WIN10\TTT"))["status"] == "ACTIVE_CONTAINMENT")
    response.rollback_containment("CASE-B3")
    SENT.clear()
    response.rollback_containment("CASE-B2")
    check("Mở hồ sơ cuối thì mở khóa đủ các tài khoản", {a[2][1] for a in SENT} == {r"WIN10\TTT", r"WIN10\DTH"}
          and all(status(c) == "RESTORED" for c in ("CASE-B1", "CASE-B2", "CASE-B3")))

    reset()
    slow = case("CASE-S1")
    slow["chain_kind"], slow["response_policy"] = "SLOW", "REQUIRE_APPROVAL"
    before = len(SENT)
    response.run_auto_response({"prioritized_cases": [{**slow, "priority_tier": "P2-CAO"}]}, [])
    check("Nghi tấn công chậm: chờ duyệt, không tự khóa", status("CASE-S1") == "PENDING_APPROVAL" and len(SENT) == before)
    contain(slow, trigger_by="ADMIN")
    check("Admin duyệt tấn công chậm thì khóa được", status("CASE-S1") == "ACTIVE_CONTAINMENT" and len(SENT) == before + 1)
    reset()
    records = [{"agent": "Win10", "agent_id": "001", "agent_ip": "192.168.164.150"}]
    single = {**case("CASE-S3"), "chain_kind": "SINGLE", "response_policy": "REQUIRE_APPROVAL"}
    response.run_auto_response({"prioritized_cases": [single]}, records)
    check("Một kỹ thuật dễ nhầm: chờ duyệt, không gửi lệnh", status("CASE-S3") == "PENDING_APPROVAL" and not SENT)
    response.run_auto_response({"prioritized_cases": [case("CASE-S4")]}, records)
    check("Lộ thêm kỹ thuật thì tự khóa và bỏ yêu cầu duyệt cũ",
          status("CASE-S4") == "ACTIVE_CONTAINMENT" and "CASE-S3" not in response.load_response_state()["cases"] and len(SENT) == 1)

    reset()
    first, second = (case(cid, user=r"WIN10\Admin") for cid in ("CASE-S5", "CASE-S6"))
    response.run_auto_response({"prioritized_cases": [first]}, records)
    response.run_auto_response({"prioritized_cases": [first, second]}, records)
    check("Hai hồ sơ cùng tồn tại thì giữ một yêu cầu duyệt", list(response.load_response_state()["cases"]) == ["CASE-S5"])
    response.run_auto_response({"prioritized_cases": [second]}, records)
    check("Hồ sơ cũ không còn thì yêu cầu duyệt chuyển sang hồ sơ mới", list(response.load_response_state()["cases"]) == ["CASE-S6"])

    watch = {**case("CASE-S2", agent="Win10"), "chain_kind": "WATCH", "priority_tier": "P3-TRUNG BÌNH"}
    response.run_auto_response({"prioritized_cases": [watch]}, [])
    check("Dấu hiệu đứng lẻ không tạo yêu cầu phê duyệt", "CASE-S2" not in response.load_response_state()["cases"])

    reset()
    blocked = []
    real_perimeter = response._perimeter_iptables
    response._perimeter_iptables = lambda ip, action="block": (blocked.append((ip, action)) or True, "ok")
    WAZUH["ok"] = False
    remote = {"agent_id": "002", "agent_ip": "192.168.64.130", "trigger_by": "AUTO"}
    rec = response.execute_containment(case("CASE-G1", agent="Remote-PC-002"), **remote)
    check("Agent bị tắt: vẫn chặn IP ở cửa ngõ, vẫn báo lệnh trên máy thất bại", blocked == [("192.168.64.130", "block")] and rec["dispatch_failed"], rec["guardrail_note"])
    _, err = response.rollback_containment("CASE-G1")
    check("Chưa mở khóa được máy thì giữ lớp chặn cửa ngõ", err and len(blocked) == 1)
    WAZUH["ok"] = True
    response.rollback_containment("CASE-G1")
    check("Mở khóa được thì gỡ chặn cửa ngõ", blocked[-1] == ("192.168.64.130", "unblock") and status("CASE-G1") == "RESTORED")
    response._perimeter_iptables = real_perimeter

    reset()
    contain(case("CASE-F1"))
    response.rollback_containment("CASE-F1")
    old = {**case("CASE-F1"), "last_high_risk_at": "2020-01-01 00:00:00"}
    check("Làm việc bình thường sau khi mở khóa thì không bị khóa lại", contain(old)["status"] == "SKIPPED_AFTER_RESTORE")
    new = {**case("CASE-F1"), "last_high_risk_at": "2099-01-01 00:00:00"}
    check("Tấn công lại sau khi mở khóa thì khóa tiếp", contain(new)["status"] == "ACTIVE_CONTAINMENT")

    reset()
    recs = [contain(case(f"CASE-C{i}", agent=f"May{i}")) for i in range(4)]
    check("Máy thứ 4 trong 10 phút phải chờ duyệt", [r["status"] for r in recs] == ["ACTIVE_CONTAINMENT"] * 3 + ["PENDING_APPROVAL"])
    check("Tài khoản Admin phải chờ duyệt", contain(case("CASE-C9", user=r"WIN10\Admin"))["status"] == "PENDING_APPROVAL")

    reset()
    threads = [threading.Thread(target=contain, args=(case(f"CASE-D{i}", agent=f"M{i}"), "MANUAL_ADMIN")) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("20 thao tác cùng lúc lưu đủ 20", len(response.load_response_state()["cases"]) == 20)
    with open(response.RESPONSE_STATE_FILE, "w", encoding="utf-8") as f:
        f.write('{"cases": {"CASE')
    check("Tệp trạng thái hỏng thì dùng bản sao", len(response.load_response_state()["cases"]) == 20)

    response.AUTO_RESPONSE_CONFIG["mode"] = "SIMULATION"
    SENT.clear()
    _, err = response.rollback_containment("CASE-D1")
    check("Chế độ mô phỏng không gửi lệnh thật và không báo mở khóa sai", not SENT and err, err)
    response.AUTO_RESPONSE_CONFIG["mode"] = "WAZUH_API"


def test_wazuh_reply():
    print("\n== 2. Đọc đúng câu trả lời của Wazuh ==")

    class Reply:
        def __init__(self, code, body):
            self.status_code, self.body = code, body

        def json(self):
            return self.body

        def raise_for_status(self):
            pass

    real = requests.post, requests.put
    requests.post = lambda *a, **k: Reply(200, {"data": {"token": "x"}})
    for name, reply, expected in (
        ("Gửi được", Reply(200, {"error": 0, "data": {"failed_items": []}}), True),
        ("HTTP 200 nhưng máy trạm mất kết nối", Reply(200, {"error": 1, "data": {"failed_items": [{"error": {"message": "Agent is not active"}}]}}), False),
        ("Wazuh từ chối", Reply(403, {}), False),
    ):
        requests.put = lambda *a, _r=reply, **k: _r
        ok, msg = REAL_DISPATCH("001", "x")
        check(name, ok is expected, msg)
    requests.post, requests.put = real


def test_roles():
    print("\n== 3. Phân quyền tài khoản ==")
    for user, role in ((r"WIN10\Admin", "ADMIN"), (r"WIN10\Administrator", "ADMIN"), (r"WIN10\badminton", "STANDARD_USER"),
                       (r"WIN10\TTT", "STANDARD_USER"), (r"NT AUTHORITY\SYSTEM", "SYSTEM")):
        check(f"{user} là {role}", classify_account_role(user) == role)


def call(port, method, path, body=None, **headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    if method == "POST":
        headers.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=json.dumps(body or {}) if method == "POST" else None, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def test_web():
    print("\n== 4. Đăng nhập và chặn lệnh lạ ==")
    reset()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.DashboardHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_port

    server.DASHBOARD_USER, server.DASHBOARD_PASSWORD = "admin", ""
    check("Chưa đặt mật khẩu: máy Kali vẫn mở được", call(port, "GET", "/api/overview")[0] == 200)
    check("Chặn tên miền lạ", call(port, "GET", "/api/overview", Host="evil.example")[0] == 403)

    server.DASHBOARD_PASSWORD = "mật-khẩu-thử"
    login = "Basic " + base64.b64encode("admin:mật-khẩu-thử".encode()).decode()
    wrong = "Basic " + base64.b64encode(b"admin:sai").decode()
    paths = (("GET", "/"), ("GET", "/api/overview"), ("GET", "/api/case/CASE-A1"), ("GET", "/api/host-auth-events?agent=Win10"),
             ("POST", "/api/validate"), ("POST", "/api/response/rollback"), ("POST", "/api/response/trigger"), ("POST", "/api/hunt"),
             ("POST", "/api/rebuild-baseline"), ("POST", "/api/ai/chat"), ("POST", "/api/case/ai-analyze"), ("POST", "/api/agent/investigate"))
    check("Chưa đăng nhập thì mọi trang và API đều từ chối", all(call(port, m, p)[0] == 401 for m, p in paths))
    check("Sai mật khẩu bị từ chối", call(port, "GET", "/api/overview", Authorization=wrong)[0] == 401)
    check("Mã đăng nhập hỏng không làm lỗi máy chủ", call(port, "GET", "/api/overview", Authorization="Basic ###")[0] == 401)
    check("Đúng mật khẩu thì vào được", call(port, "GET", "/", Authorization=login)[0] == 200)

    body = {"case_id": "CASE-E1", "verdict": "BENIGN_ADMIN"}
    check("Lệnh từ trang web khác bị từ chối", call(port, "POST", "/api/validate", body, Authorization=login, Origin="http://evil.example")[0] == 403)
    check("Dữ liệu không phải JSON bị từ chối", call(port, "POST", "/api/validate", body, Authorization=login, Content_Type="text/plain")[0] == 415)
    code, data = call(port, "POST", "/api/validate", body, Authorization=login, Origin=f"http://127.0.0.1:{port}")
    check("Lệnh từ dashboard được nhận, ghi đúng người làm", code == 200 and json.loads(data)["validation"]["validated_by"] == "admin (127.0.0.1)")

    with open(server.RESPONSE_AUDIT_FILE, encoding="utf-8") as f:
        last = json.loads(f.readlines()[-1])
    check("Đánh dấu kết luận được ghi nhật ký kèm người làm", last["event"] == "CASE_VALIDATED" and last["operator"] == "admin (127.0.0.1)")

    contain(case("CASE-E2"))
    WAZUH["ok"] = False
    code, _ = call(port, "POST", "/api/response/rollback", {"case_id": "CASE-E2", "mark_verdict": "BENIGN_ADMIN"}, Authorization=login)
    with open(server.VALIDATION_FILE, encoding="utf-8") as f:
        check("Mở khóa thất bại thì web báo lỗi, không đánh dấu an toàn", code == 502 and "CASE-E2" not in json.load(f))
    WAZUH["ok"] = True

    check("Máy trạm báo trạng thái không cần đăng nhập", call(port, "POST", "/api/presence", {"agent": "Win10", "idle_seconds": 5})[0] == 200)
    check("Trạng thái lưu đúng chỗ dashboard đọc", "Win10" in host_status._load_presence_live())

    code, _ = call(port, "POST", "/api/hunt", Authorization=login)
    hunt = json.loads(call(port, "GET", "/api/overview", Authorization=login)[1])["hunt_status"]
    check("Mất kết nối Wazuh thì báo lỗi và ghi lại", code == 502 and hunt["failed_count"] == 1 and os.path.exists(server.HUNT_ERROR_LOG), hunt["last_error"][:80])
    httpd.shutdown()
    httpd.server_close()


def test_ai():
    print("\n== 5. AI không được suy diễn quá dữ liệu ==")

    def report(verdict, action="MONITOR_ONLY"):
        return {"verdict": verdict, "confidence": "Cao", "narrative": "x", "proposed_soar_action": action}

    check("Không có dấu hiệu nguy hiểm thì không được kết luận tấn công", ai_analyst.limit_verdict(report("TP (Tấn công thật)"), False)["verdict"].startswith("BA"))
    check("Có dấu hiệu nguy hiểm thì giữ kết luận tấn công", ai_analyst.limit_verdict(report("TP"), True)["verdict"] == "TP")
    check("Có dấu hiệu nguy hiểm thì AI không được đề xuất mở khóa", ai_analyst.limit_verdict(report("FP", "UNLOCK_SAFE"), True)["proposed_soar_action"] == "MONITOR_ONLY")
    masked = ai_analyst.mask_secrets(json.dumps({"cmd": 'net user kexau "Mat Khau 1" /add & app.exe --password=BiMat2'}))
    check("Che mật khẩu trước khi gửi AI", "Mat Khau" not in masked and "BiMat2" not in masked and json.loads(masked), masked)
    check("Không che nhầm câu hỏi về tài khoản", ai_analyst.mask_secrets("net user TTT trên máy này là gì") == "net user TTT trên máy này là gì")


if __name__ == "__main__":
    response._dispatch_wazuh_ar = fake_dispatch
    response._perimeter_iptables = lambda ip, action="block": (True, "ok")
    response.AUTO_RESPONSE_CONFIG["mode"] = "WAZUH_API"
    requests.Session.request = block_network
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)  # Không đụng vào dữ liệu thật của dự án
        write_json("data/baseline_profile.json", {"schema_version": 2, "agents": {}})
        try:
            for test in (test_response, test_wazuh_reply, test_roles, test_web, test_ai):
                test()
        finally:
            os.chdir(ROOT)
    print(f"\nKẾT QUẢ: {sum(RESULTS)}/{len(RESULTS)} đạt")
    sys.exit(0 if all(RESULTS) else 1)

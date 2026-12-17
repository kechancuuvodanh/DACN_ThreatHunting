import argparse
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config_manager import load_runtime_config
from core.parser import extract_record
from core.wazuh_client import (
    fetch_security_logs,
    fetch_syscheck_logs,
    fetch_sysmon_logs,
    fetch_system_logs,
    parse_security_record,
    parse_syscheck_record,
)
from engines.behavioral import run_behavioral_analysis
from engines.correlation import run_correlation_analysis
from engines.hypothesis import run_hypothesis_analysis
from engines.prioritizer import run_risk_prioritization
from engines.response import _can_lock_account, build_response_playbook, detect_network_zone


def _mk_hit(doc_id, ts, agent, agent_ip, eid, user, image, parent="", cmd="", dst_ip="", dst_port="", target_file="", target_obj="", details=""):
    return {
        "_id": doc_id,
        "_source": {
            "@timestamp": ts,
            "agent": {"id": "002" if "Remote" in agent else "001", "name": agent, "ip": agent_ip},
            "rule": {"id": f"sysmon_{eid}", "description": f"Sysmon Event {eid}", "groups": ["windows", "sysmon"]},
            "data": {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "eventID": str(eid)},
                    "eventdata": {
                        "user": user,
                        "image": image,
                        "parentImage": parent,
                        "commandLine": cmd,
                        "processGuid": f"{{GUID-{doc_id}}}",
                        "parentProcessGuid": f"{{PGUID-{agent}-{user}}}",
                        "processId": "4120",
                        "parentProcessId": "1024",
                        "logonId": "0x9999",
                        "sourceIp": agent_ip,
                        "destinationIp": dst_ip,
                        "destinationPort": str(dst_port) if dst_port else "",
                        "targetFilename": target_file,
                        "targetObject": target_obj,
                        "details": details,
                    },
                }
            },
        },
    }


def test_live_sources(hours):
    print(f"\n================ 1. KIỂM TRA NGUỒN DỮ LIỆU THẬT ({hours}h) ================")
    sys_hits, err = fetch_sysmon_logs(hours_back=hours, size=1000)
    print(f"[Sysmon]   {len(sys_hits)} bản ghi | err={err}")
    if sys_hits:
        recs = [extract_record(h) for h in sys_hits]
        print("           Theo ID:", dict(Counter(r["event_id"] for r in recs)))
        print("           Theo máy:", dict(Counter(r["agent"] for r in recs)))

    sec_hits, err = fetch_security_logs(hours_back=hours, size=500)
    print(f"[Security] {len(sec_hits)} bản ghi | err={err}")
    if sec_hits:
        sec_recs = [parse_security_record(h) for h in sec_hits]
        print("           Theo ID:", dict(Counter(r["event_id"] for r in sec_recs)))
        for r in sec_recs[:5]:
            print(f"           • {r['timestamp']} | {r['agent']} | ID {r['event_id']} | {r['user']} | logonId={r['logon_id']} | type={r['logon_type']}")

    win_sys_hits, err = fetch_system_logs(hours_back=hours, size=500)
    print(f"[System]   {len(win_sys_hits)} bản ghi | err={err}")
    if win_sys_hits:
        c = Counter(str(h.get("_source", {}).get("data", {}).get("win", {}).get("system", {}).get("eventID", "")) for h in win_sys_hits)
        print("           Theo ID:", dict(c))

    sc_hits, err = fetch_syscheck_logs(hours_back=hours, size=500, exclude_agents=("server",))
    print(f"[Syscheck] {len(sc_hits)} bản ghi (đã loại server Linux) | err={err}")
    if sc_hits:
        sc_recs = [parse_syscheck_record(h) for h in sc_hits]
        print("           Theo loại:", dict(Counter(r["target_type"] for r in sc_recs)))
        for r in sc_recs[:3]:
            print(f"           • {r['timestamp']} | {r['agent']} | {r['target_type']} ({r['event']}) | {r['path']}")


def _run_scenario(title, hits, profile, policy_cfg):
    records = [extract_record(h) for h in hits]
    hyp = run_hypothesis_analysis(records)
    beh = run_behavioral_analysis(records, profile, policy_cfg)
    result = {
        "total_events": len(records),
        "agent_counts": Counter(r["agent"] for r in records),
        **hyp,
        **beh,
    }
    result.update(run_correlation_analysis(records, hyp.get("k1_signals"), beh.get("k2_signals")))
    result.update(run_risk_prioritization(result, profile))

    print(f"\n--- {title} ---")
    eids = dict(Counter(r["event_id"] for r in records))
    conf = result["telemetry_confidence"]
    print(f"  Log: {len(records)} | Event ID: {eids} | Tin cậy: {conf['score']}/100 ({conf['level']})")
    print(f"  Ghi chú dữ liệu: {'; '.join(conf['notes'])}")
    cases = result.get("prioritized_cases", [])
    if not cases:
        print("  -> Không sinh hồ sơ cảnh báo (sạch / dưới ngưỡng).")
        return
    for c in cases:
        zone, _ = detect_network_zone(c["agent"], hits[0]["_source"]["agent"]["ip"])
        can_lock, lock_note = _can_lock_account(c["user"])
        acts, _, guard = build_response_playbook(c, zone, hits[0]["_source"]["agent"]["ip"])
        print(
            f"  -> {c['user']} [{c['user_role']}] | {c['priority_score']}đ {c['priority_tier']} | "
            f"K1_HR={c['has_high_risk_k1']} | policy={c['response_policy']} | "
            f"khóa_acc={can_lock} ({lock_note}) | số_lệnh={len(acts)}"
        )
        if guard:
            print(f"     Guardrail: {guard}")


def test_offline_scenarios():
    print("\n================ 2. KIỂM THỬ 6 KỊCH BẢN NGOẠI TUYẾN (DRY-RUN) ================")
    policy_cfg = load_runtime_config()["policy"]
    immature_profile = {
        "schema_version": 2,
        "agents": {
            "Win10": {"sample_hours": 4, "maturity": "IMMATURE", "hourly_volume_mean": 10, "hourly_volume_std": 2, "hourly_stats_by_eid": {}, "known_parent_child": {}, "known_user_procs": {}},
            "Remote-PC-002": {"sample_hours": 4, "maturity": "IMMATURE", "hourly_volume_mean": 10, "hourly_volume_std": 2, "hourly_stats_by_eid": {}, "known_parent_child": {}, "known_user_procs": {}},
        },
    }

    # 1. SYSTEM chạy nền ngoài giờ (22:30 +07 = 15:30Z)
    s1 = [
        _mk_hit("s1a", "2026-12-16T15:30:00Z", "Remote-PC-002", "192.168.64.130", 1, r"NT AUTHORITY\SYSTEM", r"C:\Windows\System32\svchost.exe", r"C:\Windows\System32\services.exe", "svchost.exe -k netsvcs"),
        _mk_hit("s1b", "2026-12-16T15:30:20Z", "Remote-PC-002", "192.168.64.130", 11, r"NT AUTHORITY\SYSTEM", r"C:\Windows\System32\TiWorker.exe", target_file=r"C:\Windows\SoftwareDistribution\tmp.dat"),
    ]
    _run_scenario("Kịch bản 1: SYSTEM chạy nền ngoài giờ (kỳ vọng: không P1, không khóa)", s1, immature_profile, policy_cfg)

    # 2. ADMIN chạy lệnh quản trị cơ bản trong giờ (10:00 +07 = 03:00Z)
    s2 = [
        _mk_hit("s2a", "2026-12-16T03:00:00Z", "Win10", "192.168.164.139", 1, r"WIN10\Admin", r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\cmd.exe", "whoami /all"),
        _mk_hit("s2b", "2026-12-16T03:00:15Z", "Win10", "192.168.164.139", 1, r"WIN10\Admin", r"C:\Windows\System32\ipconfig.exe", r"C:\Windows\System32\cmd.exe", "ipconfig /all"),
    ]
    _run_scenario("Kịch bản 2: ADMIN thao tác quản trị cơ bản (kỳ vọng: điểm thấp, không tự khóa)", s2, immature_profile, policy_cfg)

    # 3. ADMIN có kỹ thuật K1 nguy hiểm cao (encoded + Run key)
    s3 = [
        _mk_hit("s3a", "2026-12-16T15:40:00Z", "Win10", "192.168.164.139", 1, r"WIN10\Admin", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Windows\System32\cmd.exe", "powershell.exe -w hidden -ep bypass -enc SQBFAFgA"),
        _mk_hit("s3b", "2026-12-16T15:40:25Z", "Win10", "192.168.164.139", 13, r"WIN10\Admin", r"C:\Windows\System32\reg.exe", target_obj=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabTest", details=r"C:\Users\Public\a.exe"),
        _mk_hit("s3c", "2026-12-16T15:40:40Z", "Win10", "192.168.164.139", 11, r"WIN10\Admin", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", target_file=r"C:\Users\Public\a.ps1"),
    ]
    _run_scenario("Kịch bản 3: ADMIN chạy K1 nguy hiểm (kỳ vọng: điểm cao / REQUIRE_APPROVAL, không tự khóa)", s3, immature_profile, policy_cfg)

    # 4. STANDARD_USER chỉ hoạt động ngoài giờ + tạo tệp bình thường (baseline non)
    s4 = [
        _mk_hit("s4a", "2026-12-16T16:00:00Z", "Win10", "192.168.164.139", 1, r"WIN10\TTT", r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Windows\explorer.exe", "chrome.exe"),
        _mk_hit("s4b", "2026-12-16T16:00:30Z", "Win10", "192.168.164.139", 11, r"WIN10\TTT", r"C:\Windows\System32\notepad.exe", target_file=r"C:\Users\TTT\Documents\note.txt"),
    ]
    _run_scenario("Kịch bản 4: STANDARD_USER chỉ lệch chuẩn ngoài giờ + Baseline non (kỳ vọng: khóa trần < P1)", s4, immature_profile, policy_cfg)

    # 5. STANDARD_USER chuỗi đa bằng chứng ID 1 + 3 + 11 + 13 nguy hiểm cao
    s5 = [
        _mk_hit("s5a", "2026-12-16T15:50:00Z", "Win10", "192.168.164.139", 1, r"WIN10\TTT", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", "powershell.exe -w hidden -ep bypass -enc SQBFAFgA"),
        _mk_hit("s5b", "2026-12-16T15:50:15Z", "Win10", "192.168.164.139", 3, r"WIN10\TTT", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", dst_ip="185.220.101.5", dst_port="4444"),
        _mk_hit("s5c", "2026-12-16T15:50:30Z", "Win10", "192.168.164.139", 11, r"WIN10\TTT", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", target_file=r"C:\Users\TTT\AppData\Local\Temp\drop.ps1"),
        _mk_hit("s5d", "2026-12-16T15:50:45Z", "Win10", "192.168.164.139", 13, r"WIN10\TTT", r"C:\Windows\System32\reg.exe", target_obj=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater", details=r"powershell -f C:\Users\TTT\AppData\Local\Temp\drop.ps1"),
    ]
    _run_scenario("Kịch bản 5: STANDARD_USER chuỗi ID 1+3+11+13 nguy hiểm (kỳ vọng: P1 AUTO_CONTAIN)", s5, immature_profile, policy_cfg)

    # 6. Kiểm tra có ID 3 & ID 22 (mất cảnh báo thiếu ID 3 và đếm động ID 22)
    s6 = s5 + [
        _mk_hit("s6a", "2026-12-16T15:50:10Z", "Win10", "192.168.164.139", 22, r"WIN10\TTT", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
    ]
    _run_scenario("Kịch bản 6: Có thêm Sysmon ID 3 & ID 22 (kỳ vọng: hết cảnh báo thiếu ID 3, đếm động ID 22)", s6, immature_profile, policy_cfg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=int, default=168, help="Cửa sổ thời gian kéo log thật (mặc định 168h)")
    parser.add_argument("--offline-only", action="store_true", help="Chỉ chạy 6 kịch bản ngoại tuyến")
    args = parser.parse_args()
    if not args.offline_only:
        test_live_sources(args.hours)
    test_offline_scenarios()

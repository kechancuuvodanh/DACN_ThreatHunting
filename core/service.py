import json
import os
from collections import Counter

from config.settings import BASELINE_FILE
from core.config_manager import load_runtime_config
from core.parser import is_powershell_self_test, normalize_baseline, parse_records
from core.storage import write_json
from core.wazuh_client import fetch_sysmon_logs
from engines.behavioral import build_baseline_profile, run_behavioral_analysis
from engines.correlation import run_correlation_analysis
from engines.evidence import save_hunt_evidence
from engines.hypothesis import run_hypothesis_analysis
from engines.prioritizer import run_risk_prioritization
from engines.response import run_auto_response


def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return None, f"Chưa có file {BASELINE_FILE} (Chạy: python3 main.py --build-baseline)"
    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as f:
            return normalize_baseline(json.load(f)), None
    except Exception as exc:
        return None, f"Lỗi đọc file {BASELINE_FILE}: {exc}"


def rebuild_baseline(baseline_hours=168, exclude_recent_hours=2):
    hits, err = fetch_sysmon_logs(hours_back=baseline_hours, hours_end=exclude_recent_hours)
    if err:
        return None, f"Lỗi truy vấn dữ liệu nền: {err}"

    if not hits and exclude_recent_hours > 0:
        return None, f"Không có log ngoài cửa sổ loại trừ {exclude_recent_hours}h. Thử chạy lại với --exclude-hours 0."

    records = parse_records(hits)
    if not records:
        return None, "Không tìm thấy sự kiện Sysmon nào để xây dựng đường cơ sở."

    records = [r for r in records if not is_powershell_self_test(r)]
    profile = build_baseline_profile(records, baseline_hours, exclude_recent_hours)
    write_json(BASELINE_FILE, profile)
    return profile, None


def run_hunting_cycle(hours_back=None):
    runtime_cfg = load_runtime_config()
    effective_hours = hours_back if hours_back is not None else runtime_cfg["terminal_display"]["hunt_hours"]

    hits, fetch_err = fetch_sysmon_logs(hours_back=effective_hours)
    records = parse_records(hits)
    profile, base_err = load_baseline()

    # Vẫn đếm đủ sự kiện đã nhận, chỉ không phân tích tệp PowerShell tự tạo
    hunt_records = [r for r in records if not is_powershell_self_test(r)]
    hyp = run_hypothesis_analysis(hunt_records)
    beh = run_behavioral_analysis(hunt_records, profile, runtime_cfg["policy"])

    result = {
        "fetch_err": fetch_err,
        "base_err": base_err,
        "profile": profile,
        "policy": runtime_cfg["policy"],
        "display_cfg": runtime_cfg["terminal_display"],
        "hours_back": effective_hours,
        "total_events": len(records),
        "agent_counts": Counter(r["agent"] for r in records),
        **hyp,
        **beh,
    }

    result.update(run_correlation_analysis(records, hyp.get("k1_signals"), beh.get("k2_signals")))
    result.update(run_risk_prioritization(result, profile))
    if not fetch_err:
        result.update(save_hunt_evidence(result, records))
        result.update(run_auto_response(result, records))

    return result

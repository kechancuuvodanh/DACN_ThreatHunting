#!/usr/bin/env python3
"""Kiểm tra AI có kết nối được và đọc đúng hồ sơ không.

Cách dùng:  python3 scripts/kiem_tra_ai.py [CASE-XXXXXX]
Chỉ đọc dữ liệu, không khóa/mở khóa máy nào và không ghi báo cáo.
"""
import json
import os
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from config.settings import AI_BASE_URL, CASES_INDEX_FILE
from engines.ai_analyst import _build_prompt, _call_llm, _get_ai_config, extract_json_object, load_case_anywhere


def main():
    provider, api_key, model = _get_ai_config()
    print(f"[1] Nhà cung cấp: {provider} | Model: {model}")
    if provider == "ollama":
        print(f"    Địa chỉ AI nội bộ: {AI_BASE_URL}")
    else:
        print("    CẢNH BÁO: đang dùng dịch vụ bên ngoài, dữ liệu hồ sơ sẽ ra Internet.")

    if len(sys.argv) > 1:
        case_id = sys.argv[1]
    else:
        try:
            with open(CASES_INDEX_FILE, "r", encoding="utf-8") as f:
                case_id = json.load(f)["cases"][0]["case_id"]
        except Exception:
            print("[LỖI] Chưa có hồ sơ nào. Hãy chạy quét trước, hoặc truyền mã CASE vào lệnh.")
            return 1

    case = load_case_anywhere(case_id)
    if not case or not case.get("events"):
        print(f"[LỖI] Không đọc được sự kiện của hồ sơ {case_id}")
        return 1
    print(f"[2] Đã đọc {case['case_id']}: {case['agent']} / {case['user']}, {len(case['events'])} sự kiện")

    started = time.time()
    try:
        raw = _call_llm(provider, api_key, model, _build_prompt(case))
    except Exception as exc:
        print(f"[LỖI] {exc}")
        return 1
    print(f"[3] AI trả lời sau {time.time() - started:.1f} giây")

    answer = extract_json_object(raw)
    if not answer or not answer.get("narrative"):
        print("[LỖI] AI không trả đúng định dạng. Nội dung nhận được:")
        print(raw[:500])
        return 1
    print(f"[4] Kết luận: {answer.get('verdict')} (tin cậy: {answer.get('confidence')})")
    print(f"    {answer['narrative']}")
    print("ĐẠT: AI kết nối được, đọc được hồ sơ và trả lời đúng định dạng.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

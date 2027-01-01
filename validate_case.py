#!/usr/bin/env python3
import argparse
import json
import os
from datetime import datetime

from config.settings import EVIDENCE_DIR, LOCAL_TZ, VALIDATION_FILE
from core.storage import write_json


def main():
    parser = argparse.ArgumentParser(description="Kỹ thuật 5 - Ghi nhận kết quả kiểm chứng hồ sơ điều tra")
    parser.add_argument("case_id", help="Mã hồ sơ (vd: CH-A1B2C3, H1-9F8E7D)")
    parser.add_argument("verdict", choices=["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_ADMIN"], help="Kết luận kiểm chứng")
    parser.add_argument("--note", default="", help="Lý do / bằng chứng đối chiếu")
    args = parser.parse_args()

    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    data = {}
    if os.path.exists(VALIDATION_FILE):
        with open(VALIDATION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

    data[args.case_id.upper()] = {
        "verdict": args.verdict,
        "note": args.note or "Đã kiểm chứng thủ công bởi nhà phân tích",
        "validated_at": datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }

    write_json(VALIDATION_FILE, data)

    print(f"[✓] Đã lưu kiểm chứng cho [{args.case_id.upper()}] -> {args.verdict} vào {VALIDATION_FILE}")


if __name__ == "__main__":
    main()

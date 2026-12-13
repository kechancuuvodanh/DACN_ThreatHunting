import argparse

from config.settings import BASELINE_FILE
from core.service import rebuild_baseline, run_hunting_cycle
from ui.terminal.monitor import start_terminal_monitor
from ui.terminal.renderer import build_cycle_block
from ui.terminal.theme import GREEN, RED, RESET


def run_cli_baseline(baseline_hours, exclude_hours):
    print(f"\n[*] Đang học đường cơ sở từ {baseline_hours}h trước đến {exclude_hours}h trước...")
    profile, err = rebuild_baseline(baseline_hours=baseline_hours, exclude_recent_hours=exclude_hours)
    if err:
        print(f"{RED}[✖] {err}{RESET}")
        return

    for agent_name, data in profile["agents"].items():
        print(
            f"{GREEN}[+] Baseline [{agent_name}]:{RESET} {data['total_events']} sự kiện | "
            f"{len(data['known_parent_child'])} cặp Cha->Con | "
            f"Trung bình: {data['hourly_volume_mean']:.1f} ± {data['hourly_volume_std']:.1f} sự kiện/giờ"
        )
    print(f"{GREEN}[*] Đã lưu thành công vào {BASELINE_FILE}.{RESET}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Threat Hunting Platform (Layered Architecture)")
    parser.add_argument("--build-baseline", action="store_true", help="Học đường cơ sở từ dữ liệu thật")
    parser.add_argument("--baseline-hours", type=int, default=168, help="Số giờ lịch sử để học nền (mặc định 168h)")
    parser.add_argument("--exclude-hours", type=int, default=2, help="Loại trừ N giờ gần nhất khi học nền")
    parser.add_argument("--hunt-hours", type=int, default=None, help="Ghi đè phạm vi giờ quét")
    parser.add_argument("--watch", action="store_true", help="Chạy giao diện giám sát trên Terminal")
    parser.add_argument("--interval", type=int, default=None, help="Ghi đè chu kỳ làm mới (giây)")
    parser.add_argument("--history", type=int, default=None, help="Ghi đè số chu kỳ giữ trên Terminal")
    args = parser.parse_args()

    if args.build_baseline:
        run_cli_baseline(args.baseline_hours, args.exclude_hours)
    elif args.watch:
        start_terminal_monitor(hours_back=args.hunt_hours, interval=args.interval, history_size=args.history)
    else:
        res = run_hunting_cycle(hours_back=args.hunt_hours)
        print(build_cycle_block(res, cycle=1, interval=res["display_cfg"]["interval"]))

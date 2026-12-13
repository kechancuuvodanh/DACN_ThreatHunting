import os
import signal
import sys
import time
from collections import deque

from config.settings import PID_FILE
from core.config_manager import load_runtime_config
from core.service import run_hunting_cycle
from ui.terminal.renderer import build_cycle_block, build_footer, summarize_cycle
from ui.terminal.theme import CYAN, RESET, YELLOW

RESTART_REQUESTED = False
STOP_REQUESTED = False


def _handle_reload(signum, frame):
    global RESTART_REQUESTED
    RESTART_REQUESTED = True


def _handle_stop(signum, frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True


def start_terminal_monitor(hours_back=None, interval=None, history_size=None):
    signal.signal(signal.SIGUSR1, _handle_reload)
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    with open(PID_FILE, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))

    init_disp = load_runtime_config()["terminal_display"]
    init_max = max(1, history_size or init_disp["history_size"])
    history = deque(maxlen=init_max)
    cycle_blocks = deque(maxlen=init_max)
    cycle = 0

    try:
        while not STOP_REQUESTED:
            cycle += 1
            result = run_hunting_cycle(hours_back=hours_back)
            d_cfg = result["display_cfg"]

            eff_interval = max(5, interval or d_cfg.get("interval", 30))
            eff_max = max(1, history_size or d_cfg.get("history_size", 5))
            if history.maxlen != eff_max:
                history = deque(history, maxlen=eff_max)
                cycle_blocks = deque(cycle_blocks, maxlen=eff_max)

            history.append(summarize_cycle(cycle, result))
            cycle_blocks.append(build_cycle_block(result, cycle, eff_interval))

            cycle_gap = "\n" * max(2, d_cfg.get("cycle_gap_lines", 5))
            parts = [cycle_gap.join(cycle_blocks)]
            if d_cfg.get("show_footer_history", True):
                parts.append(build_footer(history, cycle, eff_interval))

            sys.stdout.write("\033[2J\033[3J\033[H" + "\n\n\n".join(parts) + "\n")
            sys.stdout.flush()

            waited = 0.0
            while waited < eff_interval and not STOP_REQUESTED and not RESTART_REQUESTED:
                time.sleep(0.5)
                waited += 0.5

            if RESTART_REQUESTED:
                print(f"\n{CYAN}[↻] Nhận lệnh cập nhật — Đang nạp lại toàn bộ hệ thống...{RESET}")
                time.sleep(0.4)
                os.execv(sys.executable, [sys.executable] + sys.argv)
    finally:
        if os.path.exists(PID_FILE):
            try:
                os.remove(PID_FILE)
            except OSError:
                pass
        print(f"\n{YELLOW}[*] Đã dừng Threat Hunting Monitor an toàn.{RESET}")

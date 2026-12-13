import copy
import json
import os

from config.settings import DATA_DIR, DAY_NAMES, DEFAULT_RUNTIME_CONFIG, RUNTIME_CONFIG_FILE


def _deep_merge(base, override):
    result = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def ensure_runtime_config():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(RUNTIME_CONFIG_FILE):
        save_runtime_config(DEFAULT_RUNTIME_CONFIG)


def load_runtime_config():
    ensure_runtime_config()
    try:
        with open(RUNTIME_CONFIG_FILE, "r", encoding="utf-8") as f:
            user_cfg = json.load(f)
        return _deep_merge(DEFAULT_RUNTIME_CONFIG, user_cfg)
    except Exception:
        return copy.deepcopy(DEFAULT_RUNTIME_CONFIG)


def save_runtime_config(cfg):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(RUNTIME_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


def get_policy_for_agent(policy_cfg, agent_name):
    return policy_cfg.get("agent_overrides", {}).get(agent_name, policy_cfg)


def format_policy_text(policy_cfg):
    days = sorted(set(policy_cfg.get("workdays", [0, 1, 2, 3, 4])))
    if days == [0, 1, 2, 3, 4]:
        day_str = "T2-T6"
    elif days == [0, 1, 2, 3, 4, 5]:
        day_str = "T2-T7"
    elif days == [0, 1, 2, 3, 4, 5, 6]:
        day_str = "Cả tuần"
    else:
        day_str = ",".join(DAY_NAMES.get(d, str(d)) for d in days)
    return f"{day_str} | {policy_cfg['start_hour']:02d}:00-{policy_cfg['end_hour']:02d}:00"

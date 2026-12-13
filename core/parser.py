from datetime import datetime

from config.settings import LOCAL_TZ


def basename_win(path):
    if not path:
        return "unknown"
    return path.replace("\\", "/").split("/")[-1].lower()


def parse_local_dt(ts_str):
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.astimezone(LOCAL_TZ)
    except Exception:
        return None


def extract_record(hit):
    src = hit.get("_source", {})
    win = src.get("data", {}).get("win", {})
    sys_data = win.get("system", {})
    evt = win.get("eventdata", {})
    agent = src.get("agent", {})
    rule = src.get("rule", {})

    return {
        "doc_id": hit.get("_id", ""),
        "timestamp": src.get("@timestamp", ""),
        "dt": parse_local_dt(src.get("@timestamp", "")),
        "agent": agent.get("name", "Unknown"),
        "agent_id": agent.get("id", "N/A"),
        "agent_ip": agent.get("ip", ""),
        "event_id": str(sys_data.get("eventID", "")),
        "rule_id": str(rule.get("id", "")),
        "rule_desc": rule.get("description", ""),
        "user": evt.get("user", "N/A"),
        "image": evt.get("image", ""),
        "image_name": basename_win(evt.get("image", "")),
        "parent_image": evt.get("parentImage", ""),
        "parent_name": basename_win(evt.get("parentImage", "")),
        "command_line": evt.get("commandLine", ""),
        "process_guid": evt.get("processGuid", ""),
        "parent_process_guid": evt.get("parentProcessGuid", ""),
        "process_id": str(evt.get("processId", "")),
        "parent_process_id": str(evt.get("parentProcessId", "")),
        "logon_id": evt.get("logonId", ""),
        "source_ip": evt.get("sourceIp", ""),
        "dst_ip": evt.get("destinationIp", ""),
        "dst_port": str(evt.get("destinationPort", "")),
        "target_object": evt.get("targetObject", ""),
        "details": evt.get("details", ""),
        "target_filename": evt.get("targetFilename", ""),
    }

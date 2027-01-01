import json

import requests
import urllib3

from config.settings import INDEXER_PASSWORD, INDEXER_PORT, INDEXER_USER, SYSMON_MAX_EVENTS, SYSMON_PAGE_SIZE, WAZUH_IP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_SECURITY_EIDS = ("4624", "4625", "4634", "4647", "4672", "4616", "4720", "4732")
DEFAULT_SYSTEM_EIDS = ("7040", "7045", "1074", "1014", "6005", "6006")


def _build_time_filter(hours_back=24, hours_end=0):
    time_filter = {"gte": f"now-{hours_back}h"}
    if hours_end > 0:
        time_filter["lt"] = f"now-{hours_end}h"
    return time_filter


def _post_search(query, timeout=30):
    url = f"https://{WAZUH_IP}:{INDEXER_PORT}/wazuh-alerts-*/_search"
    try:
        resp = requests.post(
            url,
            auth=(INDEXER_USER, INDEXER_PASSWORD),
            headers={"Content-Type": "application/json"},
            data=json.dumps(query),
            verify=False,
            timeout=timeout,
        )
        if resp.status_code == 200:
            return resp.json().get("hits", {}).get("hits", []), None
        return [], f"HTTP {resp.status_code} từ Wazuh Indexer"
    except requests.exceptions.ConnectionError:
        return [], f"Không kết nối được {WAZUH_IP}:{INDEXER_PORT} (Kiểm tra lại SSH Tunnel)"
    except requests.exceptions.Timeout:
        return [], "Hết thời gian chờ phản hồi từ Wazuh Indexer (Timeout)"
    except Exception as exc:
        return [], str(exc)


def fetch_sysmon_logs(hours_back=24, hours_end=0, size=SYSMON_MAX_EVENTS):
    """Lấy log Sysmon mới nhất trước, chia nhiều trang để không bỏ sót khi log nhiều."""
    time_filter = _build_time_filter(hours_back, hours_end)
    found = {}
    while len(found) < size:
        page_size = min(SYSMON_PAGE_SIZE, size)
        hits, err = _post_search({
            "size": page_size,
            "query": {
                "bool": {
                    "must": [
                        {"match": {"rule.groups": "sysmon"}},
                        {"range": {"@timestamp": time_filter}},
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
        })
        if err:
            return [], err

        before = len(found)
        for hit in hits:
            found.setdefault(hit["_id"], hit)
        if len(hits) < page_size or len(found) == before:
            break
        # Trang sau lấy lại đúng mốc cuối để không mất sự kiện trùng thời gian, phần trùng đã lọc theo _id
        time_filter = {"gte": time_filter["gte"], "lte": hits[-1]["_source"]["@timestamp"]}

    return list(found.values())[:size], None


def fetch_security_logs(hours_back=168, hours_end=0, size=1000, event_ids=None, agents=None):
    must = [
        {"term": {"data.win.system.channel": "Security"}},
        {"range": {"@timestamp": _build_time_filter(hours_back, hours_end)}},
    ]
    eids = list(event_ids) if event_ids else list(DEFAULT_SECURITY_EIDS)
    if eids:
        must.append({"terms": {"data.win.system.eventID": [str(e) for e in eids]}})
    if agents:
        must.append({"terms": {"agent.name": list(agents)}})

    query = {
        "size": size,
        "query": {"bool": {"must": must}},
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    return _post_search(query)


def fetch_system_logs(hours_back=168, hours_end=0, size=1000, event_ids=None, agents=None):
    must = [
        {"term": {"data.win.system.channel": "System"}},
        {"range": {"@timestamp": _build_time_filter(hours_back, hours_end)}},
    ]
    eids = list(event_ids) if event_ids else list(DEFAULT_SYSTEM_EIDS)
    if eids:
        must.append({"terms": {"data.win.system.eventID": [str(e) for e in eids]}})
    if agents:
        must.append({"terms": {"agent.name": list(agents)}})

    query = {
        "size": size,
        "query": {"bool": {"must": must}},
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    return _post_search(query)


def fetch_syscheck_logs(hours_back=168, hours_end=0, size=1500, agents=None, exclude_agents=("server",)):
    must = [
        {"term": {"rule.groups": "syscheck"}},
        {"range": {"@timestamp": _build_time_filter(hours_back, hours_end)}},
    ]
    if agents:
        must.append({"terms": {"agent.name": list(agents)}})
    bool_q = {"must": must}
    if exclude_agents and not agents:
        bool_q["must_not"] = [{"terms": {"agent.name": list(exclude_agents)}}]

    query = {
        "size": size,
        "query": {"bool": bool_q},
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    return _post_search(query)


def _pick(data, *keys, default=""):
    for k in keys:
        v = data.get(k)
        if v is None:
            continue
        s = str(v).strip()
        if s and s != "-":
            return s
    return default


def parse_security_record(hit):
    src = hit.get("_source", {})
    win = src.get("data", {}).get("win", {})
    sys_data = win.get("system", {})
    evt = win.get("eventdata", {}) or {}
    agent = src.get("agent", {})
    rule = src.get("rule", {})

    domain = _pick(evt, "targetDomainName", "subjectDomainName")
    user = _pick(evt, "targetUserName", "subjectUserName", default="N/A")
    full_user = f"{domain}\\{user}" if domain and user != "N/A" else user

    return {
        "doc_id": hit.get("_id", ""),
        "timestamp": src.get("@timestamp", ""),
        "agent": agent.get("name", "Unknown"),
        "agent_id": agent.get("id", "N/A"),
        "agent_ip": agent.get("ip", ""),
        "channel": sys_data.get("channel", "Security"),
        "event_id": str(sys_data.get("eventID", "")),
        "rule_id": str(rule.get("id", "")),
        "rule_desc": rule.get("description", ""),
        "user": full_user,
        "user_sid": _pick(evt, "targetUserSid", "subjectUserSid"),
        "logon_id": _pick(evt, "targetLogonId", "subjectLogonId"),
        "logon_type": _pick(evt, "logonType"),
        "source_ip": _pick(evt, "ipAddress"),
        "workstation": _pick(evt, "workstationName"),
        "privilege_list": _pick(evt, "privilegeList"),
        "status": _pick(evt, "status"),
        "sub_status": _pick(evt, "subStatus"),
    }


def parse_syscheck_record(hit):
    src = hit.get("_source", {})
    sc = src.get("syscheck", {}) or {}
    agent = src.get("agent", {})
    rule = src.get("rule", {})
    groups = rule.get("groups", []) or []

    return {
        "doc_id": hit.get("_id", ""),
        "timestamp": src.get("@timestamp", ""),
        "agent": agent.get("name", "Unknown"),
        "agent_id": agent.get("id", "N/A"),
        "rule_id": str(rule.get("id", "")),
        "rule_desc": rule.get("description", ""),
        "target_type": "registry" if "syscheck_registry" in groups else "file",
        "event": sc.get("event", ""),
        "path": sc.get("path", ""),
        "uname_after": sc.get("uname_after", ""),
        "changed_attributes": sc.get("changed_attributes", []),
    }

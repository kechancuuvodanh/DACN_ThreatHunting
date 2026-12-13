import json

import requests
import urllib3

from config.settings import INDEXER_PASSWORD, INDEXER_PORT, INDEXER_USER, WAZUH_IP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def fetch_sysmon_logs(hours_back=24, hours_end=0, size=3000):
    url = f"https://{WAZUH_IP}:{INDEXER_PORT}/wazuh-alerts-*/_search"
    time_filter = {"gte": f"now-{hours_back}h"}
    if hours_end > 0:
        time_filter["lt"] = f"now-{hours_end}h"

    query = {
        "size": size,
        "query": {
            "bool": {
                "must": [
                    {"match": {"rule.groups": "sysmon"}},
                    {"range": {"@timestamp": time_filter}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    try:
        resp = requests.post(
            url,
            auth=(INDEXER_USER, INDEXER_PASSWORD),
            headers={"Content-Type": "application/json"},
            data=json.dumps(query),
            verify=False,
            timeout=15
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

import hashlib
import re
from collections import defaultdict
from datetime import timedelta

from config.settings import (
    AUTOSTART_SIGNS,
    CORRELATION_WINDOW_MINUTES,
    SEVERE_SIGNS,
    SYSTEM_ACCOUNT_EXACT,
    SYSTEM_ACCOUNT_PREFIXES,
)


def _is_system_account(user_str):
    low = (user_str or "").strip().lower()
    if low in SYSTEM_ACCOUNT_EXACT or low.endswith("$"):
        return True
    return any(low.startswith(pref) for pref in SYSTEM_ACCOUNT_PREFIXES)


def _build_guid_user_map(records):
    """Ánh xạ (agent, process_guid) -> user từ toàn bộ log (đặc biệt ID 1) để gán lại user cho ID 11/13."""
    guid_user = {}
    for r in records:
        pguid = (r.get("process_guid") or "").strip().lower()
        user = (r.get("user") or "").strip()
        if pguid and user and user != "N/A":
            guid_user[(r["agent"], pguid)] = user
    return guid_user


def _merge_k1_k2_signals(k1_signals, k2_signals, guid_user_map):
    """Hợp nhất các sự kiện đã được K1 và K2 chọn lọc theo doc_id (tránh trùng sự kiện)."""
    merged = {}

    for idx, sig in enumerate(k1_signals + k2_signals):
        r = sig["record"]
        if not r.get("dt"):
            continue

        # Bỏ qua nhiễu hệ thống của wazuh-agent
        if r["parent_name"] == "wazuh-agent.exe" or r["image_name"] == "wazuh-agent.exe":
            continue

        doc_key = r.get("doc_id") or f"{r['agent']}|{r['timestamp']}|{r['event_id']}|{r['image_name']}|{idx}"

        # Xác định đúng tài khoản thực thi (ưu tiên user gốc, nếu N/A thì tra theo ProcessGuid)
        user = (r.get("user") or "N/A").strip()
        pguid = (r.get("process_guid") or "").strip().lower()
        ppguid = (r.get("parent_process_guid") or "").strip().lower()
        if user == "N/A":
            user = guid_user_map.get((r["agent"], pguid)) or guid_user_map.get((r["agent"], ppguid)) or "N/A"

        if doc_key not in merged:
            merged[doc_key] = {
                "doc_id": r.get("doc_id", ""),
                "record": r,
                "dt": r["dt"],
                "agent": r["agent"],
                "user": user,
                "event_id": r["event_id"],
                "process_guid": pguid,
                "parent_process_guid": ppguid,
                "logon_id": (r.get("logon_id") or "").strip().lower(),
                "sources": [sig["source"]],
                "tactics": [sig["tactic"]],
                "mitre": list(sig.get("mitre", [])),
                "reasons": list(sig.get("reasons", [])),
                "high_risk": list(sig.get("high_risk", [])),
                "score": sig["score"],
                "action_label": sig["action_label"],
                "action_detail": sig["action_detail"],
            }
        else:
            node = merged[doc_key]
            if sig["source"] not in node["sources"]:
                node["sources"].append(sig["source"])
            if sig["tactic"] not in node["tactics"]:
                node["tactics"].append(sig["tactic"])
            for mt in sig.get("mitre", []):
                if mt not in node["mitre"]:
                    node["mitre"].append(mt)
            for rs in sig.get("reasons", []):
                if rs not in node["reasons"]:
                    node["reasons"].append(rs)
            node["high_risk"].extend(x for x in sig.get("high_risk", []) if x not in node["high_risk"])
            # Cộng thưởng cộng hưởng nếu cùng 1 sự kiện bị cả K1 và K2 phát hiện
            node["score"] = min(100, max(node["score"], sig["score"]) + 10)
            if sig["source"].startswith("K1"):
                node["action_label"] = sig["action_label"]
                node["action_detail"] = sig["action_detail"]

    return list(merged.values())


def _techniques(nodes):
    """Các kỹ thuật nguy hiểm khác nhau, bỏ tên tệp đi kèm sau dấu hai chấm hoặc trong ngoặc."""
    return {
        "Cài tự khởi động" if reason.startswith(AUTOSTART_SIGNS) else re.split(r"[:(]", reason)[0].strip()
        for x in nodes for reason in x["high_risk"]
    }


def _is_severe(nodes):
    return any(reason.startswith(SEVERE_SIGNS) for x in nodes for reason in x["high_risk"])


class _UnionFind:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def run_correlation_analysis(records, k1_signals=None, k2_signals=None):
    k1_signals = k1_signals or []
    k2_signals = k2_signals or []

    guid_user_map = _build_guid_user_map(records)
    nodes = _merge_k1_k2_signals(k1_signals, k2_signals, guid_user_map)

    if not nodes:
        return {"chains": [], "correlated_event_count": 0, "unlinked_suspicious_count": 0}

    # Gom toàn bộ sự kiện đã chọn lọc theo đúng 1 máy + 1 tài khoản cụ thể
    by_entity = defaultdict(list)
    for node in nodes:
        by_entity[(node["agent"], node["user"])].append(node)

    window = timedelta(minutes=CORRELATION_WINDOW_MINUTES)
    chains = []
    correlated_events = 0
    unlinked_events = 0
    used_keys = set()

    for (agent, user), entity_nodes in by_entity.items():
        # Sắp xếp tăng dần theo thời gian để dựng đúng diễn biến hành động
        entity_nodes.sort(key=lambda x: x["dt"])
        n = len(entity_nodes)
        is_sys = _is_system_account(user)

        uf = _UnionFind(n)
        link_reasons = defaultdict(set)
        guid_index = defaultdict(list)
        logon_index = defaultdict(list)

        for i, cur in enumerate(entity_nodes):
            pguid = cur["process_guid"]
            ppguid = cur["parent_process_guid"]
            logon = cur["logon_id"]

            # 1. Liên kết cùng ProcessGuid (ID 1 <-> ID 11 <-> ID 13 <-> ID 3 của cùng tiến trình)
            if pguid:
                for prev in guid_index[pguid]:
                    uf.union(i, prev)
                    link_reasons[(i, prev)].add("Cùng ProcessGuid")
                guid_index[pguid].append(i)

            # 2. Liên kết cây tiến trình Cha -> Con
            if ppguid and ppguid in guid_index:
                for prev in guid_index[ppguid]:
                    uf.union(i, prev)
                    link_reasons[(i, prev)].add("Cây tiến trình (ParentProcessGuid -> ProcessGuid)")

            # 3. Với tài khoản người dùng thật: nối phiên đăng nhập LogonId hoặc chuỗi thao tác liên tục trong cửa sổ 15 phút
            if not is_sys:
                if logon and logon not in {"0x0", "0x3e7", "0x3e4", "0x3e5"}:
                    for prev in reversed(logon_index[logon]):
                        if (cur["dt"] - entity_nodes[prev]["dt"]) <= window:
                            uf.union(i, prev)
                            link_reasons[(i, prev)].add(f"Cùng phiên đăng nhập (LogonId {logon})")
                        else:
                            break
                    logon_index[logon].append(i)

                if i > 0 and (cur["dt"] - entity_nodes[i - 1]["dt"]) <= window:
                    uf.union(i, i - 1)
                    link_reasons[(i, i - 1)].add(
                        f"Chuỗi thao tác liên tục trên cùng máy & tài khoản (<={CORRELATION_WINDOW_MINUTES} phút)"
                    )

        clusters = defaultdict(list)
        for i in range(n):
            clusters[uf.find(i)].append(i)

        # Chuỗi phải có từ 2 sự kiện trở lên và không phải toàn nhiễu điểm thấp.
        # Chuỗi chỉ có một kỹ thuật dễ nhầm thì chưa đủ để tự khóa, chuyển sang phần cộng dồn.
        groups, leftovers, single = [], [], []
        for idxs in clusters.values():
            steps = [entity_nodes[k] for k in idxs]
            tactics = {t for x in steps for t in x["tactics"]}
            if len(steps) < 2 or (max(x["score"] for x in steps) < 25 and len(tactics) < 2):
                leftovers.extend(idxs)
            elif len(_techniques(steps)) == 1 and not _is_severe(steps):
                single.extend(idxs)
            else:
                groups.append((idxs, ""))

        # Dấu hiệu nguy hiểm đứng lẻ không bị bỏ qua: cộng dồn theo máy và tài khoản để bắt tấn công chậm
        risky = [k for k in leftovers if entity_nodes[k]["high_risk"]]
        unlinked_events += len(leftovers) - len(risky)
        # Dấu hiệu rất nặng thì một mình cũng đủ thành hồ sơ riêng
        groups.extend(([k], "") for k in risky if _is_severe([entity_nodes[k]]))
        risky = [k for k in risky if not _is_severe([entity_nodes[k]])]
        if risky or single:
            weak = risky + single
            if len(_techniques([entity_nodes[k] for k in weak])) >= 2:
                kind = "SLOW"
            else:
                kind = "SINGLE" if single else "WATCH"
            groups.append((weak, kind))

        for idxs, kind in groups:
            idxs.sort(key=lambda k: entity_nodes[k]["dt"])
            seq = [entity_nodes[k] for k in idxs]

            all_sources = list(dict.fromkeys(s for x in seq for s in x["sources"]))
            has_k1 = any(s.startswith("K1") for s in all_sources)
            has_k2 = any(s.startswith("K2") for s in all_sources)
            all_tactics = list(dict.fromkeys(t for x in seq for t in x["tactics"]))
            all_mitre = list(dict.fromkeys(m for x in seq for m in x["mitre"]))
            all_eids = sorted({x["event_id"] for x in seq})
            max_step_score = max(x["score"] for x in seq)

            idx_set = set(idxs)
            reasons_set = set()
            for (a, b), rset in link_reasons.items():
                if a in idx_set and b in idx_set:
                    reasons_set.update(rset)
            if kind == "SLOW":
                reasons_set.add("Nhiều kỹ thuật nguy hiểm khác nhau cộng dồn trên cùng máy & tài khoản, chưa có bằng chứng nhân quả trực tiếp")

            correlated_events += len(seq)
            start_dt = seq[0]["dt"]
            end_dt = seq[-1]["dt"]
            duration_sec = int((end_dt - start_dt).total_seconds())

            # Mã hồ sơ ổn định theo Máy + Tài khoản + Khung giờ bắt đầu + Tập chiến thuật
            sig_key = f"{agent}|{user}|{start_dt.strftime('%Y%m%d%H')}|{'|'.join(all_tactics)}"
            if kind:
                # Hồ sơ cộng dồn lớn dần theo thời gian nên mã không được đổi theo giờ hay số bước
                sig_key = f"{agent}|{user}|CONG_DON"
            elif sig_key in used_keys:
                sig_key += f"|{start_dt.strftime('%M%S')}"  # Hai chuỗi cùng giờ, cùng chiến thuật
            used_keys.add(sig_key)
            chain_id = "CASE-" + hashlib.md5(sig_key.encode()).hexdigest()[:6].upper()

            # Tính điểm chuỗi dựa trên sức mạnh tín hiệu K1+K2, số bước liên tục và độ phủ chiến thuật
            corroboration_bonus = 15 if (has_k1 and has_k2) else 0
            continuity_bonus = min(20, (len(seq) - 1) * 4)
            tactic_bonus = min(20, (len(all_tactics) - 1) * 10)
            chain_score = min(100, max_step_score + corroboration_bonus + continuity_bonus + tactic_bonus)

            timeline = []
            for step_no, x in enumerate(seq, start=1):
                timeline.append({
                    "step": step_no,
                    "timestamp": x["dt"].strftime("%Y-%m-%d %H:%M:%S"),
                    "time": x["dt"].strftime("%H:%M:%S"),
                    "doc_id": x["doc_id"],
                    "event_id": x["event_id"],
                    "agent": x["agent"],
                    "user": x["user"],
                    "sources": x["sources"],
                    "tactic": " / ".join(x["tactics"]),
                    "mitre": x["mitre"],
                    "score": x["score"],
                    "label": x["action_label"],
                    "detail": x["action_detail"],
                    "reasons": x["reasons"],
                })

            narrative = (
                f"Tài khoản [{user}] trên máy [{agent}] thực hiện chuỗi {len(seq)} sự kiện liên tục "
                f"trong {duration_sec}s ({start_dt.strftime('%H:%M:%S')} -> {end_dt.strftime('%H:%M:%S')}), "
                f"đi qua các pha: {' -> '.join(all_tactics)} "
                f"(nguồn phát hiện: {', '.join(all_sources)})."
            )
            risky_count = sum(bool(x["high_risk"]) for x in seq)
            span = f"{start_dt.strftime('%d/%m %H:%M')} -> {end_dt.strftime('%d/%m %H:%M')}"
            if kind == "SLOW":
                narrative = (
                    f"Nghi tấn công chậm: tài khoản [{user}] trên máy [{agent}] có {risky_count} dấu hiệu nguy hiểm "
                    f"rải rác ({span}), gồm: {', '.join(all_tactics)}. Từng dấu hiệu đứng riêng thì dễ bị bỏ qua."
                )
            elif kind:
                narrative = (
                    f"Tài khoản [{user}] trên máy [{agent}] có {risky_count} dấu hiệu nguy hiểm thuộc cùng một kỹ thuật "
                    f"({span}): {', '.join(_techniques(seq))}. Cần xác minh vì có thể là việc hợp lệ."
                )

            chains.append({
                "chain_id": chain_id,
                "chain_kind": kind,
                "agent": agent,
                "user": user,
                "agents": [agent],
                "users": [user],
                "start_time": start_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "end_time": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": duration_sec,
                "event_count": len(seq),
                "event_ids": all_eids,
                "sources": all_sources,
                "has_k1_and_k2": has_k1 and has_k2,
                "high_risk_reasons": list(dict.fromkeys(h for x in seq for h in x["high_risk"])),
                # Lúc có dấu hiệu nguy hiểm gần nhất, để biết có tấn công mới sau khi đã xử lý hay chưa
                "last_high_risk_at": max(
                    (x["dt"].strftime("%Y-%m-%d %H:%M:%S") for x in seq if x["high_risk"]), default=""
                ),
                "tactics": all_tactics,
                "mitre": all_mitre,
                "link_evidence": sorted(reasons_set),
                "chain_score": chain_score,
                "narrative": narrative,
                "timeline": timeline,
            })

    chains.sort(key=lambda c: (c["chain_score"], c["event_count"], len(c["tactics"])), reverse=True)
    return {
        "chains": chains,
        "correlated_event_count": correlated_events,
        "unlinked_suspicious_count": unlinked_events,
    }

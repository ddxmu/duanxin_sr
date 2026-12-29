"""Dispatch only reviewed workflow messages; never submit legacy/demo records."""

import json
import time
from datetime import datetime, timedelta
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sms_workflow import begin, compliance_event, gateway_settings, locked, now, refresh_task, send_policy_reason, sms_segments, task_dependencies


def value_at(data, path):
    for key in path.split("."):
        if not isinstance(data, dict) or key not in data:
            raise ValueError("通道返回缺少配置字段：" + path)
        data = data[key]
    return data


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward supplier credentials to a redirected host.


def send_http(config, message):
    payload = dict(config.get("payload", {}))
    values = {"mobile": message["mobile"], "content": message["content"], "client_ref": message["msg_no"], "signature": message["signature"], "purpose": message["purpose"]}
    for source, target in config["field_map"].items():
        if source not in values:
            raise ValueError("通道字段映射不支持：" + source)
        payload[target] = values[source]
    headers = dict(config.get("headers", {}))
    headers["Content-Type"] = "application/json; charset=utf-8"
    headers["Idempotency-Key"] = message["msg_no"]
    req = Request(config["endpoint"], data=json.dumps(payload, ensure_ascii=False).encode(), headers=headers, method="POST")
    with build_opener(NoRedirect()).open(req, timeout=8) as response:
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("通道返回超过 1 MB，提交结果需核实")
    data = json.loads(raw)
    accepted = str(value_at(data, config["success_path"])) == config["success_value"]
    reference = value_at(data, config["id_path"]) if accepted else ""
    if accepted and (not isinstance(reference, (str, int)) or isinstance(reference, bool) or not str(reference)):
        raise ValueError("通道未返回消息编号，提交结果需核实")
    gateway_id = str(reference)
    return accepted, gateway_id[:128]


def dispatch(db, limit=50, transport=send_http, budget=45):
    config = gateway_settings(db)
    cutoff = (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
    stale = db.execute("SELECT DISTINCT task_id FROM messages WHERE source='workflow' AND status='提交中' AND claimed_at<?", (cutoff,)).fetchall()
    db.execute("UPDATE messages SET status='提交结果待确认',delivery_note='提交进程中断，等待通道回执或核实，不自动重复发送' WHERE source='workflow' AND status='提交中' AND claimed_at<?", (cutoff,))
    for task in stale:
        refresh_task(db, task["task_id"])
    if not config.get("enabled"):
        waiting = db.execute("SELECT DISTINCT task_id FROM messages WHERE source='workflow' AND status='待发送'").fetchall()
        db.execute("UPDATE messages SET status='等待通道配置' WHERE source='workflow' AND status='待发送'")
        for task in waiting:
            refresh_task(db, task["task_id"])
        db.commit()
        return 0
    db.execute("UPDATE messages SET status='待发送' WHERE source='workflow' AND status='等待通道配置'")
    db.commit()
    ids = db.execute("SELECT id FROM messages WHERE source='workflow' AND status='待发送' ORDER BY created_at,id LIMIT ?", (limit,)).fetchall()
    started, submitted = time.monotonic(), 0
    for identity in ids:
        if time.monotonic() - started >= budget:
            break
        begin(db)
        row = locked(db, "SELECT * FROM messages WHERE id=? AND source='workflow' AND status='待发送'", (identity["id"],))
        if not row:
            db.commit()
            continue
        message = dict(row)
        task = db.execute("SELECT * FROM sms_tasks WHERE id=? AND reviewer<>''", (message["task_id"],)).fetchone()
        reason = task_dependencies(db, task) if task else "发送任务尚未审核通过"
        if not reason:
            reason = send_policy_reason(db, message["owner_id"], message["mobile"], message["purpose"], message["content"], source="dispatch", exclude_id=message["id"])
        if reason:
            db.execute("UPDATE messages SET status='已拦截',delivery_note=? WHERE id=?", (reason, message["id"]))
            compliance_event(db, "发送决策", "message", message["id"], message["owner_id"], task["reviewer"] if task else "", "已拦截", reason, {"mobile": message["mobile"][:3] + "****" + message["mobile"][-4:], "purpose": message["purpose"], "port": message["port"]})
            refresh_task(db, message["task_id"])
            db.commit()
            continue
        db.execute("UPDATE messages SET status='提交中',channel=?,claimed_at=? WHERE id=? AND status='待发送'", (config["name"], now(), message["id"]))
        refresh_task(db, message["task_id"])
        db.commit()
        try:
            accepted, gateway_id = transport(config, message)
            state = "已发送" if accepted else "发送失败"
            note = "通道已接收，等待送达回执" if accepted else "通道明确拒绝提交"
        except HTTPError as error:
            # A server error may occur after acceptance; do not blindly retry.
            state, gateway_id, note = "提交结果待确认", "", "通道 HTTP 响应异常（" + str(error.code) + "），等待回执或人工核实"
        except (URLError, TimeoutError, ValueError, OSError):
            state, gateway_id, note = "提交结果待确认", "", "未获得明确提交结果，等待回执或人工核实；不会自动重复发送"
        begin(db)
        current = locked(db, "SELECT status,gateway_id FROM messages WHERE id=?", (message["id"],))
        if current["status"] in ("提交中", "提交结果待确认"):
            cost = float(task["unit_cost"]) * sms_segments(message["content"]) if state == "已发送" else 0
            db.execute("UPDATE messages SET status=?,gateway_id=?,delivery_note=?,sent_at=?,cost=? WHERE id=?", (state, gateway_id, note, now() if state == "已发送" else "", cost, message["id"]))
        elif state == "已发送":
            # A callback can race ahead of the send response; preserve its terminal state.
            db.execute("UPDATE messages SET gateway_id=?,sent_at=?,cost=? WHERE id=?", (gateway_id or current["gateway_id"], now(), float(task["unit_cost"]) * sms_segments(message["content"]), message["id"]))
        refresh_task(db, message["task_id"])
        db.commit()
        submitted += 1
    return submitted

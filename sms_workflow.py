"""Shared registration, filing, task review and delivery workflow for both portals."""

import hashlib
import os
import hmac
import io
import json
import math
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from flask import abort, flash, g, jsonify, redirect, render_template, request, send_file, session
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename


PENDING = "待审核"
APPROVED = "已通过"
SUFFIX = "拒收请回复R"
PURPOSES = ("通知", "验证码", "营销")
PROFILE_FIELDS = ("company_name", "unified_code", "legal_name", "legal_id", "operator_name", "operator_mobile", "phone")
KINDS = {"registration": ("sms_registrations", "企业注册审核"), "signature": ("user_signatures", "签名报备审核"), "template": ("user_templates", "模板报备审核"), "task": ("sms_tasks", "发送任务审核")}

# The defaults are deliberately conservative.  They are persisted in
# ``system_settings`` by ensure_schema and can be changed by the administrator
# from the risk-settings page; an empty/invalid value always falls back to the
# safe default instead of disabling a control silently.
POLICY_DEFAULTS = {
    "sms_marketing_start": "08:00",
    "sms_marketing_end": "21:00",
    "sms_marketing_per_mobile_day": "3",
    "sms_marketing_per_owner_day": "5000",
    "sms_marketing_duplicate_minutes": "10",
    # Peak is measured per tenant + sub-port over a rolling one-minute window.
    # Keep the default editable, but fail closed when a malformed value is sent.
    "sms_marketing_per_port_peak_threshold": "100",
    "sms_require_consent": "1",
    "sms_retention_days": "180",
    "sms_risk_keywords": "诈骗,赌博,洗钱,高利贷,征信修复,保证通过,代办保证,色情,涉黄",
}


def now():
    return datetime.now(ZoneInfo("Asia/Hong_Kong")).strftime("%Y-%m-%d %H:%M:%S")


def mask_phone(value):
    text = str(value or "")
    compact = re.sub(r"[\s-]", "", text)
    if len(compact) == 11 and compact.isdigit() and compact.startswith("1"):
        return f"{compact[:3]}****{compact[-4:]}"
    return text


def mask_identity(value):
    text = str(value or "")
    compact = re.sub(r"[\s-]", "", text)
    if re.fullmatch(r"\d{17}[\dXx]", compact):
        return f"{compact[:6]}****{compact[-4:]}"
    if re.fullmatch(r"\d{15}", compact):
        return f"{compact[:6]}****{compact[-3:]}"
    return text


def anonymize_account(value):
    """Return a stable, non-identifying account label for unsubscribe pages."""
    raw = str(value or "account")
    digest = hashlib.sha256(("unsubscribe-account:" + raw).encode("utf-8")).hexdigest().upper()
    return "acct-" + digest[:8]


def restore_masked_value(submitted, current, field):
    """Keep the stored value when an unchanged masked form value is posted."""
    submitted = str(submitted or "").strip()
    current = str(current or "").strip()
    if not current or "*" not in submitted:
        return submitted
    if field == "legal_id" and mask_identity(current) == submitted:
        return current
    if field in {"operator_mobile", "phone"} and mask_phone(current) == submitted:
        return current
    return submitted


def encode(value):
    return json.dumps(value, ensure_ascii=False, default=str)


def sqlite_db(db):
    return db.__class__.__module__ == "sqlite3"


def begin(db):
    if sqlite_db(db) and not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")


def locked(db, sql, params=()):
    return db.execute(sql + ("" if sqlite_db(db) else " FOR UPDATE"), params).fetchone()


def ensure_schema(db):
    schemas = (
        "sms_registrations (id bigint primary key auto_increment, owner_id bigint not null unique, application_no varchar(64) not null unique, payload text not null, review_status varchar(32) not null, review_note varchar(255) not null default '', reviewer varchar(128) not null default '', reviewed_at varchar(32) not null default '', version integer not null default 1, created_at varchar(32) not null, updated_at varchar(32) not null)",
        "sms_attachments (id bigint primary key auto_increment, owner_id bigint not null, filename varchar(255) not null, mime varchar(64) not null, digest varchar(64) not null, content longblob not null, created_at varchar(32) not null)",
        "sms_tasks (id bigint primary key auto_increment, owner_id bigint not null, task_no varchar(64) not null unique, template_id bigint not null, signature_id bigint not null, template_version integer not null, signature_version integer not null, purpose varchar(32) not null, content text not null, parameters text not null, recipients mediumtext not null, total integer not null, status varchar(64) not null, review_note varchar(255) not null default '', reviewer varchar(128) not null default '', reviewed_at varchar(32) not null default '', submission_key varchar(96) not null unique, product_id bigint not null, unit_cost decimal(18,4) not null, created_at varchar(32) not null)",
        "sms_review_logs (id bigint primary key auto_increment, kind varchar(32) not null, record_id bigint not null, owner_id bigint not null, version integer not null, decision varchar(32) not null, reason varchar(255) not null, reviewer varchar(128) not null, snapshot mediumtext not null, created_at varchar(32) not null)",
        "sms_gateway (id integer primary key, settings text not null, updated_at varchar(32) not null)",
        "sms_callback_events (digest varchar(64) primary key, kind varchar(32) not null, owner_id bigint not null, mobile varchar(64) not null, content text not null, message_ref varchar(64) not null, created_at varchar(32) not null)",
        "sms_compliance_events (id bigint primary key auto_increment, event_type varchar(64) not null, subject_type varchar(32) not null, subject_id varchar(128) not null, owner_id bigint not null default 0, actor varchar(128) not null default '', decision varchar(64) not null default '', reason varchar(255) not null default '', payload mediumtext not null, previous_hash varchar(64) not null default '', event_hash varchar(64) not null, created_at varchar(32) not null)",
        "sms_port_bindings (id bigint primary key auto_increment, owner_id bigint not null, port varchar(128) not null, purpose varchar(32) not null, status varchar(32) not null default '有效', credential_id varchar(128) not null default '', approved_at varchar(32) not null default '', expires_at varchar(32) not null default '', created_at varchar(32) not null, updated_at varchar(32) not null)",
    )
    for schema in schemas:
        if sqlite_db(db):
            schema = schema.replace("bigint", "integer").replace("auto_increment", "autoincrement").replace("longblob", "blob")
        db.execute("CREATE TABLE IF NOT EXISTS " + schema)
    additions = {
        "user_signatures": {"review_status": "varchar(32) not null default '待审核'", "review_note": "varchar(255) not null default ''", "reviewer": "varchar(128) not null default ''", "reviewed_at": "varchar(32) not null default ''", "version": "integer not null default 1", "proof_id": "bigint null", "updated_at": "varchar(32) not null default ''"},
        "user_templates": {"signature_id": "bigint null", "reviewer": "varchar(128) not null default ''", "reviewed_at": "varchar(32) not null default ''", "version": "integer not null default 1", "updated_at": "varchar(32) not null default ''"},
        "messages": {"task_id": "bigint null", "gateway_id": "varchar(128) not null default ''", "sent_at": "varchar(32) not null default ''", "delivered_at": "varchar(32) not null default ''", "delivery_note": "varchar(255) not null default ''", "claimed_at": "varchar(32) not null default ''", "consent_id": "bigint null", "policy_snapshot": "text not null default ''", "retention_until": "varchar(32) not null default ''"},
        "sms_tasks": {"consent_snapshot": "text not null default ''", "policy_snapshot": "text not null default ''", "retention_until": "varchar(32) not null default ''", "scheduled_at": "varchar(32) not null default ''", "port": "varchar(128) not null default ''"},
        "admin_sms_authorizations": {"owner_id": "bigint not null default 0", "purpose": "varchar(32) not null default '营销'", "scope": "varchar(255) not null default ''", "expires_at": "varchar(32) not null default ''", "proof_type": "varchar(64) not null default ''", "proof_id": "bigint null"},
    }
    for table, columns in additions.items():
        present = {r["name"] if sqlite_db(db) else r["Field"] for r in db.execute(("PRAGMA table_info(" + table + ")") if sqlite_db(db) else "SHOW COLUMNS FROM " + table).fetchall()}
        for column, definition in columns.items():
            if column not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    for table, name, columns in (("messages", "idx_workflow_queue", "source,status,created_at"), ("messages", "idx_workflow_task", "task_id"), ("messages", "idx_workflow_ref", "msg_no"), ("messages", "idx_workflow_gateway", "gateway_id"), ("messages", "idx_workflow_owner_mobile", "owner_id,mobile,created_at"), ("sms_tasks", "idx_sms_task_owner", "owner_id,status"), ("sms_port_bindings", "idx_sms_port_owner", "owner_id,port,status"), ("sms_compliance_events", "idx_sms_compliance_subject", "subject_type,subject_id,created_at")):
        present = {row["name"] if sqlite_db(db) else row["Key_name"] for row in db.execute("PRAGMA index_list(" + table + ")" if sqlite_db(db) else "SHOW INDEX FROM " + table).fetchall()}
        if name not in present:
            db.execute(f"CREATE INDEX {name} ON {table} ({columns})")
    business_data_cleared = os.path.exists("/opt/wolian-sms/state/accounts-only") or bool(db.execute("SELECT 1 FROM system_settings WHERE setting_key='business_data_cleared'").fetchone())
    if business_data_cleared:
        db.commit()
        return
    # Accounts created by the administrator also start with unapproved materials.
    if not business_data_cleared:
        for account in db.execute("SELECT id FROM accounts WHERE role='user'").fetchall():
            if not db.execute("SELECT 1 FROM user_profiles WHERE owner_id=?", (account["id"],)).fetchone():
                db.execute("INSERT INTO user_profiles (owner_id,company_name,unified_code,legal_name,legal_id,operator_name,operator_mobile,phone,registration_status,application_no,license_path,legal_front_path,legal_back_path) VALUES (?,'','','','','','','','pending','','','','')", (account["id"],))
            if not db.execute("SELECT 1 FROM user_settings WHERE owner_id=?", (account["id"],)).fetchone():
                db.execute("INSERT INTO user_settings (owner_id,callback_url,notify_email,updated_at) VALUES (?,'','',?)", (account["id"], now()))
    if not db.execute("SELECT 1 FROM system_settings WHERE setting_key='sms_workflow_migration_v1'").fetchone():
        for profile in db.execute("SELECT * FROM user_profiles").fetchall():
            payload = {key: profile[key] for key in PROFILE_FIELDS}
            for key in ("license_path", "legal_front_path", "legal_back_path"):
                payload[key] = profile[key]
            state = APPROVED if profile["registration_status"] in ("approved", "审核通过", APPROVED) else PENDING
            db.execute("INSERT INTO sms_registrations (owner_id,application_no,payload,review_status,created_at,updated_at) VALUES (?,?,?,?,?,?)", (profile["owner_id"], "REG-LEGACY-" + str(profile["owner_id"]), encode(payload), state, now(), now()))
        # Unreviewed legacy signatures cannot implicitly authorize existing templates.
        db.execute("UPDATE user_templates SET review_status=?,review_note=? WHERE signature_id IS NULL", (PENDING, "请关联已审核签名后重新提交模板"))
        db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES ('sms_workflow_migration_v1','1',?)", (now(),))
    if not business_data_cleared:
        for profile in db.execute("SELECT p.* FROM user_profiles p LEFT JOIN sms_registrations r ON r.owner_id=p.owner_id WHERE r.id IS NULL").fetchall():
            db.execute("INSERT INTO sms_registrations (owner_id,application_no,payload,review_status,created_at,updated_at) VALUES (?,?,?,?,?,?)", (profile["owner_id"], "REG-ACCOUNT-" + str(profile["owner_id"]), encode({key: profile[key] for key in PROFILE_FIELDS}), PENDING, now(), now()))
    # Persist the compliance controls so that a missing settings row never
    # turns a control off after a restart.  Existing values are preserved.
    for key, value in POLICY_DEFAULTS.items():
        if not db.execute("SELECT 1 FROM system_settings WHERE setting_key=?", (key,)).fetchone():
            db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES (?,?,?)", (key, value, now()))
    # Historical authorization rows were seeded as display fixtures and do not
    # contain an auditable consent proof.  Keep them visible, but never treat
    # them as valid commercial consent.
    if not db.execute("SELECT 1 FROM system_settings WHERE setting_key='sms_compliance_migration_v2'").fetchone():
        db.execute("UPDATE admin_sms_authorizations SET status='待核验',proof_type='',proof_id=NULL WHERE credential_id LIKE ?", ("AUTH-HIST-%",))
        db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES ('sms_compliance_migration_v2','1',?)", (now(),))
    # Existing templates that were already approved before the compliance
    # controls were added keep their approved status, but receive an explicit
    # port-purpose binding so the same route is enforced for later sends.
    # The migration marker makes this additive and idempotent.
    if not db.execute("SELECT 1 FROM system_settings WHERE setting_key='sms_port_binding_migration_v1'").fetchone():
        for template in db.execute("SELECT id,owner_id,port,usage_name,review_status,reviewed_at FROM user_templates WHERE review_status=? AND status='启用' AND port<>''", (APPROVED,)).fetchall():
            if not db.execute("SELECT 1 FROM sms_port_bindings WHERE owner_id=? AND port=? AND purpose=?", (template["owner_id"], template["port"], template["usage_name"])).fetchone():
                stamp = template["reviewed_at"] or now()
                db.execute("INSERT INTO sms_port_bindings (owner_id,port,purpose,status,credential_id,approved_at,expires_at,created_at,updated_at) VALUES (?,?,?,'有效',?,?, '',?,?)", (template["owner_id"], template["port"], template["usage_name"], "MIGRATION-TEMPLATE-" + str(template["id"]), stamp, stamp, stamp))
        db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES ('sms_port_binding_migration_v1','1',?)", (now(),))
    if not db.execute("SELECT 1 FROM system_settings WHERE setting_key='sms_optout_display_migration_v1'").fetchone():
        # Historical display rows may mention legacy opt-out keywords.  Keep
        # the record but normalize its visible command to the current R-only
        # instruction; the actual callback path already accepts only R.
        db.execute("UPDATE user_unsubscribes SET reason='上行回复R退订' WHERE reason LIKE ? OR reason LIKE ?", ("%TD%", "%0000%"))
        db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES ('sms_optout_display_migration_v1','1',?)", (now(),))
    db.commit()


def registration_ok(db, owner_id):
    row = db.execute("SELECT r.review_status,a.enabled,p.registration_status FROM sms_registrations r JOIN accounts a ON a.id=r.owner_id JOIN user_profiles p ON p.owner_id=r.owner_id WHERE r.owner_id=?", (owner_id,)).fetchone()
    return bool(row and row["enabled"] and row["review_status"] == APPROVED and row["registration_status"] in ("approved", "审核通过", APPROVED))


def policy_settings(db):
    values = dict(POLICY_DEFAULTS)
    try:
        rows = db.execute("SELECT setting_key,setting_value FROM system_settings WHERE setting_key LIKE ?", ("sms_%",)).fetchall()
    except Exception:
        rows = []
    for row in rows:
        if row["setting_key"] in values and str(row["setting_value"] or "").strip():
            values[row["setting_key"]] = str(row["setting_value"]).strip()
    return values


def policy_int(settings, key, default, minimum=0, maximum=1000000):
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def policy_values_from_form(form):
    """Normalize the shared marketing time/frequency policy form."""
    start = form.get("sms_marketing_start", "").strip()
    end = form.get("sms_marketing_end", "").strip()
    for value in (start, end):
        datetime.strptime(value, "%H:%M")
    return {
        "sms_marketing_start": start,
        "sms_marketing_end": end,
        "sms_marketing_per_mobile_day": str(policy_int({"value": form.get("sms_marketing_per_mobile_day", "")}, "value", 3, 0, 100000)),
        "sms_marketing_per_owner_day": str(policy_int({"value": form.get("sms_marketing_per_owner_day", "")}, "value", 5000, 0, 1000000)),
        "sms_marketing_duplicate_minutes": str(policy_int({"value": form.get("sms_marketing_duplicate_minutes", "")}, "value", 10, 0, 1440)),
        "sms_marketing_per_port_peak_threshold": str(policy_int({"value": form.get("sms_marketing_per_port_peak_threshold", "")}, "value", 100, 0, 1000000)),
        "sms_require_consent": "1" if form.get("sms_require_consent") == "1" else "0",
        "sms_retention_days": str(policy_int({"value": form.get("sms_retention_days", "")}, "value", 180, 1, 3650)),
        "sms_risk_keywords": form.get("sms_risk_keywords", "").strip()[:1000] or POLICY_DEFAULTS["sms_risk_keywords"],
    }


def save_policy_settings(db, values):
    """Persist normalized policy values without changing unrelated settings."""
    for key, value in values.items():
        if db.execute("SELECT 1 FROM system_settings WHERE setting_key=?", (key,)).fetchone():
            db.execute("UPDATE system_settings SET setting_value=?,updated_at=? WHERE setting_key=?", (value, now(), key))
        else:
            db.execute("INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES (?,?,?)", (key, value, now()))


def retention_until(settings, created=None):
    try:
        days = max(1, int(settings.get("sms_retention_days", POLICY_DEFAULTS["sms_retention_days"])))
    except (TypeError, ValueError):
        days = int(POLICY_DEFAULTS["sms_retention_days"])
    base = datetime.strptime(created or now(), "%Y-%m-%d %H:%M:%S")
    return (base + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def compliance_event(db, event_type, subject_type, subject_id, owner_id=0, actor="", decision="", reason="", payload=None):
    """Append an auditable, hash-chained compliance event.

    The payload is deliberately stored in the database so an auditor can
    reproduce the decision later.  Display pages mask personal data; the
    underlying event is retained for the statutory audit window.
    """
    encoded = encode(payload or {})
    previous = db.execute("SELECT event_hash FROM sms_compliance_events ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = str(previous["event_hash"] if previous else "")
    stamp = now()
    material = "|".join((previous_hash, str(event_type), str(subject_type), str(subject_id), str(owner_id), str(actor), str(decision), str(reason), encoded, stamp))
    event_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
    db.execute("INSERT INTO sms_compliance_events (event_type,subject_type,subject_id,owner_id,actor,decision,reason,payload,previous_hash,event_hash,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", (event_type, subject_type, str(subject_id), int(owner_id or 0), actor or "", decision or "", (reason or "")[:255], encoded, previous_hash, event_hash, stamp))
    return event_hash


def consent_record(db, owner_id, mobile, purpose="营销"):
    """Return the current auditable consent row for a commercial recipient."""
    if purpose != "营销":
        return None
    row = db.execute(
        "SELECT * FROM admin_sms_authorizations WHERE mobile=? AND status='有效' AND (owner_id=0 OR owner_id=?) AND (purpose='' OR purpose='全部' OR purpose=?) AND authorized_at<=? AND (expires_at='' OR expires_at>=?) ORDER BY owner_id DESC,id DESC LIMIT 1",
        (mobile, owner_id, purpose, now(), now()),
    ).fetchone()
    if row and not row["credential_id"]:
        return None
    if row and not row["proof_type"]:
        return None
    return row


def content_policy_reason(db, purpose, content):
    settings = policy_settings(db)
    if not content:
        return "短信内容不能为空"
    lowered = str(content).casefold()
    for keyword in [item.strip().casefold() for item in settings.get("sms_risk_keywords", "").split(",") if item.strip()]:
        if keyword in lowered:
            return "命中内容风控词：" + keyword
    if purpose == "营销" and not str(content).endswith(SUFFIX):
        return "营销短信缺少退订后缀"
    return ""


def send_policy_reason(db, owner_id, mobile, purpose, content, source="workflow", exclude_id=None, port=""):
    """Apply the same pre-send controls to every submission path."""
    reason = recipient_blocked(db, owner_id, mobile, purpose)
    if reason:
        return reason
    settings = policy_settings(db)
    if purpose == "营销":
        if settings.get("sms_require_consent", "1") == "1" and not consent_record(db, owner_id, mobile, purpose):
            return "缺少有效的收件人同意/承诺书证据"
        try:
            current = datetime.strptime(now(), "%Y-%m-%d %H:%M:%S")
            start = datetime.strptime(settings.get("sms_marketing_start", "08:00"), "%H:%M").time()
            end = datetime.strptime(settings.get("sms_marketing_end", "21:00"), "%H:%M").time()
            if start <= end and not (start <= current.time() <= end):
                return f"营销短信仅允许在 {start.strftime('%H:%M')} 至 {end.strftime('%H:%M')} 发送"
            if start > end and end < current.time() < start:
                return f"营销短信当前处于禁发时段（{end.strftime('%H:%M')} 至 {start.strftime('%H:%M')}）"
        except (TypeError, ValueError):
            return "发送风控时间配置无效，请联系管理员"
        day_start = now()[:10] + " 00:00:00"
        per_mobile = policy_int(settings, "sms_marketing_per_mobile_day", 3, 0, 100000)
        if per_mobile:
            query = "SELECT COUNT(*) n FROM messages WHERE owner_id=? AND mobile=? AND purpose=? AND source IN ('workflow','admin_workflow') AND created_at>=? AND status NOT IN ('已拦截','发送失败')"
            params = [owner_id, mobile, purpose, day_start]
            if exclude_id:
                query += " AND id<>?"
                params.append(exclude_id)
            if db.execute(query, params).fetchone()["n"] >= per_mobile:
                return f"号码今日营销短信已达到上限（{per_mobile} 条）"
        per_owner = policy_int(settings, "sms_marketing_per_owner_day", 5000, 0, 1000000)
        if per_owner:
            query = "SELECT COUNT(*) n FROM messages WHERE owner_id=? AND purpose=? AND source IN ('workflow','admin_workflow') AND created_at>=? AND status NOT IN ('已拦截','发送失败')"
            params = [owner_id, purpose, day_start]
            if exclude_id:
                query += " AND id<>?"
                params.append(exclude_id)
            if db.execute(query, params).fetchone()["n"] >= per_owner:
                return f"账号今日营销短信已达到上限（{per_owner} 条）"
        per_port_peak = policy_int(settings, "sms_marketing_per_port_peak_threshold", 100, 0, 1000000)
        if per_port_peak and str(port or "").strip():
            since = (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")
            query = "SELECT COUNT(*) n FROM messages WHERE owner_id=? AND port=? AND purpose=? AND source IN ('workflow','admin_workflow') AND created_at>=? AND status NOT IN ('已拦截','发送失败')"
            params = [owner_id, str(port).strip(), purpose, since]
            if exclude_id:
                query += " AND id<>?"
                params.append(exclude_id)
            if db.execute(query, params).fetchone()["n"] >= per_port_peak:
                return f"子端口近1分钟发送量已达到峰值阈值（{per_port_peak} 条）"
        try:
            duplicate_minutes = policy_int(settings, "sms_marketing_duplicate_minutes", 10, 0, 1440)
        except Exception:
            duplicate_minutes = 10
        if duplicate_minutes:
            since = (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - timedelta(minutes=duplicate_minutes)).strftime("%Y-%m-%d %H:%M:%S")
            query = "SELECT 1 FROM messages WHERE owner_id=? AND mobile=? AND purpose=? AND content=? AND source IN ('workflow','admin_workflow') AND created_at>=? AND status NOT IN ('已拦截','发送失败')"
            params = [owner_id, mobile, purpose, content, since]
            if exclude_id:
                query += " AND id<>?"
                params.append(exclude_id)
            if db.execute(query, params).fetchone():
                return f"号码在 {duplicate_minutes} 分钟内已有相同营销内容"
    return content_policy_reason(db, purpose, content)


def audit(db, kind, row, decision, reason="", reviewer=""):
    data = dict(row)
    db.execute("INSERT INTO sms_review_logs (kind,record_id,owner_id,version,decision,reason,reviewer,snapshot,created_at) VALUES (?,?,?,?,?,?,?,?,?)", (kind, data["id"], data["owner_id"], data.get("version", 1), decision, reason[:255], reviewer, encode(data), now()))
    compliance_event(db, "审核", kind, data["id"], data.get("owner_id", 0), reviewer, decision, reason, data)


def task_dependencies(db, task):
    if not registration_ok(db, task["owner_id"]):
        return "企业注册资料尚未审核通过或账号已停用"
    if task["purpose"] == "营销":
        registration = db.execute("SELECT payload FROM sms_registrations WHERE owner_id=? AND review_status=?", (task["owner_id"], APPROVED)).fetchone()
        try:
            registration_payload = json.loads(registration["payload"] or "{}") if registration else {}
        except (TypeError, ValueError):
            registration_payload = {}
        if not registration_payload.get("commitment_id"):
            return "企业尚未提交非应邀商业电子信息管控承诺书"
    signature = db.execute("SELECT * FROM user_signatures WHERE id=? AND owner_id=?", (task["signature_id"], task["owner_id"])).fetchone()
    template = db.execute("SELECT * FROM user_templates WHERE id=? AND owner_id=?", (task["template_id"], task["owner_id"])).fetchone()
    if not signature or signature["status"] != "启用" or signature["review_status"] != APPROVED or signature["version"] != task["signature_version"]:
        return "签名未通过审核、已停用或已经修改"
    if not template or template["status"] != "启用" or template["review_status"] != APPROVED or template["version"] != task["template_version"] or template["signature_id"] != signature["id"]:
        return "模板未通过审核、已停用或已经修改"
    if not template["port"]:
        return "模板尚未绑定已审核短信端口"
    binding = db.execute("SELECT 1 FROM sms_port_bindings WHERE owner_id=? AND port=? AND purpose=? AND status='有效' AND (expires_at='' OR expires_at>=?)", (task["owner_id"], template["port"], task["purpose"], now())).fetchone()
    if not binding:
        return "模板端口尚未完成用途备案或已过期"
    reason = content_policy_reason(db, task["purpose"], task["content"])
    if reason:
        return reason
    return ""


def normalized_mobile(value):
    number = re.sub(r"[\s-]", "", str(value))
    if number.startswith("+86"):
        number = number[3:]
    if not re.fullmatch(r"1[3-9]\d{9}", number):
        raise ValueError("请输入有效的 11 位手机号码")
    return number


def recipient_blocked(db, owner_id, mobile, purpose):
    if db.execute("SELECT 1 FROM user_blacklist WHERE owner_id=? AND mobile=? AND status='启用'", (owner_id, mobile)).fetchone():
        return "号码在用户黑名单中"
    if purpose == "营销" and db.execute("SELECT 1 FROM user_unsubscribes WHERE owner_id=? AND mobile=? AND status NOT IN ('已恢复','已撤销')", (owner_id, mobile)).fetchone():
        return "号码已退订营销短信"
    for row in db.execute("SELECT data FROM system_records WHERE page='blacklist'").fetchall():
        item = json.loads(row["data"] or "{}")
        if item.get("mobile") == mobile and item.get("enabled", item.get("status", "启用")) not in ("停用", "禁用"):
            return "号码在平台黑名单中"
    return ""


def compose(template, signature, parameters):
    if not isinstance(parameters, dict):
        raise ValueError("模板变量必须填写为 JSON 对象")
    body = template["content"].strip()
    sign = signature["content"].strip().strip("【】")
    if body.startswith("【" + sign + "】"):
        body = body[len(sign) + 2:].lstrip()
    variables = set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", body))
    if any(key not in parameters or not isinstance(parameters[key], (str, int, float)) for key in variables):
        raise ValueError("请填写全部模板变量：" + "、".join(sorted(variables)))
    body = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda match: str(parameters[match[1]]), body)
    if "${" in body:
        raise ValueError("模板中有未识别的变量，请修改模板后重新报备")
    if template["usage_name"] == "营销":
        body = re.sub(r"(?:\s*拒收请回复[Rr])+\s*$", "", body).rstrip() + SUFFIX
    content = "【" + sign + "】" + body
    if len(content.encode("utf-16-le")) // 2 > 1000:
        raise ValueError("最终短信内容超过 1000 个字符")
    return content


def sms_segments(content):
    length = len(content.encode("utf-16-le")) // 2
    return 1 if length <= 70 else math.ceil(length / 67)


def gateway_settings(db):
    row = db.execute("SELECT settings FROM sms_gateway WHERE id=1").fetchone()
    return json.loads(row["settings"]) if row else {}


def refresh_task(db, task_id):
    rows = db.execute("SELECT status,COUNT(*) n FROM messages WHERE task_id=? GROUP BY status", (task_id,)).fetchall()
    states = {r["status"] for r in rows}
    if not states:
        return
    if "提交中" in states:
        status = "发送中"
    elif "待发送" in states:
        status = "待发送"
    elif "等待通道配置" in states:
        status = "等待通道配置"
    elif "提交结果待确认" in states:
        status = "提交结果待确认"
    elif "已发送" in states:
        status = "等待送达回执"
    elif states == {"已送达"}:
        status = "发送完成"
    elif "已送达" in states:
        status = "部分失败"
    else:
        status = "发送失败"
    db.execute("UPDATE sms_tasks SET status=? WHERE id=?", (status, task_id))


def install(app, role):
    app.config["MAX_CONTENT_LENGTH"] = app.config.get("MAX_CONTENT_LENGTH") or 18 * 1024 * 1024

    def access(expected=None):
        if role != (expected or role):
            abort(403)
        account = g.db.execute("SELECT id,role,enabled FROM accounts WHERE id=?", (session.get("account_id", -1),)).fetchone()
        if not account or not account["enabled"] or account["role"] != role or session.get("role") != role:
            return redirect("/login")
        return None

    def csrf():
        supplied = request.form.get("csrf_token", "")
        if not supplied or not hmac.compare_digest(supplied, session.get("workflow_csrf", "")):
            abort(400, "页面已过期，请刷新后重试")

    @app.context_processor
    def workflow_context():
        if "workflow_csrf" not in session:
            session["workflow_csrf"] = secrets.token_hex(32)
        return {"workflow_csrf": session["workflow_csrf"], "sms_suffix": SUFFIX}

    @app.after_request
    def rollback_failed_workflow(response):
        if response.status_code >= 400 and hasattr(g, "db"):
            g.db.rollback()
        return response

    def document(field, owner_id, previous=None, required=False):
        upload = request.files.get(field)
        if not upload or not upload.filename:
            if required and not previous:
                raise ValueError("请上传" + {"license": "营业执照", "legal_front": "法人证件正面", "legal_back": "法人证件反面", "proof": "签名证明材料", "commitment": "非应邀商业电子信息管控承诺书"}.get(field, field))
            return previous
        data = upload.read(5 * 1024 * 1024 + 1)
        if len(data) > 5 * 1024 * 1024:
            raise ValueError("单个材料文件不能超过 5 MB")
        if data.startswith(b"%PDF-"):
            mime, suffix = "application/pdf", ".pdf"
        elif data.startswith(b"\x89PNG\r\n\x1a\n"):
            mime, suffix = "image/png", ".png"
        elif data.startswith(b"\xff\xd8\xff"):
            mime, suffix = "image/jpeg", ".jpg"
        else:
            raise ValueError("证明材料仅支持 PDF、PNG、JPG")
        filename = (secure_filename(upload.filename) or field + suffix)[:255]
        return g.db.execute("INSERT INTO sms_attachments (owner_id,filename,mime,digest,content,created_at) VALUES (?,?,?,?,?,?)", (owner_id, filename, mime, hashlib.sha256(data).hexdigest(), data, now())).lastrowid

    def sync_registration(row):
        payload = json.loads(row["payload"])
        state = {APPROVED: "approved", PENDING: "pending", "已驳回": "rejected", "补充资料": "supplement"}[row["review_status"]]
        g.db.execute("UPDATE user_profiles SET company_name=?,unified_code=?,legal_name=?,legal_id=?,operator_name=?,operator_mobile=?,phone=?,registration_status=?,application_no=? WHERE owner_id=?", (*[payload[key] for key in PROFILE_FIELDS], state, row["application_no"], row["owner_id"]))
        account = g.db.execute("SELECT username FROM accounts WHERE id=?", (row["owner_id"],)).fetchone()
        item = {"application_no": row["application_no"], "company": payload["company_name"], "credit_code": payload["unified_code"], "contact": payload["operator_name"], "mobile": payload["operator_mobile"], "account_ids": [row["owner_id"]], "account": account["username"], "status": "审核通过" if row["review_status"] == APPROVED else row["review_status"], "application_status": "审核通过" if row["review_status"] == APPROVED else row["review_status"], "account_status": "正常", "submitted_at": row["updated_at"]}
        for page in ("registrations", "customers"):
            related = None
            for record in g.db.execute("SELECT id,data FROM system_records WHERE page=?", (page,)).fetchall():
                value = json.loads(record["data"] or "{}")
                if value.get("application_no") == row["application_no"] or row["owner_id"] in value.get("account_ids", []):
                    related = record["id"]
                    break
            if related:
                g.db.execute("UPDATE system_records SET status=?,data=?,updated_at=? WHERE id=?", (item["status"], encode(item), now(), related))
            else:
                g.db.execute("INSERT INTO system_records (page,status,data,created_at,updated_at) VALUES (?,?,?,?,?)", (page, item["status"], encode(item), now(), now()))

    def invalidate_catalog(kind, owner_id, reason, signature_id=None):
        table = KINDS[kind][0]
        where = "owner_id=? AND review_status=?"
        values = [owner_id, APPROVED]
        if signature_id is not None:
            where += " AND signature_id=?"
            values.append(signature_id)
        for item in g.db.execute(f"SELECT * FROM {table} WHERE " + where, values).fetchall():
            audit(g.db, kind, item, "关联资料变更", reason, session.get("account_name", ""))
            g.db.execute(f"UPDATE {table} SET review_status=?,review_note=?,reviewer='',reviewed_at='',version=version+1,updated_at=? WHERE id=?", (PENDING, reason, now(), item["id"]))

    @app.route("/register", methods=["GET", "POST"])
    def sms_register():
        if role != "user":
            abort(404)
        return registration_page(new=True)

    def registration_page(new=False):
        if not new:
            failure = access("user")
            if failure:
                return failure
        owner_id = session.get("account_id") if not new else None
        row = g.db.execute("SELECT * FROM sms_registrations WHERE owner_id=?", (owner_id,)).fetchone() if owner_id else None
        payload = json.loads(row["payload"]) if row else {}
        if request.method == "POST":
            csrf()
            try:
                values = {
                    key: restore_masked_value(request.form.get(key, ""), payload.get(key, ""), key)
                    for key in PROFILE_FIELDS
                }
                if any((not values[key] and key != "phone") or len(values[key]) > (255 if key == "company_name" else 64 if key == "phone" else 128) for key in PROFILE_FIELDS):
                    raise ValueError("请完整填写企业、法人及经办人资料")
                if not re.fullmatch(r"[0-9A-Za-z]{18}", values["unified_code"]):
                    raise ValueError("统一社会信用代码须为 18 位字母或数字")
                values["operator_mobile"] = normalized_mobile(values["operator_mobile"])
                username = request.form.get("username", "").strip()
                password = request.form.get("password", "")
                if new:
                    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_@.-]{2,63}", username):
                        raise ValueError("账号须为 3 至 64 位字母、数字或 _@.-")
                    if len(password) < 8 or len(password) > 128 or password != request.form.get("password_confirm", ""):
                        raise ValueError("密码须为 8 至 128 位，且两次输入一致")
                    if g.db.execute("SELECT 1 FROM accounts WHERE username=?", (username,)).fetchone():
                        raise ValueError("账号已存在，请登录或更换账号")
                begin(g.db)
                if new:
                    owner_id = secrets.randbelow(2**60) + 1
                    g.db.execute("INSERT INTO accounts (id,username,password_hash,role,enabled,created_at,nickname,tenant,role_code) VALUES (?,?,?,'user',1,?,?,?,'tenant_admin')", (owner_id, username, generate_password_hash(password), now(), values["company_name"], username))
                    g.db.execute("INSERT INTO user_profiles (owner_id,company_name,unified_code,legal_name,legal_id,operator_name,operator_mobile,phone,registration_status,application_no,license_path,legal_front_path,legal_back_path) VALUES (?,?,?,?,?,?,?,?,'pending','','','','')", (owner_id, *[values[key] for key in PROFILE_FIELDS]))
                    g.db.execute("INSERT INTO user_settings (owner_id,callback_url,notify_email,updated_at) VALUES (?,'','',?)", (owner_id, now()))
                else:
                    row = locked(g.db, "SELECT * FROM sms_registrations WHERE owner_id=?", (owner_id,))
                    payload = json.loads(row["payload"]) if row else {}
                for field in ("license", "legal_front", "legal_back"):
                    values[field + "_id"] = document(field, owner_id, payload.get(field + "_id"), required=True)
                # The commitment letter is required before a commercial
                # (marketing) task can be approved.  Keeping it optional at
                # registration lets service/OTP tenants finish onboarding and
                # add the letter when they enable marketing use.
                values["commitment_id"] = document("commitment", owner_id, payload.get("commitment_id"), required=False)
                if row:
                    audit(g.db, "registration", row, "修改前存档", reviewer=session.get("account_name", ""))
                    invalidate_catalog("signature", owner_id, "企业资料变更，请重新提交签名证明并报备")
                    invalidate_catalog("template", owner_id, "企业资料变更，请在签名重新审核通过后报备模板")
                    g.db.execute("UPDATE sms_registrations SET payload=?,review_status=?,review_note='',reviewer='',reviewed_at='',version=version+1,updated_at=? WHERE owner_id=?", (encode(values), PENDING, now(), owner_id))
                else:
                    g.db.execute("INSERT INTO sms_registrations (owner_id,application_no,payload,review_status,created_at,updated_at) VALUES (?,?,?,?,?,?)", (owner_id, "REG" + uuid.uuid4().hex[:20].upper(), encode(values), PENDING, now(), now()))
                submitted = g.db.execute("SELECT * FROM sms_registrations WHERE owner_id=?", (owner_id,)).fetchone()
                sync_registration(submitted)
                audit(g.db, "registration", submitted, "提交审核", reviewer=username if new else session.get("account_name", ""))
                g.db.commit()
                flash("注册资料已提交，后台审核通过后可报备签名")
                return redirect("/login" if new else "/company.html")
            except ValueError as error:
                g.db.rollback()
                flash(str(error), "error")
                payload = {**payload, **{key: values[key] for key in PROFILE_FIELDS}}
        return render_template("workflow_registration.html", title="用户注册" if new else "企业信息与注册审核", new=new, application=row, payload=payload)

    def catalog_page(kind):
        failure = access("user")
        if failure:
            return failure
        owner_id = session["account_id"]
        table = KINDS[kind][0]
        eligible = registration_ok(g.db, owner_id)
        if request.method == "POST":
            csrf()
            try:
                if not eligible:
                    raise ValueError("请先完成企业注册资料审核")
                if request.form.get("action") not in ("add", "edit"):
                    raise ValueError("报备记录需留存，可修改后重新提交，不支持删除")
                record_id = request.form.get("record_id", "")
                name = request.form.get("name", "").strip()
                content = request.form.get("content", "").strip()
                if not name or len(name) > 128 or not content or len(content) > 1000:
                    raise ValueError("请填写名称和内容，内容不得超过 1000 字")
                begin(g.db)
                current = locked(g.db, f"SELECT * FROM {table} WHERE id=? AND owner_id=?", (record_id or -1, owner_id))
                if request.form.get("action") == "edit" and not current:
                    abort(404)
                if current:
                    audit(g.db, kind, current, "修改前存档", reviewer=session["account_name"])
                if kind == "signature":
                    content = content.strip("【】").strip()
                    if not content or len(content) > 60 or any(char in content for char in "【】\r\n"):
                        raise ValueError("签名须为单行文字，长度不超过 60 字")
                    proof_id = document("proof", owner_id, current["proof_id"] if current else None, required=True)
                    if current:
                        invalidate_catalog("template", owner_id, "关联签名变更，请在签名重新审核通过后报备模板", signature_id=current["id"])
                        g.db.execute("UPDATE user_signatures SET name=?,content=?,proof_id=?,review_status=?,review_note='',reviewer='',reviewed_at='',version=version+1,updated_at=? WHERE id=? AND owner_id=?", (name, content, proof_id, PENDING, now(), current["id"], owner_id))
                        saved_id = current["id"]
                    else:
                        saved_id = g.db.execute("INSERT INTO user_signatures (owner_id,name,content,status,created_at,review_status,proof_id,updated_at) VALUES (?,?,?,'启用',?,?,?,?)", (owner_id, name, content, now(), PENDING, proof_id, now())).lastrowid
                else:
                    signature = g.db.execute("SELECT * FROM user_signatures WHERE id=? AND owner_id=? AND review_status=? AND status='启用'", (request.form.get("signature_id", -1), owner_id, APPROVED)).fetchone()
                    purpose = request.form.get("usage_name", "")
                    port = request.form.get("port", "").strip()[:128] or (current["port"] if current else "")
                    if not signature or purpose not in PURPOSES or not port:
                        raise ValueError("请选择本账号已通过审核的签名、用途及短信端口")
                    # Validate placeholders before a reviewer can approve the template.
                    if "${" in re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "", content):
                        raise ValueError("模板变量请使用 ${变量名} 格式，例如 ${code}")
                    values = (name, content, purpose, signature["content"], signature["id"], port, PENDING, now())
                    if current:
                        g.db.execute("UPDATE user_templates SET name=?,content=?,usage_name=?,signature=?,signature_id=?,port=?,review_status=?,updated_at=?,review_note='',reviewer='',reviewed_at='',version=version+1 WHERE id=? AND owner_id=?", (*values, current["id"], owner_id))
                        saved_id = current["id"]
                    else:
                        saved_id = g.db.execute("INSERT INTO user_templates (name,content,usage_name,signature,signature_id,port,review_status,updated_at,owner_id,review_note,status,created_at) VALUES (?,?,?,?,?,?,?, ?,?,'','启用',?)", (*values, owner_id, now())).lastrowid
                saved = g.db.execute(f"SELECT * FROM {table} WHERE id=?", (saved_id,)).fetchone()
                audit(g.db, kind, saved, "提交审核", reviewer=session["account_name"])
                g.db.commit()
                flash("已提交后台审核，修改后须重新审核")
                return redirect(request.path)
            except ValueError as error:
                g.db.rollback()
                flash(str(error), "error")
        rows = g.db.execute(f"SELECT * FROM {table} WHERE owner_id=? ORDER BY id DESC", (owner_id,)).fetchall()
        signatures = g.db.execute("SELECT * FROM user_signatures WHERE owner_id=? AND review_status=? AND status='启用'", (owner_id, APPROVED)).fetchall()
        return render_template("workflow_catalog.html", title="签名报备" if kind == "signature" else "模板报备", kind=kind, rows=rows, signatures=signatures, eligible=eligible, purposes=PURPOSES)

    def send_page():
        failure = access()
        if failure:
            return failure
        owner_id = session["account_id"]
        if role == "admin":
            return redirect("/examine/sms")
        eligible = registration_ok(g.db, owner_id)
        templates = g.db.execute("SELECT t.*,s.content signature_content FROM user_templates t JOIN user_signatures s ON s.id=t.signature_id AND s.owner_id=t.owner_id WHERE t.owner_id=? AND t.review_status=? AND t.status='启用' AND s.review_status=? AND s.status='启用'", (owner_id, APPROVED, APPROVED)).fetchall()
        products = g.db.execute("SELECT id,name,price FROM products WHERE enabled=1 ORDER BY id").fetchall()
        if request.method == "POST":
            csrf()
            try:
                if not eligible:
                    raise ValueError("企业注册审核未通过，不能提交发送任务")
                nonce = request.form.get("submission_token", "")
                if not re.fullmatch(r"[a-f0-9]{32}", nonce):
                    raise ValueError("发送表单已过期，请刷新后重试")
                submission_key = str(owner_id) + ":" + nonce
                prior = g.db.execute("SELECT task_no FROM sms_tasks WHERE submission_key=?", (submission_key,)).fetchone()
                if prior:
                    return redirect("/task-list.html?task=" + prior["task_no"])
                template = next((row for row in templates if str(row["id"]) == request.form.get("template_id")), None)
                product = next((row for row in products if str(row["id"]) == request.form.get("product_id")), None)
                if not template or not product:
                    raise ValueError("请选择本账号已审核模板和有效短信产品")
                signature = g.db.execute("SELECT * FROM user_signatures WHERE id=?", (template["signature_id"],)).fetchone()
                try:
                    parameters = json.loads(request.form.get("parameters", "{}") or "{}")
                except ValueError:
                    raise ValueError("模板变量不是有效的 JSON 对象")
                if len(encode(parameters).encode()) > 16000:
                    raise ValueError("模板变量过长，请删除多余内容")
                content = compose(template, signature, parameters)
                raw_numbers = re.split(r"[,，;；\s]+", request.form.get("mobile", "").strip())
                numbers = list(dict.fromkeys(normalized_mobile(value) for value in raw_numbers if value))
                if not numbers or len(numbers) > 5000:
                    raise ValueError("每个发送任务须包含 1 至 5000 个有效号码")
                begin(g.db)
                if template["usage_name"] == "营销":
                    registration = g.db.execute("SELECT payload FROM sms_registrations WHERE owner_id=? AND review_status=?", (owner_id, APPROVED)).fetchone()
                    try:
                        registration_payload = json.loads(registration["payload"] or "{}") if registration else {}
                    except (TypeError, ValueError):
                        registration_payload = {}
                    if not registration_payload.get("commitment_id"):
                        raise ValueError("企业尚未提交非应邀商业电子信息管控承诺书")
                consent_ids = {}
                for mobile in numbers:
                    reason = send_policy_reason(g.db, owner_id, mobile, template["usage_name"], content, source="workflow", port=template["port"])
                    if reason:
                        raise ValueError(mask_phone(mobile) + "：" + reason)
                    consent = consent_record(g.db, owner_id, mobile, template["usage_name"])
                    consent_ids[mobile] = consent["id"] if consent else None
                created = now()
                task_no = "TS" + uuid.uuid4().hex[:24].upper()
                task_id = g.db.execute("INSERT INTO sms_tasks (owner_id,task_no,template_id,signature_id,template_version,signature_version,purpose,content,parameters,recipients,total,status,submission_key,product_id,unit_cost,created_at,consent_snapshot,policy_snapshot,retention_until,port) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (owner_id, task_no, template["id"], signature["id"], template["version"], signature["version"], template["usage_name"], content, encode(parameters), encode(numbers), len(numbers), PENDING, submission_key, product["id"], product["price"], created, encode(consent_ids), encode(policy_settings(g.db)), retention_until(policy_settings(g.db), created), template["port"])).lastrowid
                saved = g.db.execute("SELECT * FROM sms_tasks WHERE id=?", (task_id,)).fetchone()
                audit(g.db, "task", saved, "提交审核", reviewer=session["account_name"])
                compliance_event(g.db, "发送任务", "task", task_id, owner_id, session["account_name"], "待审核", "提交发送任务", {"task_no": task_no, "purpose": template["usage_name"], "total": len(numbers), "port": template["port"], "consent_ids": consent_ids})
                g.db.commit()
                flash(f"发送任务已提交审核：{len(numbers)} 个号码，最终内容 {sms_segments(content)} 条计费单位/号码")
                return redirect("/task-list.html")
            except ValueError as error:
                g.db.rollback()
                flash(str(error), "error")
        preview_data = [{key: row[key] for key in ("id", "content", "signature_content", "usage_name")} for row in templates]
        return render_template("workflow_send.html", title="短信发送申请", templates=templates, template_preview_data=preview_data, products=products, eligible=eligible, submission_token=uuid.uuid4().hex)

    def approve_task(task):
        problem = task_dependencies(g.db, task)
        if problem:
            raise ValueError(problem)
        configured = gateway_settings(g.db).get("enabled", False)
        state = "待发送" if configured else "等待通道配置"
        signature = g.db.execute("SELECT content FROM user_signatures WHERE id=?", (task["signature_id"],)).fetchone()
        template = g.db.execute("SELECT port FROM user_templates WHERE id=?", (task["template_id"],)).fetchone()
        port = (template["port"] if template else "") or task.get("port", "")
        policy = task.get("policy_snapshot") or encode(policy_settings(g.db))
        retention = task.get("retention_until") or retention_until(policy_settings(g.db), task.get("created_at"))
        for mobile in json.loads(task["recipients"]):
            reason = send_policy_reason(g.db, task["owner_id"], mobile, task["purpose"], task["content"], source="workflow", exclude_id=None, port=port)
            consent = consent_record(g.db, task["owner_id"], mobile, task["purpose"])
            msg_no = "SM" + uuid.uuid4().hex.upper()
            message_id = secrets.randbelow(2**60) + 1
            g.db.execute("INSERT INTO messages (id,owner_id,product_id,mobile,content,status,created_at,msg_no,batch_no,source,channel,port,purpose,signature,cost,task_id,delivery_note,consent_id,policy_snapshot,retention_until) VALUES (?,?,?,?,?,?,?,?,?,'workflow','',?,?,?,0,?,?,?,?,?)", (message_id, task["owner_id"], task["product_id"], mobile, task["content"], "已拦截" if reason else state, now(), msg_no, task["task_no"], port, task["purpose"], signature["content"], task["id"], reason, consent["id"] if consent else None, policy, retention))
            compliance_event(g.db, "发送决策", "message", message_id, task["owner_id"], task.get("reviewer", ""), "已拦截" if reason else state, reason or "进入发送队列", {"task_no": task["task_no"], "mobile": mask_phone(mobile), "purpose": task["purpose"], "port": port, "consent_id": consent["id"] if consent else None})
        g.db.execute("UPDATE sms_tasks SET status=? WHERE id=?", (state, task["id"]))
        refresh_task(g.db, task["id"])

    def review_page(kind):
        failure = access("admin")
        if failure:
            return failure
        table, title = KINDS[kind]
        if request.method == "POST":
            csrf()
            try:
                action = request.form.get("action", "")
                note = request.form.get("review_note", "").strip()[:255]
                record_id = request.form.get("record_id", "")
                if kind in ("signature", "template") and action in ("edit", "delete"):
                    begin(g.db)
                    current = locked(g.db, f"SELECT * FROM {table} WHERE id=?", (record_id,))
                    if not current:
                        abort(404)
                    current = dict(current)
                    if action == "delete":
                        if kind == "template":
                            referenced = g.db.execute("SELECT 1 FROM sms_tasks WHERE template_id=? LIMIT 1", (current["id"],)).fetchone()
                        else:
                            referenced = g.db.execute("SELECT 1 FROM sms_tasks WHERE signature_id=? LIMIT 1", (current["id"],)).fetchone() or g.db.execute("SELECT 1 FROM user_templates WHERE signature_id=? LIMIT 1", (current["id"],)).fetchone()
                        if referenced:
                            raise ValueError("该报备记录已被发送任务引用，不能删除；请编辑或停用")
                        audit(g.db, kind, current, "管理员删除", reviewer=session["account_name"])
                        g.db.execute(f"DELETE FROM {table} WHERE id=?", (current["id"],))
                        g.db.commit()
                        flash("报备记录已删除", "success")
                        return redirect(request.url)
                    if str(current.get("version", 1)) != request.form.get("version", "1"):
                        raise ValueError("记录已被处理或修改，请刷新后重试")
                    if kind == "template":
                        name = request.form.get("name", "").strip()
                        content = request.form.get("content", "").strip()
                        usage_name = request.form.get("usage_name", "").strip()
                        signature_id = request.form.get("signature_id", "").strip() or current.get("signature_id")
                        port = request.form.get("port", "").strip()[:128] or current.get("port", "")
                        signature = g.db.execute("SELECT * FROM user_signatures WHERE id=? AND owner_id=? AND review_status=? AND status='启用'", (signature_id or -1, current["owner_id"], APPROVED)).fetchone()
                        if not name or len(name) > 128 or not content or len(content) > 1000 or usage_name not in PURPOSES or not port:
                            raise ValueError("请填写模板名称、内容、用途及短信端口，内容不得超过 1000 字")
                        if not signature:
                            raise ValueError("模板尚未关联本账号已通过审核的签名")
                        audit(g.db, kind, current, "管理员修改前存档", reviewer=session["account_name"])
                        g.db.execute("UPDATE user_templates SET name=?,content=?,usage_name=?,signature=?,signature_id=?,port=?,review_status=?,review_note='',reviewer='',reviewed_at='',version=version+1,updated_at=? WHERE id=?", (name, content, usage_name, signature["content"], signature["id"], port, PENDING, now(), current["id"]))
                    else:
                        name = request.form.get("name", "").strip()
                        content = request.form.get("content", "").strip().strip("【】").strip()
                        if not name or len(name) > 128 or not content or len(content) > 60 or any(char in content for char in "【】\r\n"):
                            raise ValueError("请填写签名名称和单行签名内容，长度不超过 60 字")
                        audit(g.db, kind, current, "管理员修改前存档", reviewer=session["account_name"])
                        invalidate_catalog("template", current["owner_id"], "关联签名变更，请在签名重新审核通过后报备模板", signature_id=current["id"])
                        g.db.execute("UPDATE user_signatures SET name=?,content=?,review_status=?,review_note='',reviewer='',reviewed_at='',version=version+1,updated_at=? WHERE id=?", (name, content, PENDING, now(), current["id"]))
                    g.db.commit()
                    flash("已保存修改，并重新进入待审核", "success")
                    return redirect(request.url)
                decisions = {"approve": APPROVED, "reject": "已驳回", "supplement": "补充资料", "delay": "延时审核"}
                if action not in decisions or (action in ("reject", "supplement") and not note):
                    raise ValueError("请选择审核操作；驳回或补充资料须填写原因")
                begin(g.db)
                current = locked(g.db, f"SELECT * FROM {table} WHERE id=?", (record_id,))
                if not current:
                    abort(404)
                current = dict(current)
                status_column = "status" if kind == "task" else "review_status"
                if current[status_column] not in (PENDING, "延时审核") or str(current.get("version", 1)) != request.form.get("version", "1"):
                    raise ValueError("记录已被处理或修改，请刷新后重新审核")
                if action == "approve":
                    if kind in ("signature", "template") and not registration_ok(g.db, current["owner_id"]):
                        raise ValueError("该企业注册审核未通过")
                    if kind == "signature" and not current["proof_id"]:
                        raise ValueError("请用户补交签名证明材料后重新报备")
                    if kind == "template":
                        signature = g.db.execute("SELECT * FROM user_signatures WHERE id=? AND owner_id=? AND review_status=? AND status='启用'", (current["signature_id"], current["owner_id"], APPROVED)).fetchone()
                        if not signature:
                            raise ValueError("模板尚未关联本账号已通过审核的签名")
                        if not current.get("port"):
                            raise ValueError("模板尚未绑定短信端口")
                        conflicting = g.db.execute("SELECT 1 FROM sms_port_bindings WHERE owner_id=? AND port=? AND purpose<>? AND status='有效'", (current["owner_id"], current["port"], current["usage_name"])).fetchone()
                        if conflicting:
                            raise ValueError("同一账号的端口已备案为其他用途，请更换端口或先停用原备案")
                        binding = g.db.execute("SELECT id FROM sms_port_bindings WHERE owner_id=? AND port=? AND purpose=?", (current["owner_id"], current["port"], current["usage_name"])).fetchone()
                        if binding:
                            g.db.execute("UPDATE sms_port_bindings SET status='有效',credential_id=?,approved_at=?,expires_at='',updated_at=? WHERE id=?", ("TEMPLATE-" + str(current["id"]) + "-V" + str(current.get("version", 1)), now(), now(), binding["id"]))
                        else:
                            g.db.execute("INSERT INTO sms_port_bindings (owner_id,port,purpose,status,credential_id,approved_at,expires_at,created_at,updated_at) VALUES (?,?,?,'有效',?,?, '',?,?)", (current["owner_id"], current["port"], current["usage_name"], "TEMPLATE-" + str(current["id"]) + "-V" + str(current.get("version", 1)), now(), now(), now()))
                    if kind == "registration":
                        submitted = json.loads(current["payload"])
                        if any(not submitted.get(key + "_id") for key in ("license", "legal_front", "legal_back")):
                            raise ValueError("请用户补交企业及法人证明材料后重新提交")
                    if kind == "task":
                        approve_task(current)
                state = decisions[action]
                if kind == "task":
                    if action != "approve":
                        g.db.execute("UPDATE sms_tasks SET status=? WHERE id=?", (state, current["id"]))
                    g.db.execute("UPDATE sms_tasks SET review_note=?,reviewer=?,reviewed_at=? WHERE id=?", (note, session["account_name"], now(), current["id"]))
                else:
                    g.db.execute(f"UPDATE {table} SET review_status=?,review_note=?,reviewer=?,reviewed_at=? WHERE id=?", (state, note, session["account_name"], now(), current["id"]))
                reviewed = g.db.execute(f"SELECT * FROM {table} WHERE id=?", (current["id"],)).fetchone()
                if kind == "registration":
                    sync_registration(reviewed)
                audit(g.db, kind, reviewed, state, note, session["account_name"])
                g.db.commit()
                flash("审核已完成，结果已同步用户端" + ("，已进入自动发送队列" if kind == "task" and action == "approve" else ""))
            except ValueError as error:
                g.db.rollback()
                flash(str(error), "error")
            return redirect(request.url)
        return listing(kind, title, table, review=True)

    def listing(kind, title, table, review=False):
        where, values = " WHERE 1=1", []
        if role == "user":
            where += " AND r.owner_id=?"
            values.append(session["account_id"])
        state_field = "status" if kind in ("task", "message") else "review_status"
        state = request.args.get("status", "")
        if state:
            where += f" AND r.{state_field}=?"
            values.append(state)
        keyword = request.args.get("q", "").strip()
        if keyword:
            search = "r.content" if kind in ("task", "message", "template", "signature") else "r.payload"
            where += f" AND ({search} LIKE ? OR a.username LIKE ? OR p.company_name LIKE ?)"
            values.extend(["%" + keyword + "%"] * 3)
        join = f" FROM {table} r JOIN accounts a ON a.id=r.owner_id LEFT JOIN user_profiles p ON p.owner_id=r.owner_id"
        total = g.db.execute("SELECT COUNT(*)" + join + where, values).fetchone()[0]
        try:
            page = max(1, int(request.args.get("page", 1)))
        except ValueError:
            page = 1
        pages = max(1, math.ceil(total / 20))
        page = min(page, pages)
        rows = [dict(row) for row in g.db.execute("SELECT r.*,a.username,a.enabled account_enabled,p.company_name" + join + where + " ORDER BY r.created_at DESC,r.id DESC LIMIT 20 OFFSET ?", (*values, (page - 1) * 20)).fetchall()]
        for row in rows:
            row["state"] = row[state_field]
            row["payload_data"] = json.loads(row["payload"]) if kind == "registration" else {}
            row["numbers"] = json.loads(row["recipients"]) if kind == "task" else []
            row["segments"] = sms_segments(row["content"]) if kind == "task" else 0
            if kind == "task":
                row["counts"] = [dict(count) for count in g.db.execute("SELECT status,COUNT(*) n FROM messages WHERE task_id=? GROUP BY status", (row["id"],)).fetchall()]
        return render_template("workflow_records.html", title=title, kind=kind, rows=rows, total=total, page=page, pages=pages, review=review, kinds=KINDS, state_field=state_field)

    @app.route("/workflow/attachments/<int:attachment_id>")
    def sms_attachment(attachment_id):
        failure = access()
        if failure:
            return failure
        row = g.db.execute("SELECT * FROM sms_attachments WHERE id=?", (attachment_id,)).fetchone()
        if not row or (role != "admin" and row["owner_id"] != session["account_id"]):
            abort(404)
        response = send_file(io.BytesIO(row["content"]), mimetype=row["mime"], download_name=row["filename"], as_attachment=True)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/workflow/audit")
    def sms_audit_log():
        failure = access()
        if failure:
            return failure
        if request.args.get("view") == "compliance":
            where = "" if role == "admin" else " WHERE owner_id=?"
            values = () if role == "admin" else (session["account_id"],)
            rows = g.db.execute("SELECT * FROM sms_compliance_events" + where + " ORDER BY id DESC LIMIT 300", values).fetchall()
            return render_template("workflow_compliance.html", title="合规台账", rows=rows)
        where = "" if role == "admin" else " WHERE owner_id=?"
        rows = g.db.execute("SELECT * FROM sms_review_logs" + where + " ORDER BY id DESC LIMIT 200", () if role == "admin" else (session["account_id"],)).fetchall()
        return render_template("workflow_events.html", title="审核留存记录", rows=rows, kind="audit")

    @app.route("/workflow/policy", methods=["GET", "POST"])
    def sms_policy():
        failure = access("admin")
        if failure:
            return failure
        settings = policy_settings(g.db)
        if request.method == "POST":
            csrf()
            try:
                values = policy_values_from_form(request.form)
                save_policy_settings(g.db, values)
                compliance_event(g.db, "风控配置", "policy", "sms", 0, session["account_name"], "已保存", "管理员更新发送风控", values)
                g.db.commit()
                flash("发送风控配置已保存，新的发送任务立即生效")
                return redirect(request.path)
            except (TypeError, ValueError) as error:
                g.db.rollback()
                flash("配置无效：" + str(error), "error")
                settings = {**settings, **{key: request.form.get(key, settings.get(key, "")) for key in POLICY_DEFAULTS}}
        return render_template("workflow_policy.html", title="发送风控", settings=settings)

    @app.route("/workflow/gateway", methods=["GET", "POST"])
    def sms_gateway():
        failure = access("admin")
        if failure:
            return failure
        config = gateway_settings(g.db)
        if request.method == "POST":
            csrf()
            try:
                enabled = request.form.get("enabled") == "1"
                endpoint = request.form.get("endpoint", "").strip()
                if enabled and not endpoint.startswith("https://"):
                    raise ValueError("启用通道须填写 HTTPS 发送接口地址")
                updated = dict(config)
                for key, default in (("headers", {}), ("payload", {}), ("field_map", {"mobile": "mobile", "content": "content", "client_ref": "client_ref"})):
                    text = request.form.get(key, "").strip()
                    value = json.loads(text) if text else config.get(key, default)
                    if not isinstance(value, dict):
                        raise ValueError("请求头、固定参数及字段映射须为 JSON 对象")
                    updated[key] = value
                if any(key.lower() in ("host", "content-length") for key in updated["headers"]):
                    raise ValueError("请求头不能覆盖 Host 或 Content-Length")
                if any(not isinstance(value, str) for value in updated["headers"].values()):
                    raise ValueError("请求头的值须为字符串")
                mapping = updated["field_map"]
                if set(mapping) - {"mobile", "content", "client_ref", "signature", "purpose"} or any(not isinstance(value, str) or not value for value in mapping.values()) or any(key not in mapping for key in ("mobile", "content", "client_ref")) or len(set(mapping.values())) != len(mapping):
                    raise ValueError("须分别配置 mobile、content、client_ref 的唯一接口字段名")
                for key in ("name", "success_path", "success_value", "id_path"):
                    updated[key] = request.form.get(key, "").strip()
                if len(updated["name"]) > 64 or len(encode(updated).encode()) > 16000:
                    raise ValueError("通道名称不能超过 64 字，通道配置不能超过 16 KB")
                if enabled and any(not updated[key] for key in ("name", "success_path", "success_value", "id_path")):
                    raise ValueError("请填写通道名称、成功状态路径、成功值和通道消息编号路径")
                updated.update(enabled=enabled, endpoint=endpoint, callback_secret=config.get("callback_secret") or secrets.token_hex(32))
                if g.db.execute("SELECT 1 FROM sms_gateway WHERE id=1").fetchone():
                    g.db.execute("UPDATE sms_gateway SET settings=?,updated_at=? WHERE id=1", (encode(updated), now()))
                else:
                    g.db.execute("INSERT INTO sms_gateway (id,settings,updated_at) VALUES (1,?,?)", (encode(updated), now()))
                if enabled:
                    g.db.execute("UPDATE messages SET status='待发送' WHERE source='workflow' AND status='等待通道配置'")
                    g.db.execute("UPDATE sms_tasks SET status='待发送' WHERE status='等待通道配置'")
                g.db.commit()
                flash("通道配置已保存" + ("，已审核任务将自动发送" if enabled else ""))
                return redirect(request.path)
            except (ValueError, TypeError) as error:
                g.db.rollback()
                flash(str(error), "error")
        return render_template("workflow_gateway.html", title="短信发送通道", config=config)

    def authenticate_callback():
        if role != "admin":
            abort(404)
        config = gateway_settings(g.db)
        secret = config.get("callback_secret", "")
        stamp = request.headers.get("X-SMS-Timestamp", "")
        if not secret or len(stamp) > 12 or not stamp.isdigit() or abs(int(stamp) - time.time()) > 300:
            abort(401)
        body = request.get_data(cache=True)
        if len(body) > 65536:
            abort(413)
        signature = hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, request.headers.get("X-SMS-Signature", "")):
            abort(401)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        return data, hashlib.sha256(request.path.encode() + b":" + body).hexdigest()

    def callback_message(data):
        reference = str(data.get("client_ref", ""))
        gateway_id = str(data.get("message_id", ""))
        if not reference and not gateway_id:
            abort(400, "回调须包含 client_ref 或 message_id")
        if not reference and g.db.execute("SELECT COUNT(*) FROM messages WHERE source='workflow' AND gateway_id=?", (gateway_id,)).fetchone()[0] != 1:
            abort(409, "通道消息编号不存在或不唯一，请使用 client_ref")
        row = locked(g.db, "SELECT * FROM messages WHERE source='workflow' AND " + ("msg_no=?" if reference else "gateway_id=?"), (reference or gateway_id,))
        if not row or row["status"] in ("待发送", "等待通道配置", "已拦截"):
            abort(404)
        if data.get("mobile"):
            try:
                if normalized_mobile(data["mobile"]) != row["mobile"]:
                    abort(400)
            except ValueError:
                abort(400)
        return row

    @app.route("/api/sms/receipt", methods=["POST"])
    def sms_receipt():
        data, digest = authenticate_callback()
        begin(g.db)
        if g.db.execute("SELECT 1 FROM sms_callback_events WHERE digest=?", (digest,)).fetchone():
            return jsonify(ok=True, duplicate=True)
        row = callback_message(data)
        status = {"delivered": "已送达", "failed": "发送失败", "accepted": "已发送"}.get(data.get("status"))
        if not status:
            abort(400, "status 须为 accepted、delivered 或 failed")
        # A delayed accepted callback must never roll back a terminal receipt.
        if row["status"] != "已送达" and not (row["status"] == "发送失败" and status == "已发送"):
            g.db.execute("UPDATE messages SET status=?,gateway_id=?,delivery_note=?,delivered_at=? WHERE id=?", (status, str(data.get("message_id") or row["gateway_id"])[:128], str(data.get("reason", ""))[:255], now() if status in ("已送达", "发送失败") else row["delivered_at"], row["id"]))
            if status in ("已发送", "已送达"):
                task = g.db.execute("SELECT unit_cost FROM sms_tasks WHERE id=?", (row["task_id"],)).fetchone()
                g.db.execute("UPDATE messages SET cost=?,sent_at=CASE WHEN sent_at='' THEN ? ELSE sent_at END WHERE id=?", (float(task["unit_cost"]) * sms_segments(row["content"]), now(), row["id"]))
        g.db.execute("INSERT INTO sms_callback_events (digest,kind,owner_id,mobile,content,message_ref,created_at) VALUES (?,?,?,?,?,?,?)", (digest, "receipt", row["owner_id"], row["mobile"], encode(data), row["msg_no"], now()))
        refresh_task(g.db, row["task_id"])
        g.db.commit()
        return jsonify(ok=True)

    @app.route("/api/sms/upstream", methods=["POST"])
    def sms_upstream():
        data, digest = authenticate_callback()
        begin(g.db)
        if g.db.execute("SELECT 1 FROM sms_callback_events WHERE digest=?", (digest,)).fetchone():
            return jsonify(ok=True, duplicate=True)
        row = callback_message(data)
        text = str(data.get("content", "")).strip()
        if not text or len(text) > 1000:
            abort(400)
        # The platform's commercial-message instruction is deliberately
        # singular: recipients reply with the uppercase Latin letter R.
        # Other historical keywords are retained only as ordinary upstream
        # content and must not silently create an opt-out record.
        if text.upper() == "R":
            if not g.db.execute("SELECT 1 FROM user_unsubscribes WHERE owner_id=? AND mobile=? AND status='已登记'", (row["owner_id"], row["mobile"])).fetchone():
                g.db.execute("INSERT INTO user_unsubscribes (owner_id,mobile,reason,status,source,channel,tenant,created_at) VALUES (?,?,'上行回复R退订','已登记','通道回调',?,'',?)", (row["owner_id"], row["mobile"], row["channel"], now()))
            g.db.execute("UPDATE messages SET status='已拦截',delivery_note='号码已退订营销短信' WHERE owner_id=? AND mobile=? AND source='workflow' AND purpose='营销' AND status IN ('待发送','等待通道配置')", (row["owner_id"], row["mobile"]))
            for task in g.db.execute("SELECT DISTINCT task_id FROM messages WHERE owner_id=? AND mobile=? AND task_id IS NOT NULL", (row["owner_id"], row["mobile"])).fetchall():
                refresh_task(g.db, task["task_id"])
            compliance_event(g.db, "退订", "mobile", row["mobile"], row["owner_id"], "通道回调", "已登记", "收件人回复R", {"mobile": mask_phone(row["mobile"]), "message_ref": row["msg_no"]})
        g.db.execute("INSERT INTO sms_callback_events (digest,kind,owner_id,mobile,content,message_ref,created_at) VALUES (?,?,?,?,?,?,?)", (digest, "upstream", row["owner_id"], row["mobile"], text, row["msg_no"], now()))
        g.db.commit()
        return jsonify(ok=True)

    def unsubscribe_page():
        failure = access()
        if failure:
            return failure
        if request.method == "POST":
            csrf()
            try:
                action = request.form.get("action", "")
                if action in ("add", "recover") and role == "user":
                    mobile = normalized_mobile(request.form.get("mobile", ""))
                    reason = request.form.get("reason", "").strip()[:255]
                    if not reason:
                        raise ValueError("请填写退订或恢复理由")
                    if action == "recover":
                        if not g.db.execute("SELECT 1 FROM user_unsubscribes WHERE owner_id=? AND mobile=? AND status='已登记'", (session["account_id"], mobile)).fetchone():
                            raise ValueError("该号码没有生效的退订记录")
                        g.db.execute("INSERT INTO user_unsubscribe_recoveries (owner_id,mobile,reason,status,note,created_at) VALUES (?,?,?,'待审批','',?)", (session["account_id"], mobile, reason, now()))
                    else:
                        if not g.db.execute("SELECT 1 FROM user_unsubscribes WHERE owner_id=? AND mobile=? AND status='已登记'", (session["account_id"], mobile)).fetchone():
                            g.db.execute("INSERT INTO user_unsubscribes (owner_id,mobile,reason,status,source,created_at) VALUES (?,?,?,'已登记','用户登记',?)", (session["account_id"], mobile, reason, now()))
                elif role == "admin" and action in ("approve_recovery", "reject_recovery"):
                    begin(g.db)
                    row = locked(g.db, "SELECT * FROM user_unsubscribe_recoveries WHERE id=?", (request.form.get("record_id", -1),))
                    note = request.form.get("note", "").strip()[:255]
                    if not row or row["status"] != "待审批" or not note:
                        raise ValueError("申请不存在或已处理；请填写核实用户同意恢复接收的依据或驳回原因")
                    if action == "approve_recovery":
                        g.db.execute("UPDATE user_unsubscribes SET status='已恢复' WHERE owner_id=? AND mobile=? AND status='已登记'", (row["owner_id"], row["mobile"]))
                    g.db.execute("UPDATE user_unsubscribe_recoveries SET status=?,note=? WHERE id=?", ("已通过" if action == "approve_recovery" else "已驳回", session["account_name"] + "：" + note, row["id"]))
                else:
                    raise ValueError("记录由平台留存，不支持删除或直接恢复")
                g.db.commit()
                flash("已保存；已拦截短信不会自动重发")
            except ValueError as error:
                g.db.rollback()
                flash(str(error), "error")
            return redirect(request.path)
        where, values = ("", ()) if role == "admin" else (" WHERE r.owner_id=?", (session["account_id"],))
        total = g.db.execute("SELECT COUNT(*) FROM user_unsubscribes r" + where, values).fetchone()[0]
        pages = max(1, math.ceil(total / 20))
        try:
            page = min(pages, max(1, int(request.args.get("page", 1))))
        except ValueError:
            page = 1
        rows = [dict(row) for row in g.db.execute("SELECT r.*,a.username FROM user_unsubscribes r JOIN accounts a ON a.id=r.owner_id" + where + " ORDER BY r.id DESC LIMIT 20 OFFSET ?", (*values, (page - 1) * 20)).fetchall()]
        recoveries = [dict(row) for row in g.db.execute("SELECT r.*,a.username FROM user_unsubscribe_recoveries r JOIN accounts a ON a.id=r.owner_id" + where + " ORDER BY r.id DESC LIMIT 100", values).fetchall()]
        for row in rows + recoveries:
            row["username"] = anonymize_account(row.get("username"))
        return render_template("workflow_unsubscribe.html", title="退订管理", rows=rows, recoveries=recoveries, total=total, pages=pages, page=page)

    @app.before_request
    def workflow_routes():
        path = request.path
        if path.startswith("/static") or path in ("/register", "/login", "/login.html", "/brand-logo") or path.startswith("/api/sms/"):
            return None
        if path.startswith("/workflow/"):
            return None
        if role == "user" and not path.endswith(".html") and path not in ("/", "/main", "/console", "/logout") and not path.startswith("/sp/user/"):
            abort(403)
        if path in ("/unsubscribe.html", "/SystemSetting/unsubscribe"):
            return unsubscribe_page()
        if role == "admin" and path == "/SystemSetting/setting" and request.args.get("view") == "risk":
            return sms_policy()
        if path == "/user-info.html" and role == "user" and request.method == "POST":
            failure = access("user")
            if failure:
                return failure
            flash("经办人资料属于注册审核资料，请在企业信息中修改并重新提交审核", "error")
            return redirect("/company.html")
        if path == "/member/list" and role == "admin":
            failure = access("admin")
            if failure:
                return failure
            if request.args.get("legacy") == "1" and request.method == "GET":
                return None
            if request.method == "POST":
                csrf()
                if request.form.get("action") == "toggle":
                    row = g.db.execute("SELECT owner_id FROM sms_registrations WHERE id=?", (request.form.get("record_id", -1),)).fetchone()
                    if not row:
                        abort(404)
                    g.db.execute("UPDATE accounts SET enabled=CASE enabled WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (row["owner_id"],))
                    g.db.commit()
                    flash("账号状态已更新；审核与发送记录保留")
                else:
                    flash("企业资料请由用户重新提交并在注册审核中处理；记录不可删除", "error")
                return redirect(path)
            return listing("registration", "用户管理", "sms_registrations")
        # The source-style compliance ledger is rendered by app.py.  Let its
        # tabbed ledger view handle the request instead of the legacy audit log.
        if role == "admin" and path == "/audit-list" and request.args.get("view") != "compliance":
            return sms_audit_log()
        if role == "admin" and path == "/interept-list":
            failure = access("admin")
            return failure or redirect("/msg-list?status=" + "已拦截")
        # The channel-management menu uses the source console's channel-aware
        # review and upstream tables.  Keep the original workflow task review
        # available at the unqualified paths used by the workflow screens.
        if role == "admin" and path in ("/examine/sms", "/task/task_4") and request.args.get("view") == "channel":
            return None
        user_routes = {"/company.html": lambda: registration_page(), "/sign-list.html": lambda: catalog_page("signature"), "/template-list.html": lambda: catalog_page("template"), "/send-msg.html": send_page, "/task-list.html": lambda: listing("task", "发送任务", "sms_tasks")}
        admin_routes = {"/examine/companyCa": "registration", "/examine/signature": "template" if request.args.get("tab") == "templates" else "signature", "/examine/template": "template", "/examine/sms": "task", "/MemberSign/signView": "signature", "/MemberTemplate/freetemplateView": "template"}
        if request.args.get("legacy") == "1" and role == "admin" and path in (*admin_routes, "/msg-list", "/task/task_1", "/task/task_4"):
            if request.method != "GET":
                abort(405)
            return None
        if role == "user" and path in user_routes:
            failure = access("user")
            return failure or user_routes[path]()
        if role == "admin" and path in admin_routes:
            return review_page(admin_routes[path])
        if role == "admin" and path == "/send-msg.html":
            # The admin send page is implemented by app.py's send_message
            # view.  Let Flask dispatch to that view instead of sending the
            # navigation item to the manual-review queue.
            return None
        if role == "admin" and path in ("/msg-list", "/task/task_1"):
            failure = access("admin")
            return failure or listing("message" if path == "/msg-list" else "task", "发送记录" if path == "/msg-list" else "发送任务", "messages" if path == "/msg-list" else "sms_tasks")
        if role == "admin" and path == "/task/task_4":
            failure = access("admin")
            if failure:
                return failure
            rows = g.db.execute("SELECT * FROM sms_callback_events WHERE kind='upstream' ORDER BY created_at DESC LIMIT 200").fetchall()
            return render_template("workflow_events.html", title="上行回复记录", rows=rows, kind="upstream")
        if request.method == "POST" and path in ("/msg-list.html", "/unsubscribe.html") and request.form.get("action") == "delete":
            failure = access("user")
            if failure:
                return failure
            flash("发送和退订记录由平台留存，不支持删除", "error")
            return redirect(path)
        return None

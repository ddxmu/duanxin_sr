"""Isolated full-app regression tests. No production data or network sends."""
import hashlib
import hmac
import importlib.util
import io
import json
import os
import secrets
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from sms_dispatch import dispatch
from sms_workflow import APPROVED, PENDING, SUFFIX, compose, encode, ensure_schema, now, sms_segments

TEST_PASSWORD = secrets.token_urlsafe(24)
ADMIN_USERNAME = "XXXX"
USER_USERNAME = "XXXX2"


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="wolian-workflow-tests-")
        cls.base = str(Path(cls.directory.name) / "base.sqlite")
        cls.modules = {}
        os.environ.update(WOLIAN_DB=cls.base, WOLIAN_DB_DRIVER="sqlite", WOLIAN_SECRET=secrets.token_hex(32), WOLIAN_ADMIN_USERNAME=ADMIN_USERNAME, WOLIAN_USER_USERNAME=USER_USERNAME, WOLIAN_ADMIN_PASSWORD=TEST_PASSWORD, WOLIAN_USER_PASSWORD=TEST_PASSWORD)
        for role in ("admin", "user"):
            os.environ["WOLIAN_ROLE"] = role
            spec = importlib.util.spec_from_file_location("workflow_test_app_" + role, Path(__file__).with_name("app.py"))
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            module.app.config.update(TESTING=True)
            cls.modules[role] = module
            assert module.app.test_client().get("/login").status_code == 200

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.path = str(Path(self.directory.name) / (uuid.uuid4().hex + ".sqlite"))
        shutil.copyfile(self.base, self.path)
        self.clients = {}
        for role, module in self.modules.items():
            module.app.config["DATABASE"] = self.path
            self.clients[role] = module.app.test_client()
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("UPDATE system_settings SET setting_value='00:00' WHERE setting_key='sms_marketing_start'")
        self.db.execute("UPDATE system_settings SET setting_value='23:59' WHERE setting_key='sms_marketing_end'")
        self.db.execute("UPDATE system_settings SET setting_value='0' WHERE setting_key='sms_marketing_duplicate_minutes'")
        self.db.commit()
        self.admin = self.clients["admin"]
        self.user = self.clients["user"]
        self.admin.post("/login", data={"username": ADMIN_USERNAME, "password": TEST_PASSWORD})
        self.admin.get("/examine/companyCa")

    def tearDown(self):
        self.db.close()

    def row(self, table, where="1=1", values=()):
        return self.db.execute("SELECT * FROM " + table + " WHERE " + where + " ORDER BY id DESC LIMIT 1", values).fetchone()

    def token(self, client):
        with client.session_transaction() as session:
            return session["workflow_csrf"]

    def post(self, client, path, **data):
        data["csrf_token"] = self.token(client)
        response = client.post(path, data=data, follow_redirects=True)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:300])
        return response.get_data(as_text=True)

    def register(self):
        self.assertEqual(self.user.get("/register").status_code, 200)
        data = dict(username="fixture_customer", password=TEST_PASSWORD, password_confirm=TEST_PASSWORD, company_name="隔离测试公司", unified_code="91440000TEST000001", legal_name="测试法人", legal_id="fixture-legal-id", operator_name="测试经办人", operator_mobile="13800000001", phone="010-00000000")
        for field in ("license", "legal_front", "legal_back"):
            data[field] = (io.BytesIO(b"%PDF-1.4\nfixture\n"), field + ".pdf")
        data["commitment"] = (io.BytesIO(b"%PDF-1.4\ncommitment\n"), "commitment.pdf")
        self.post(self.user, "/register", **data)
        account = self.db.execute("SELECT * FROM accounts WHERE username='fixture_customer'").fetchone()
        self.assertIsNotNone(account)
        self.owner = account["id"]
        response = self.user.post("/login", data={"username": "fixture_customer", "password": TEST_PASSWORD})
        self.assertEqual(response.status_code, 302)
        self.user.get("/company.html")
        return self.row("sms_registrations", "owner_id=?", (self.owner,))

    def review(self, kind, row, action="approve", reason=""):
        paths = {"registration": "/examine/companyCa", "signature": "/examine/signature", "template": "/examine/signature?tab=templates", "task": "/examine/sms"}
        return self.post(self.admin, paths[kind], action=action, record_id=str(row["id"]), version=str(dict(row).get("version", 1)), review_note=reason)

    def ready(self, purpose="营销"):
        self.review("registration", self.register())
        proof_id = self.db.execute("INSERT INTO sms_attachments (owner_id,filename,mime,digest,content,created_at) VALUES (?,?,?,?,?,?)", (self.owner, "consent.pdf", "application/pdf", "fixture-consent", b"%PDF-1.4\nconsent\n", now())).lastrowid
        self.db.executemany("INSERT INTO admin_sms_authorizations (mobile,owner_id,purpose,scope,status,authorized_at,expires_at,credential_id,proof_type,proof_id,operator,note,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [(mobile, self.owner, "营销", "隔离测试", "有效", now(), "", "AUTH-FIXTURE-" + mobile[-2:], "用户勾选同意", proof_id, "test", "隔离测试授权", now(), now()) for mobile in ("13800000001", "13800000002")])
        self.db.commit()
        self.post(self.user, "/sign-list.html", action="add", name="测试签名", content="测试公司", proof=(io.BytesIO(b"%PDF-1.4\nproof\n"), "proof.pdf"))
        sign = self.row("user_signatures", "owner_id=?", (self.owner,))
        self.review("signature", sign)
        self.post(self.user, "/template-list.html", action="add", name="测试模板", content="您好，${name}。拒收请回复R拒收请回复R" if purpose == "营销" else "您好，${name}。", signature_id=str(sign["id"]), usage_name=purpose, port="1069-0003（营销）" if purpose == "营销" else "1069-0002（通知）", review_status=APPROVED)
        template = self.row("user_templates", "owner_id=?", (self.owner,))
        self.assertEqual(template["review_status"], PENDING)
        self.review("template", template)
        self.signature_id, self.template_id = sign["id"], template["id"]

    def task(self, mobile="13800000001", nonce=None):
        self.user.get("/send-msg.html")
        product = self.db.execute("SELECT id FROM products WHERE enabled=1 LIMIT 1").fetchone()[0]
        response_text = self.post(self.user, "/send-msg.html", template_id=str(self.template_id), product_id=str(product), parameters='{"name":"测试客户"}', mobile=mobile, submission_token=nonce or uuid.uuid4().hex)
        row = self.row("sms_tasks", "owner_id=?", (self.owner,))
        if row is None:
            print("TASK_SUBMISSION_FLASH", re.findall(r'<div class="flash[^>]*>(.*?)</div>', response_text, re.S))
        return row

    def gateway(self):
        config = {"enabled": True, "name": "isolated-fake", "endpoint": "https://invalid.example/send", "callback_secret": "isolated-callback-key", "field_map": {"mobile": "mobile", "content": "content", "client_ref": "client_ref"}, "success_path": "code", "success_value": "0", "id_path": "message_id"}
        self.db.execute("INSERT INTO sms_gateway (id,settings,updated_at) VALUES (1,?,?)", (encode(config), now()))
        self.db.commit()

    def callback(self, path, message, **values):
        data = {"client_ref": message["msg_no"], "mobile": message["mobile"], **values}
        body = json.dumps(data).encode()
        stamp = str(int(time.time()))
        signature = hmac.new(b"isolated-callback-key", stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        return self.admin.post(path, data=body, content_type="application/json", headers={"X-SMS-Timestamp": stamp, "X-SMS-Signature": signature})

    def test_registration_pending_cannot_self_approve(self):
        row = self.register()
        self.assertEqual(row["review_status"], PENDING)
        text = self.post(self.user, "/sign-list.html", action="add", name="绕过", content="公司", review_status=APPROVED)
        self.assertIn("先完成企业注册", text)
        self.assertIsNone(self.row("user_signatures", "owner_id=?", (self.owner,)))
        self.assertIsNotNone(self.db.execute("SELECT 1 FROM user_settings WHERE owner_id=?", (self.owner,)).fetchone())
        self.assertEqual(self.user.get("/main").status_code, 200)

    def test_full_lifecycle_receipt_and_no_duplicate_send(self):
        self.ready()
        preview = self.user.get("/send-msg.html").get_data(as_text=True)
        self.assertIn('const data = [{', preview)
        task = self.task("13800000001,13800000001\n13800000002")
        self.assertEqual(task["total"], 2)
        self.assertTrue(task["content"].endswith(SUFFIX))
        self.assertEqual(task["content"].count(SUFFIX), 1)
        self.assertIsNone(self.row("messages", "task_id=?", (task["id"],)))
        self.gateway()
        self.review("task", task)
        self.review("task", task)  # A stale repeated click cannot enqueue again.
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM messages WHERE task_id=?", (task["id"],)).fetchone()[0], 2)
        calls = []
        self.assertEqual(dispatch(self.db, transport=lambda config, message: (calls.append(message["msg_no"]) or True, "fake-" + message["mobile"])), 2)
        self.assertEqual(dispatch(self.db, transport=lambda *_: self.fail("duplicate send")), 0)
        for message in self.db.execute("SELECT * FROM messages WHERE task_id=?", (task["id"],)).fetchall():
            self.assertEqual(message["status"], "已发送")
            self.assertEqual(self.callback("/api/sms/receipt", message, status="delivered").status_code, 200)
            self.assertTrue(self.callback("/api/sms/receipt", message, status="delivered").json["duplicate"])
            self.callback("/api/sms/receipt", message, status="accepted")
        self.assertEqual(self.row("sms_tasks")["status"], "发送完成")
        self.assertEqual(self.admin.get("/msg-list").status_code, 200)
        self.assertEqual(self.user.get("/msg-list.html").status_code, 200)
        self.assertEqual(self.user.get("/msg-list.html?export=csv").status_code, 200)
        self.assertEqual(len(calls), 2)

    def test_missing_gateway_never_claims_sent(self):
        self.ready()
        self.review("task", self.task())
        message = self.row("messages", "owner_id=?", (self.owner,))
        self.assertEqual(message["status"], "等待通道配置")
        self.assertEqual(dispatch(self.db, transport=lambda *_: self.fail("must not send")), 0)
        self.assertEqual(message["cost"], 0)

    def test_upstream_r_intercepts_future_marketing(self):
        self.ready()
        self.gateway()
        self.review("task", self.task())
        dispatch(self.db, transport=lambda *_: (True, "fake-1"))
        message = self.row("messages", "owner_id=?", (self.owner,))
        self.review("task", self.task())
        self.assertEqual(self.callback("/api/sms/upstream", message, content="r").status_code, 200)
        self.assertEqual(self.row("user_unsubscribes", "owner_id=?", (self.owner,))["status"], "已登记")
        self.assertEqual(self.row("messages", "task_id=?", (self.row("sms_tasks")["id"],))["status"], "已拦截")
        self.assertEqual(dispatch(self.db, transport=lambda *_: self.fail("opted out")), 0)
        self.assertEqual(self.admin.get("/SystemSetting/unsubscribe").status_code, 200)

    def test_reject_needs_reason_and_never_queues(self):
        self.ready()
        task = self.task()
        self.review("task", task, action="reject")
        self.assertEqual(self.row("sms_tasks")["status"], PENDING)
        self.review("task", task, action="reject", reason="内容不合适")
        self.assertEqual(self.row("sms_tasks")["status"], "已驳回")
        self.assertIsNone(self.row("messages", "task_id=?", (task["id"],)))

    def test_changed_template_or_disabled_account_blocks_queue(self):
        self.ready()
        self.gateway()
        self.review("task", self.task())
        self.post(self.user, "/template-list.html", action="edit", record_id=str(self.template_id), name="修改后", content="您好，${name}，变更内容", signature_id=str(self.signature_id), usage_name="营销")
        self.assertEqual(dispatch(self.db, transport=lambda *_: self.fail("template changed")), 0)
        self.assertEqual(self.row("messages", "owner_id=?", (self.owner,))["status"], "已拦截")
        self.db.execute("UPDATE accounts SET enabled=0 WHERE id=?", (self.owner,))
        self.db.commit()
        self.assertEqual(self.user.get("/send-msg.html").status_code, 302)
        self.assertEqual(self.user.get("/msg-list.html").status_code, 302)

    def test_csrf_and_cross_account_attachment_isolation(self):
        self.register()
        self.assertEqual(self.user.post("/company.html", data={}).status_code, 400)
        attachment = self.row("sms_attachments", "owner_id=?", (self.owner,))
        self.assertEqual(self.user.get("/workflow/attachments/" + str(attachment["id"])).status_code, 200)
        other = self.modules["user"].app.test_client()
        other.post("/login", data={"username": USER_USERNAME, "password": TEST_PASSWORD})
        self.assertEqual(other.get("/workflow/attachments/" + str(attachment["id"])).status_code, 404)
        self.assertEqual(self.user.get("/examine/sms").status_code, 403)
        self.assertEqual(self.user.get("/workflow/gateway").status_code, 403)

    def test_submission_nonce_is_idempotent(self):
        self.ready()
        nonce = uuid.uuid4().hex
        self.task(nonce=nonce)
        self.task(nonce=nonce)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sms_tasks WHERE owner_id=?", (self.owner,)).fetchone()[0], 1)

    def test_timeout_is_unknown_and_not_retried(self):
        self.ready()
        self.gateway()
        self.review("task", self.task())
        def timeout(*_):
            raise TimeoutError()
        self.assertEqual(dispatch(self.db, transport=timeout), 1)
        self.assertEqual(self.row("messages", "owner_id=?", (self.owner,))["status"], "提交结果待确认")
        self.assertEqual(dispatch(self.db, transport=lambda *_: self.fail("unknown cannot retry")), 0)
        message = self.row("messages", "owner_id=?", (self.owner,))
        self.assertEqual(self.callback("/api/sms/receipt", message, status="delivered").status_code, 200)
        self.assertGreater(self.row("messages", "owner_id=?", (self.owner,))["cost"], 0)

    def test_callbacks_require_auth_and_valid_mobile(self):
        self.ready()
        self.gateway()
        self.review("task", self.task())
        dispatch(self.db, transport=lambda *_: (True, "fake-1"))
        self.assertEqual(self.admin.post("/api/sms/receipt", json={"status": "delivered"}).status_code, 401)
        message = dict(self.row("messages", "owner_id=?", (self.owner,)))
        message["mobile"] = "wrong"
        self.assertEqual(self.callback("/api/sms/receipt", message, status="delivered").status_code, 400)

    def test_retention_and_legacy_write_guard(self):
        self.ready()
        self.review("task", self.task())
        message = self.row("messages", "owner_id=?", (self.owner,))
        self.post(self.user, "/msg-list.html", action="delete", record_id=str(message["id"]))
        self.assertIsNotNone(self.row("messages", "id=?", (message["id"],)))
        self.assertEqual(self.admin.post("/examine/sms?legacy=1", data={"action": "approve", "record_id": "860101"}).status_code, 405)
        self.post(self.admin, "/system/s_2", action="delete_account", record_id=str(self.owner))
        self.assertIsNotNone(self.row("accounts", "id=?", (self.owner,)))
        self.post(self.admin, "/member/list", action="delete", record_id=str(self.row("sms_registrations", "owner_id=?", (self.owner,))["id"]))
        self.assertIsNotNone(self.row("accounts", "id=?", (self.owner,)))

    def test_resubmitting_registration_resets_approval(self):
        self.ready()
        registration = self.row("sms_registrations", "owner_id=?", (self.owner,))
        payload = json.loads(registration["payload"])
        self.post(self.user, "/company.html", **{key: payload[key] for key in ("company_name", "unified_code", "legal_name", "legal_id", "operator_name", "operator_mobile", "phone")})
        self.assertEqual(self.row("sms_registrations", "owner_id=?", (self.owner,))["review_status"], PENDING)
        self.assertEqual(self.row("user_signatures", "id=?", (self.signature_id,))["review_status"], PENDING)
        self.assertEqual(self.row("user_templates", "id=?", (self.template_id,))["review_status"], PENDING)
        self.assertIn("尚未审核通过", self.user.get("/send-msg.html").get_data(as_text=True))

    def test_signature_change_requires_template_reapproval(self):
        self.ready()
        self.post(self.user, "/sign-list.html", action="edit", record_id=str(self.signature_id), name="修改签名", content="新公司")
        self.assertEqual(self.row("user_templates", "id=?", (self.template_id,))["review_status"], PENDING)
        self.assertEqual(self.row("user_templates", "id=?", (self.template_id,))["version"], 2)

    def test_recovery_requires_admin_note_and_preserves_history(self):
        self.ready()
        self.user.get("/unsubscribe.html")
        self.post(self.user, "/unsubscribe.html", action="add", mobile="13800000001", reason="用户要求退订")
        self.post(self.user, "/unsubscribe.html", action="recover", mobile="13800000001", reason="用户重新同意接收")
        recovery = self.row("user_unsubscribe_recoveries", "owner_id=?", (self.owner,))
        self.post(self.admin, "/SystemSetting/unsubscribe", action="approve_recovery", record_id=str(recovery["id"]), note="")
        self.assertEqual(self.row("user_unsubscribe_recoveries")["status"], "待审批")
        self.post(self.admin, "/SystemSetting/unsubscribe", action="approve_recovery", record_id=str(recovery["id"]), note="隔离测试：已核实同意依据")
        self.assertEqual(self.row("user_unsubscribes", "owner_id=?", (self.owner,))["status"], "已恢复")

    def test_gateway_validation_and_all_pages_render(self):
        for path in ("/workflow/gateway", "/workflow/audit", "/examine/companyCa", "/examine/signature", "/examine/signature?tab=templates", "/examine/sms", "/msg-list", "/task/task_1", "/task/task_4", "/member/list", "/SystemSetting/unsubscribe"):
            self.assertEqual(self.admin.get(path).status_code, 200, path)
        self.post(self.admin, "/workflow/gateway", enabled="1", endpoint="http://invalid.example/send")
        self.assertIsNone(self.db.execute("SELECT 1 FROM sms_gateway").fetchone())
        self.post(self.admin, "/workflow/gateway", enabled="0", field_map='{"mobile":"mobile","content":"content","client_ref":"client_ref","bad":"bad"}')
        self.assertIsNone(self.db.execute("SELECT 1 FROM sms_gateway").fetchone())

    def test_migration_idempotence_and_no_demo_user_approvals(self):
        before = self.db.execute("SELECT COUNT(*) FROM sms_registrations").fetchone()[0]
        ensure_schema(self.db)
        ensure_schema(self.db)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sms_registrations").fetchone()[0], before)
        account = self.db.execute("SELECT id FROM accounts WHERE username=?", (USER_USERNAME,)).fetchone()[0]
        self.assertEqual(self.row("sms_registrations", "owner_id=?", (account,))["review_status"], PENDING)
        self.assertIsNone(self.row("user_templates", "owner_id=?", (account,)))

    def test_compose_suffix_variables_and_segments(self):
        template = {"content": "【公司】欢迎${name}拒收请回复r拒收请回复R", "usage_name": "营销"}
        self.assertEqual(compose(template, {"content": "公司"}, {"name": "测试"}), "【公司】欢迎测试" + SUFFIX)
        with self.assertRaises(ValueError):
            compose(template, {"content": "公司"}, {})
        self.assertEqual(sms_segments("字" * 70), 1)
        self.assertEqual(sms_segments("字" * 71), 2)
        self.assertEqual(sms_segments("😀" * 36), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

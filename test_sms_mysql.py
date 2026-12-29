"""Same full flow on a separately provisioned MySQL test database."""
import importlib.util
import os
import secrets
import sys
import unittest
from pathlib import Path

from mysql_backend import Connection
from sms_workflow import encode, now
from test_sms_workflow import WorkflowTests, ADMIN_USERNAME, USER_USERNAME, TEST_PASSWORD
from werkzeug.security import generate_password_hash


class MysqlSmoke(WorkflowTests):
    @classmethod
    def setUpClass(cls):
        cls.cnf = os.environ["WOLIAN_TEST_MYSQL_CNF"]
        db = Connection(cls.cnf)
        assert db.execute("SELECT DATABASE()").fetchone()[0] == "wolian_workflow_check_20261009", "Refuse to test against a production database"
        assert db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0, "Test database must be empty"
        for account_id, username, role in ((1, ADMIN_USERNAME, "admin"), (2, USER_USERNAME, "user")):
            db.execute("INSERT INTO accounts (id,username,password_hash,role,enabled,created_at) VALUES (?,?,?,?,1,?)", (account_id, username, generate_password_hash(TEST_PASSWORD), role, now()))
        db.execute("INSERT INTO products (id,name,price,balance,enabled) VALUES (1,'isolated-product',0.05,0,1)")
        db.commit()
        db.close()
        cls.modules = {}
        os.environ.update(WOLIAN_DB_DRIVER="mysql", WOLIAN_MYSQL_CNF=cls.cnf, WOLIAN_DB="/tmp/wolian-mysql-check/unused.sqlite", WOLIAN_SECRET=secrets.token_hex(32))
        for role in ("admin", "user"):
            os.environ["WOLIAN_ROLE"] = role
            spec = importlib.util.spec_from_file_location("mysql_test_app_" + role, Path(__file__).with_name("app.py"))
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            module.app.config["TESTING"] = True
            cls.modules[role] = module
            assert module.app.test_client().get("/login").status_code == 200

    @classmethod
    def tearDownClass(cls):
        pass

    def setUp(self):
        self.db = Connection(self.cnf)
        self.admin = self.modules["admin"].app.test_client()
        self.user = self.modules["user"].app.test_client()
        self.admin.post("/login", data={"username": ADMIN_USERNAME, "password": TEST_PASSWORD})
        self.admin.get("/examine/companyCa")

    def row(self, table, where="1=1", values=()):
        self.db.commit()  # End the inspector's snapshot before observing web writes.
        result = super().row(table, where, values)
        self.db.commit()
        return result

    def test_full_lifecycle_receipt_and_no_duplicate_send(self):
        super().test_full_lifecycle_receipt_and_no_duplicate_send()
        # 5000 recipients exceed MySQL TEXT's 64 KiB; both task and audit must fit.
        task = self.task(",".join(str(13800000000 + index) for index in range(1, 5001)))
        self.assertEqual(task["total"], 5000)
        self.assertGreater(len(task["recipients"]), 65535)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sms_review_logs WHERE kind='task' AND record_id=?", (task["id"],)).fetchone()[0], 1)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([MysqlSmoke("test_full_lifecycle_receipt_and_no_duplicate_send")]))
    sys.exit(not result.wasSuccessful())

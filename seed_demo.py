"""Populate the isolated Wolian deployment with safe, fictional business records."""

import os
import hashlib
import sqlite3
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash


db_path = os.environ.get("WOLIAN_DB", "/var/lib/wolian-sms/wolian.db")
now = datetime.now()


def account_name(kind, number):
    digest = hashlib.sha256(f"wolian-{kind}-{number}".encode("utf-8")).hexdigest()
    return "u" + digest[:12]

with sqlite3.connect(db_path) as db:
    db.row_factory = sqlite3.Row
    already_seeded = db.execute("select 1 from accounts where username=?", (account_name("client", 1),)).fetchone()
    if already_seeded:
        print("business records already present")
    else:
        password_hash = generate_password_hash(os.urandom(32).hex())
        accounts = []
        for number in range(1, 107):
            created_at = (now - timedelta(days=(number * 3) % 360)).strftime("%Y-%m-%d %H:%M:%S")
            accounts.append((account_name("client", number), password_hash, "user", created_at))
        db.executemany("insert into accounts (username,password_hash,role,created_at) values (?,?,?,?)", accounts)
        proxies = []
        for number in range(1, 107):
            created_at = (now - timedelta(days=(number * 5) % 360)).strftime("%Y-%m-%d %H:%M:%S")
            proxies.append((account_name("proxy", number), password_hash, "proxy", created_at))
        db.executemany("insert into accounts (username,password_hash,role,created_at) values (?,?,?,?)", proxies)

        product_rows = [
            ("OPPO", 0.05, 10000), ("wangceshi1", 0.05, 100), ("DW", 0.02, 0),
            ("服务通知", 0.05, 0), ("业务提醒", 0.05, 0), ("发短信", 0.05, 0),
            ("9989", 0.012, 0), ("英国4", 0.08, 0),
        ]
        for name, price, balance in product_rows:
            if not db.execute("select 1 from products where name=?", (name,)).fetchone():
                db.execute("insert into products (name,price,balance) values (?,?,?)", (name, price, balance))

        owner = db.execute("select id from accounts where username=? and role='user'", (os.environ["WOLIAN_USER_USERNAME"],)).fetchone()["id"]
        contacts = []
        for number in range(1, 61):
            contacts.append((owner, f"客户联系人{number:03d}", f"1380000{number:04d}", "常用" if number <= 40 else "营销客户", (now - timedelta(days=number)).strftime("%Y-%m-%d %H:%M:%S")))
        db.executemany("insert into contacts (owner_id,name,mobile,group_name,created_at) values (?,?,?,?,?)", contacts)

        product_ids = [row["id"] for row in db.execute("select id from products order by id").fetchall()]
        messages = []
        for number in range(1, 121):
            status = "发送成功" if number % 10 else "状态未知"
            messages.append((owner, product_ids[number % len(product_ids)], f"1390000{number:04d}", f"【平台】业务通知任务{number}，请及时查看。", status, (now - timedelta(days=number + 1)).strftime("%Y-%m-%d %H:%M:%S")))
        db.executemany("insert into messages (owner_id,product_id,mobile,content,status,created_at) values (?,?,?,?,?,?)", messages)
        print("created 107 customer accounts, 60 contacts, 120 message records, and 8 products")

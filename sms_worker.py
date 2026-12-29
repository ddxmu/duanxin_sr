"""One bounded queue pass, run by wolian-sms-worker.timer."""
import os

from mysql_backend import Connection
from sms_dispatch import dispatch


def main():
    db = Connection(os.environ.get("WOLIAN_MYSQL_CNF", "/etc/wolian-app-data.cnf"))
    try:
        lock = db.execute("SELECT GET_LOCK('wolian_workflow_dispatch',0) acquired").fetchone()
        if not lock["acquired"]:
            return
        print("workflow queue submissions:", dispatch(db))
        db.execute("SELECT RELEASE_LOCK('wolian_workflow_dispatch') released").fetchone()
    finally:
        db.close()


if __name__ == "__main__":
    main()

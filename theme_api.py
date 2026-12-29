import json
import os
import subprocess
from typing import Optional

from flask import Flask, jsonify, request


app = Flask(__name__)
MYSQL_CNF = os.environ.get("WOLIAN_THEME_MYSQL_CNF", "/etc/wolian-theme.cnf")
VALID_SCOPES = {"admin", "user"}
VALID_THEMES = {"ocean", "mint", "night", "violet", "sunset"}


def run_mysql(sql: str) -> str:
    result = subprocess.run(
        [
            "/usr/bin/mysql",
            f"--defaults-extra-file={MYSQL_CNF}",
            "--batch",
            "--skip-column-names",
            "--raw",
            "-e",
            sql,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=8,
    )
    return result.stdout.strip()


def sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


@app.after_request
def no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/wolian-theme/health")
def health():
    try:
        run_mysql("SELECT 1")
        return jsonify({"ok": True})
    except Exception:
        return jsonify({"ok": False}), 503


@app.get("/api/wolian-theme/templates")
def templates():
    try:
        rows = run_mysql(
            "SELECT theme_key,display_name,description,primary_color,accent_color,surface_color,ink_color "
            "FROM theme_templates WHERE enabled=1 ORDER BY sort_order, id"
        )
        items = []
        for line in rows.splitlines() if rows else []:
            columns = line.split("\t")
            if len(columns) != 7:
                continue
            items.append(
                {
                    "key": columns[0],
                    "name": columns[1],
                    "description": columns[2],
                    "primary": columns[3],
                    "accent": columns[4],
                    "surface": columns[5],
                    "ink": columns[6],
                }
            )
        return jsonify({"items": items})
    except Exception:
        return jsonify({"items": []}), 503


@app.route("/api/wolian-theme/preference", methods=["GET", "POST"])
def preference():
    if request.method == "GET":
        scope = request.args.get("scope", "")
        if scope not in VALID_SCOPES:
            return jsonify({"error": "invalid scope"}), 400
        try:
            value = run_mysql(
                "SELECT COALESCE(theme_key,'') FROM theme_preferences WHERE scope="
                + sql_quote(scope)
            )
            return jsonify({"scope": scope, "theme_key": value or None})
        except Exception:
            return jsonify({"scope": scope, "theme_key": None}), 503

    payload = request.get_json(silent=True) or {}
    scope = payload.get("scope", "")
    theme_key: Optional[str] = payload.get("theme_key")
    if scope not in VALID_SCOPES:
        return jsonify({"error": "invalid scope"}), 400
    if theme_key not in VALID_THEMES and theme_key is not None:
        return jsonify({"error": "invalid theme"}), 400

    value_sql = "NULL" if theme_key is None else sql_quote(theme_key)
    try:
        run_mysql(
            "INSERT INTO theme_preferences(scope,theme_key) VALUES ("
            + sql_quote(scope)
            + ","
            + value_sql
            + ") ON DUPLICATE KEY UPDATE theme_key=VALUES(theme_key),updated_at=CURRENT_TIMESTAMP"
        )
        return jsonify({"ok": True, "scope": scope, "theme_key": theme_key})
    except Exception:
        return jsonify({"error": "theme store unavailable"}), 503


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=18360)

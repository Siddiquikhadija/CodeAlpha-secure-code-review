"""
VulnShop - a small Flask store app.
NOTE: This application is intentionally insecure. It is the AUDIT TARGET
for Task 3 (Secure Coding Review) and must never be deployed as-is.
"""

import os
import sqlite3
import hashlib
import pickle
import subprocess

from flask import Flask, request, render_template_string, redirect, session, make_response

app = Flask(__name__)

# --- Finding: hardcoded secret key -----------------------------------------
app.secret_key = "supersecret123"

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnshop.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users "
        "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER DEFAULT 0)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    cur = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    if cur["c"] == 0:
        # --- Finding: weak password hashing (MD5, no salt) -----------------
        conn.execute(
            "INSERT INTO users (username, password, is_admin) VALUES (?,?,?)",
            ("admin", hashlib.md5(b"admin123").hexdigest(), 1),
        )
        conn.execute(
            "INSERT INTO products (name, price) VALUES (?,?)", ("Widget", 9.99)
        )
    conn.commit()
    conn.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # --- Finding: SQL injection (string-formatted query) ---------------
        query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (
            username,
            hashlib.md5(password.encode()).hexdigest(),
        )
        conn = get_db()
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            session["username"] = user["username"]
            session["is_admin"] = user["is_admin"]
            return redirect("/welcome")
        return "Invalid credentials", 401

    return """
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit">
        </form>
    """


@app.route("/welcome")
def welcome():
    # --- Finding: reflected XSS (unescaped template rendering) -------------
    name = request.args.get("name", session.get("username", "guest"))
    template = "<h1>Welcome, " + name + "!</h1>"
    return render_template_string(template)


@app.route("/search")
def search():
    # --- Finding: SQL injection via string concatenation --------------------
    term = request.args.get("q", "")
    conn = get_db()
    results = conn.execute(
        "SELECT * FROM products WHERE name LIKE '%" + term + "%'"
    ).fetchall()
    conn.close()
    return {"results": [dict(r) for r in results]}


@app.route("/ping")
def ping():
    # --- Finding: OS command injection --------------------------------------
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output


@app.route("/file")
def read_file():
    # --- Finding: path traversal ---------------------------------------------
    filename = request.args.get("name", "readme.txt")
    path = os.path.join(os.path.dirname(__file__), "files", filename)
    with open(path, "r") as f:
        return f.read()


@app.route("/load", methods=["POST"])
def load_session_data():
    # --- Finding: insecure deserialization (pickle on untrusted input) ------
    data = request.get_data()
    obj = pickle.loads(data)
    return {"loaded": str(obj)}


@app.route("/set-cookie")
def set_cookie():
    resp = make_response("cookie set")
    # --- Finding: sensitive cookie missing Secure/HttpOnly flags -------------
    resp.set_cookie("session_token", "abc123", httponly=False, secure=False)
    return resp


@app.route("/admin")
def admin():
    # --- Finding: broken access control (trusts client-supplied session flag,
    # and no re-check against the database) ----------------------------------
    if session.get("is_admin"):
        return "Welcome to the admin panel"
    return "Forbidden", 403


if __name__ == "__main__":
    init_db()
    # --- Finding: debug mode enabled in what would be a production entrypoint
    app.run(debug=True, host="0.0.0.0")

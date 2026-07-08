"""
VulnShop - remediated version.
Every vulnerability identified in reports/findings_report.docx has been
fixed here. Comments reference the original finding for traceability.
"""

import os
import platform
import re
import sqlite3
import subprocess
from functools import wraps

from flask import Flask, request, render_template, redirect, session, make_response, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# --- Fix F-01: secret key now loaded from environment, never hardcoded -----
app.secret_key = os.environ.get("FLASK_SECRET_KEY")
if not app.secret_key:
    raise RuntimeError(
        "FLASK_SECRET_KEY environment variable must be set before starting the app"
    )

# --- Fix F-08: cookies default to Secure + HttpOnly + SameSite -------------
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnshop.db")
ALLOWED_FILES_DIR = os.path.join(os.path.dirname(__file__), "files")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users "
        "(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, is_admin INTEGER DEFAULT 0)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    cur = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    if cur["c"] == 0:
        # --- Fix F-02: salted, adaptive hash (PBKDF2 via werkzeug) ----------
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?,?,?)",
            ("admin", generate_password_hash("ChangeMe!2026"), 1),
        )
        conn.execute("INSERT INTO products (name, price) VALUES (?,?)", ("Widget", 9.99))
    conn.commit()
    conn.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        # --- Fix F-10: re-check admin status against the DB on every request,
        # never trust a client-controlled session value alone -----------------
        conn = get_db()
        row = conn.execute(
            "SELECT is_admin FROM users WHERE id = ?", (session.get("user_id"),)
        ).fetchone()
        conn.close()
        if not row or not row["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect("/welcome")

    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # --- Fix F-03: parameterized query, no string interpolation --------
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect("/welcome")
        error = "Invalid credentials"

    return render_template("login.html", error=error), (401 if error else 200)


@app.route("/")
def index():
    if "user_id" in session:
        return redirect("/welcome")
    return redirect("/login")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect("/login")


@app.route("/welcome")
@login_required
def welcome():
    # --- Fix F-04: render via Jinja2 template with autoescaping enabled,
    # instead of building HTML by string concatenation -------------------
    name = session.get("username", "guest")
    return render_template("welcome.html", name=name)


@app.route("/search")
@login_required
def search():
    # --- Fix F-05: parameterized query for the search term --------------
    term = request.args.get("q", "")
    conn = get_db()
    results = conn.execute(
        "SELECT * FROM products WHERE name LIKE ?", (f"%{term}%",)
    ).fetchall()
    conn.close()
    result_list = [dict(r) for r in results]
    if request.headers.get("Accept") == "application/json":
        return {"results": result_list}
    return render_template(
        "welcome.html",
        name=session.get("username", "guest"),
        search_term=term,
        results=result_list,
    )


@app.route("/ping")
@login_required
def ping():
    # --- Fix F-06: validate input against a strict allow-list and avoid
    # shell=True entirely; pass args as a list --------------------------
    host = request.args.get("host", "127.0.0.1")
    if not re.fullmatch(r"[a-zA-Z0-9.\-]{1,255}", host):
        return "Invalid host", 400
    try:
        count_flag = "-n" if platform.system().lower() == "windows" else "-c"
        output = subprocess.check_output(
            ["ping", count_flag, "1", host], shell=False, timeout=5
        )
    except subprocess.CalledProcessError:
        return "Host unreachable", 502
    if request.headers.get("Accept") == "application/json":
        return output
    return render_template(
        "welcome.html",
        name=session.get("username", "guest"),
        ping_host=host,
        ping_output=output.decode("utf-8", errors="replace"),
    )


@app.route("/file")
@login_required
def read_file():
    # --- Fix F-07: resolve path and confirm it stays within the allowed
    # directory before opening it (prevents path traversal) --------------
    filename = request.args.get("name", "readme.txt")
    requested_path = os.path.realpath(os.path.join(ALLOWED_FILES_DIR, filename))
    if not requested_path.startswith(os.path.realpath(ALLOWED_FILES_DIR) + os.sep):
        abort(400)
    if not os.path.isfile(requested_path):
        abort(404)
    with open(requested_path, "r") as f:
        content = f.read()
    if request.headers.get("Accept") == "application/json":
        return content
    return render_template(
        "welcome.html",
        name=session.get("username", "guest"),
        file_name=filename,
        file_content=content,
    )


@app.route("/load", methods=["POST"])
@login_required
def load_session_data():
    # --- Fix F-09: pickle removed entirely; use JSON for untrusted input ---
    data = request.get_json(silent=True)
    if data is None:
        return {"error": "expected JSON body"}, 400
    return {"loaded": data}


@app.route("/set-cookie")
def set_cookie():
    resp = make_response("cookie set")
    resp.set_cookie("session_token", "abc123", httponly=True, secure=True, samesite="Lax")
    return resp


@app.route("/admin")
@login_required
@admin_required
def admin():
    return render_template(
        "welcome.html",
        name=session.get("username", "admin"),
        admin_message="Welcome to the admin panel",
    )


if __name__ == "__main__":
    init_db()
    # --- Fix F-11 / F-12: debug mode off, bind to localhost only by default -
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode, host="127.0.0.1")

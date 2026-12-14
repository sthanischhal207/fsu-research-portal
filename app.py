import hmac
import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

DEV_MODE = os.environ.get("DEV_MODE") == "1"

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
if not DEV_MODE:
    app.config.update(
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
if not os.environ.get("SECRET_KEY"):
    if not DEV_MODE:
        raise RuntimeError(
            "SECRET_KEY environment variable must be set (see .env.example)"
        )
    app.secret_key = "dev-only-change-me"
else:
    app.secret_key = os.environ["SECRET_KEY"]
DATABASE = os.environ.get("DATABASE", "portal.db")


def _env_email_set(name):
    return {
        email.strip().lower()
        for email in os.environ.get(name, "").split(",")
        if email.strip()
    }


ADMIN_EMAILS = _env_email_set("ADMIN_EMAILS")
BLOCKED_EMAILS = _env_email_set("BLOCKED_EMAILS")

# ---------- Google login (Authlib) ----------
oauth = OAuth(app)
oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

# ---------- Database (SQLite, stdlib) ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE, timeout=10)
        g.db.execute("PRAGMA journal_mode=WAL;")
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute(
        """CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            name TEXT NOT NULL,
            roll_no TEXT NOT NULL,
            email TEXT NOT NULL,
            picture TEXT,
            created_at TEXT NOT NULL
        )"""
    )
    cols = [r[1] for r in db.execute("PRAGMA table_info(requests)").fetchall()]
    if "status" not in cols:
        db.execute("ALTER TABLE requests ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")
    db.commit()
    db.close()


init_db()


def seed_demo():
    """Preview mode only: add sample requests if the table is empty."""
    db = sqlite3.connect(DATABASE)
    if db.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0:
        lorem = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod "
                 "tempor incididunt ut labore et dolore magna aliqua. ") * 4
        for i in range(4):
            db.execute(
                "INSERT INTO requests (title, description, name, roll_no, email, picture, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("Simplified Data Processing on Large Clusters", lorem + "\n\n" + lorem,
                 "Nischhal Shrestha", "082bct044", "demo@example.com", None,
                 "2026-07-18T10:00:00"),
            )
        db.commit()
    db.close()


if DEV_MODE:
    seed_demo()


# ---------- Helpers ----------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            session["next"] = request.path
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def owns(row):
    user = session.get("user")
    return bool(user) and row is not None and user["email"].lower() == row["email"].lower()


def is_admin():
    user = session.get("user")
    return bool(user) and user.get("email", "").lower() in ADMIN_EMAILS


def is_blocked():
    user = session.get("user")
    return bool(user) and user.get("email", "").lower() in BLOCKED_EMAILS


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST" and "user" in session:
        session_token = session.get("csrf")
        form_token = request.form.get("csrf_token")

        if (
            not session_token
            or not form_token
            or not hmac.compare_digest(form_token, session_token)
        ):
            abort(400)


app.jinja_env.globals["csrf_token"] = csrf_token


@app.context_processor
def inject_user():
    return {
        "current_user": session.get("user"),
        "dev_mode": DEV_MODE,
        "is_admin": is_admin(),
    }


@app.template_filter("pretty_date")
def pretty_date(value):
    """'2026-07-18T10:00:00' -> '18th July, 2026'"""
    try:
        d = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    day = d.day
    suffix = "th" if 11 <= day % 100 <= 13 else {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")
    return f"{day}{suffix} {d.strftime('%B')}, {d.year}"


# ---------- Routes ----------
@app.route("/")
def index():
    rows = get_db().execute(
        "SELECT * FROM requests ORDER BY (status = 'closed'), created_at DESC"
    ).fetchall()
    return render_template("index.html", requests=rows)


@app.route("/request/<int:req_id>")
def detail(req_id):
    row = get_db().execute("SELECT * FROM requests WHERE id = ?", (req_id,)).fetchone()
    if row is None:
        abort(404)
    return render_template("detail.html", req=row, is_owner=owns(row))


@app.route("/post", methods=["GET", "POST"])
@login_required
def post_request():
    user = session["user"]
    if is_blocked():
        return render_template(
            "404.html", message="Your account is not allowed to post requests."
        ), 403
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        roll_no = request.form.get("roll_no", "").strip().lower()

        errors = []
        if not (5 <= len(title) <= 120):
            errors.append("Title must be 5-120 characters.")
        if len(description) < 20:
            errors.append("Description must be at least 20 characters.")
        if len(description) > 5000:
            errors.append("Description must be 5000 characters or fewer.")
        if not roll_no:
            errors.append("Roll number is required.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template(
                "post_request.html",
                form={"title": title, "description": description, "roll_no": roll_no},
            ), 400

        db = get_db()
        cur = db.execute(
            """INSERT INTO requests (title, description, name, roll_no, email, picture, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (title, description, user["name"], roll_no, user["email"],
             user.get("picture"), datetime.now().isoformat(timespec="seconds")),
        )
        db.commit()
        flash("Your request has been posted.", "success")
        return redirect(url_for("detail", req_id=cur.lastrowid))

    return render_template("post_request.html", form={})


@app.route("/my-requests")
@login_required
def my_requests():
    rows = get_db().execute(
        "SELECT * FROM requests WHERE lower(email) = ? ORDER BY created_at DESC",
        (session["user"]["email"].lower(),),
    ).fetchall()
    return render_template("my_requests.html", requests=rows)


def _owned_or_403(req_id):
    row = get_db().execute("SELECT * FROM requests WHERE id = ?", (req_id,)).fetchone()
    if row is None:
        abort(404)
    if not owns(row):
        abort(403)
    return row


@app.route("/request/<int:req_id>/toggle", methods=["POST"])
@login_required
def toggle_request(req_id):
    row = _owned_or_403(req_id)
    new_status = "open" if row["status"] == "closed" else "closed"
    db = get_db()
    db.execute("UPDATE requests SET status = ? WHERE id = ?", (new_status, req_id))
    db.commit()
    flash("Request marked as closed." if new_status == "closed" else "Request reopened.", "success")
    back = request.form.get("back") or ""
    if back.startswith("/") and not back.startswith("//"):
        return redirect(back)
    return redirect(url_for("detail", req_id=req_id))


@app.route("/request/<int:req_id>/delete", methods=["POST"])
@login_required
def delete_request(req_id):
    row = get_db().execute("SELECT * FROM requests WHERE id = ?", (req_id,)).fetchone()
    if row is None:
        abort(404)
    is_owner = owns(row)
    if not is_owner and not is_admin():
        abort(403)
    db = get_db()
    db.execute("DELETE FROM requests WHERE id = ?", (req_id,))
    db.commit()
    flash("Request deleted.", "success")
    if is_owner:
        return redirect(url_for("my_requests"))
    return redirect(url_for("index"))


# ---------- Auth ----------
@app.route("/login")
def login():
    if "user" in session:
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/dev-login")
def dev_login():
    """Fake login for UI preview. Only exists when DEV_MODE=1."""
    if not DEV_MODE:
        abort(404)
    session["user"] = {"name": "Demo User", "email": "demo@example.com", "picture": None}
    return redirect(session.pop("next", url_for("index")))


@app.route("/login/google")
def login_google():
    redirect_uri = url_for("auth_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/auth/callback")
def auth_callback():
    token = oauth.google.authorize_access_token()
    info = token.get("userinfo") or {}

    email = info.get("email", "").strip().lower()

    if not email or info.get("email_verified") is not True:
        abort(403)

    session["user"] = {
        "name": info.get("name", "").strip(),
        "email": email,
        "picture": info.get("picture"),
    }
    return redirect(session.pop("next", url_for("index")))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.pop("user", None)
    return redirect(url_for("index"))


@app.errorhandler(403)
def forbidden(_e):
    return render_template("404.html", message="You can't do that."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=DEV_MODE)

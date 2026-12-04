"""
CS456 Mini Group Project 2 - Part 1 (Blue Team)
Flask app with server-side session management, authentication, and
session-linked authorization (owner checks + admin role checks).

Security requirements are tagged in comments as [SR-x].
"""
import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, g, redirect, render_template, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
COOKIE_NAME = "sid"
HOST, PORT = "127.0.0.1", 8000               # port 8000


# --Database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY,
            username      TEXT UNIQUE NOT NULL,
            password      TEXT NOT NULL,
            role          TEXT NOT NULL CHECK (role IN ('user', 'admin'))
        );
        CREATE TABLE IF NOT EXISTS sessions (          -- server-side session store
            sid        TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS notes (             -- the protected resource
            id       INTEGER PRIMARY KEY,
            owner_id INTEGER NOT NULL REFERENCES users(id),
            content  TEXT NOT NULL
        );
        """
    )
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed = [("user1", "password1", "user"),
                ("user2", "password2", "user"),
                ("admin", "admin1", "admin")]
        for username, pw, role in seed:
            db.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, pw, role),
            )
        notes = [(1, "user1's private note"), (2, "user2's private note"), (3, "admin's note")]
        db.executemany("INSERT INTO notes (owner_id, content) VALUES (?, ?)", notes)
    db.commit()
    db.close()


# --Session validation middleware
@app.before_request
def load_session():
    """Validate the session cookie against the server-side store on EVERY request."""
    g.user = None
    sid = request.cookies.get(COOKIE_NAME)
    if not sid:
        return
    db = get_db()
    row = db.execute(
        "SELECT u.id, u.username, u.role "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.sid = ?",
        (sid,),
    ).fetchone()
    if row is None:                       # unknown, fixed, or post-logout id -> anonymous
        return
    # Identity and role come ONLY from the server-side record, never from the client.
    g.user = {"id": row["id"], "username": row["username"], "role": row["role"]}
    g.sid = sid


@app.after_request
def security_headers(resp):
    resp.headers["Cache-Control"] = "no-store"          # back button can't show data after logout
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):                                # [SR-4]
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            abort(401)
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def get_owned_note_or_403(note_id):                      # [SR-3]
    note = get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        abort(404)
    if note["owner_id"] != g.user["id"]:
        abort(403)
    return note


@app.errorhandler(401)
def unauthorized(_e):
    return render_template("error.html", code=401, msg="Please log in."), 401


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, msg="You are not allowed to do that."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, msg="Not found."), 404


# --Routes
@app.route("/")
def homepage():
    return render_template("index.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None or user["password"] != password:
        return render_template("index.html", error="Invalid username or password."), 401

    # [SR-1] Session fixation defense: discard any identifier the client already had...
    old_sid = request.cookies.get(COOKIE_NAME)
    if old_sid:
        db.execute("DELETE FROM sessions WHERE sid = ?", (old_sid,))
    # ...and issue a brand-new one from a CSPRNG (32 bytes = 256 bits of entropy).
    sid = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions (sid, user_id) VALUES (?, ?)", (sid, user["id"]))
    db.commit()

    resp = redirect("/admin_dashboard" if user["role"] == "admin" else "/user_dashboard")
    resp.set_cookie(COOKIE_NAME, sid, path="/")
    return resp


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE sid = ?", (g.sid,))   # [SR-2] destroy server-side record
    db.commit()
    resp = redirect("/")
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


# --Standard user: protected operations on OWN resources only
@app.route("/user_dashboard")
@login_required
def user_dashboard():
    notes = get_db().execute("SELECT * FROM notes WHERE owner_id = ? ORDER BY id",
                            (g.user["id"],)).fetchall()
    return render_template("user_dashboard.html", user=g.user, notes=notes)


@app.route("/notes", methods=["POST"])
@login_required
def create_note():
    content = request.form.get("content", "").strip()
    if content:
        db = get_db()
        db.execute("INSERT INTO notes (owner_id, content) VALUES (?, ?)", (g.user["id"], content))
        db.commit()
    return redirect("/user_dashboard")


@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):                                   # protected operation 1: view
    note = get_owned_note_or_403(note_id)
    return render_template("note.html", note=note)


@app.route("/notes/<int:note_id>/update", methods=["POST"])
@login_required
def update_note(note_id):                                 # protected operation 2: update
    get_owned_note_or_403(note_id)
    content = request.form.get("content", "").strip()
    db = get_db()
    db.execute("UPDATE notes SET content = ? WHERE id = ? AND owner_id = ?",
            (content, note_id, g.user["id"]))
    db.commit()
    return redirect(f"/notes/{note_id}")


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):                                 # protected operation 3: delete
    get_owned_note_or_403(note_id)
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, g.user["id"]))
    db.commit()
    return redirect("/user_dashboard")


# --Administrator: protected operations across all users
@app.route("/admin_dashboard")
@admin_required
def admin_dashboard():
    db = get_db()
    users = db.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    notes = db.execute("SELECT n.id, n.content, u.username FROM notes n "
                        "JOIN users u ON u.id = n.owner_id ORDER BY n.id").fetchall()
    return render_template("admin_dashboard.html", user=g.user, users=users, notes=notes)


@app.route("/admin/notes/<int:note_id>/delete", methods=["POST"])
@admin_required
def admin_delete_note(note_id):
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return redirect("/admin_dashboard")


init_db()

if __name__ == "__main__":
    print(f"Running at http://localhost:{PORT}")
    app.run(host=HOST, port=PORT, debug=False)   # debug=False: the Werkzeug debugger allows code execution

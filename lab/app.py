"""KedaiKita: a small demo shop used as a legal practice target for Selidik.

Two modes:
  vulnerable (default)  planted flaws, for scanning practice
  secure (--secure)     the same site with every flaw fixed

WARNING: the vulnerable mode is unsafe on purpose. It binds to 127.0.0.1 only.
Never put it on the internet.
"""
from __future__ import annotations

import argparse
import html
import os
import secrets
import sqlite3
import tempfile

from flask import (Flask, abort, g, redirect, render_template_string, request,
                   send_from_directory, session)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler, make_server

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "files")

PRODUCTS = [
    (1, "Kopi O Kampung 250g", 12.90, "Dark roasted local coffee, strong and smoky."),
    (2, "Sambal Bilis Jar", 9.50, "Spicy anchovy sambal, made in small batches."),
    (3, "Kuih Bahulu Box", 7.00, "Soft sponge cakes, a dozen in a box."),
    (4, "Teh Tarik Sachets", 14.20, "Twenty sachets of pulled tea mix."),
    (5, "Kerepek Pisang 500g", 8.80, "Crunchy banana chips, lightly salted."),
]

FAKE_ENV = """# KedaiKita demo config (fake values, planted for scanner practice)
APP_ENV=production
DB_PASSWORD=demo-not-a-real-password
SECRET_KEY=demo-not-a-real-secret
PAYMENT_API_KEY=demo-not-a-real-key
"""

FAKE_SQL = """-- KedaiKita demo backup (fake data)
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
INSERT INTO users VALUES (1, 'admin', 'admin123');
"""

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} | KedaiKita</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#faf7f2;color:#2b2520}
 header{background:#8a3b12;color:#fff;padding:14px 24px;display:flex;gap:20px;align-items:center}
 header a{color:#fff;text-decoration:none} header .brand{font-weight:700;font-size:20px}
 header form{margin-left:auto} main{max-width:860px;margin:24px auto;padding:0 20px}
 .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}
 .card{background:#fff;border:1px solid #e6dccf;border-radius:8px;padding:14px}
 .card a{color:#8a3b12;font-weight:600;text-decoration:none}
 input{padding:7px;border:1px solid #c9bba8;border-radius:5px}
 button{padding:7px 12px;border:0;border-radius:5px;background:#8a3b12;color:#fff;cursor:pointer}
 .mode{font-size:12px;padding:2px 8px;border-radius:10px;background:{{ '#1c7a3c' if secure else '#b3261e' }}}
 footer{max-width:860px;margin:30px auto;padding:0 20px;color:#857767;font-size:13px}
 footer a{color:#857767} label{display:block;margin:10px 0 4px}
</style></head><body>
<header>
 <a class="brand" href="/">KedaiKita</a>
 <span class="mode">{{ 'hardened' if secure else 'vulnerable lab' }}</span>
 <a href="/login">{{ 'Account' if user else 'Login' }}</a>
 <form action="/search" method="get"><input name="q" placeholder="Search products"> <button>Search</button></form>
</header>
<main>{{ body|safe }}</main>
<footer>
 <a href="/download?file=catalog.txt">Download catalogue</a> |
 <a href="/download?file=shipping.txt">Shipping info</a> |
 <a href="/go?next=/">Continue shopping</a>
 <p>Demo site for security practice. Nothing here is real.</p>
</footer>
</body></html>"""


class QuietHandler(WSGIRequestHandler):
    def log(self, *args, **kwargs):  # keep the console clean during scans
        pass


class HardenedHandler(QuietHandler):
    def version_string(self):  # no framework or version in the Server header
        return "KedaiKita"


def create_app(secure: bool = False) -> Flask:
    app = Flask(__name__)
    app.secret_key = secrets.token_hex(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = secure
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax" if secure else None
    app.config["SECURE_MODE"] = secure

    db_path = os.path.join(tempfile.mkdtemp(prefix="kedaikita-"), "shop.db")
    admin_password = secrets.token_urlsafe(12) if secure else "admin123"
    app.config["ADMIN_PASSWORD"] = admin_password
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, description TEXT)")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.executemany("INSERT INTO products VALUES (?,?,?,?)", PRODUCTS)
    stored = generate_password_hash(admin_password) if secure else admin_password
    con.execute("INSERT INTO users VALUES (1, 'admin', ?)", (stored,))
    con.commit()
    con.close()

    def db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        con = g.pop("db", None)
        if con is not None:
            con.close()

    def page(title: str, body: str, status: int = 200):
        out = render_template_string(PAGE, title=title, body=body, secure=secure,
                                     user=session.get("user"))
        return out, status

    def db_error(exc: Exception, sql: str):
        if secure:
            return page("Error", "<h2>Something went wrong</h2><p>Please try again.</p>", 500)
        # Flaw: raw database error and query shown to the visitor
        detail = html.escape(f"sqlite3.{type(exc).__name__}: {exc}\nQuery: {sql}")
        return page("Error", f"<h2>Database error</h2><pre>{detail}</pre>", 500)

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    @app.before_request
    def track_visit():
        session.setdefault("visitor", secrets.token_hex(4))

    @app.after_request
    def headers(resp):
        if secure:
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "same-origin"
        else:
            # Flaw: any website can read responses with the visitor's cookies
            origin = request.headers.get("Origin")
            if origin:
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.get("/")
    def home():
        cards = "".join(
            f'<div class="card"><a href="/product?id={pid}">{html.escape(name)}</a>'
            f"<p>RM {price:.2f}</p></div>" for pid, name, price, _ in PRODUCTS)
        return page("Home", f"<h1>Local favourites, delivered</h1><div class='grid'>{cards}</div>")

    @app.get("/product")
    def product():
        raw = request.args.get("id", "")
        if secure:
            if not raw.isdigit():
                return page("Bad request", "<h2>Invalid product id</h2>", 400)
            sql = "SELECT name, price, description FROM products WHERE id = ?"
            row = db().execute(sql, (int(raw),)).fetchone()
        else:
            # Flaw: user input placed straight into the SQL text
            sql = f"SELECT name, price, description FROM products WHERE id = {raw}"
            try:
                row = db().execute(sql).fetchone()
            except sqlite3.Error as exc:
                return db_error(exc, sql)
        if not row:
            return page("Not found", "<h2>Product not found</h2>", 404)
        name, price, desc = row
        return page(name, f"<h1>{html.escape(name)}</h1><p>RM {price:.2f}</p><p>{html.escape(desc)}</p>")

    @app.get("/search")
    def search():
        q = request.args.get("q", "")
        if secure:
            sql = "SELECT id, name FROM products WHERE name LIKE ?"
            rows = db().execute(sql, (f"%{q}%",)).fetchall()
            shown = html.escape(q)
        else:
            # Flaws: SQL built from input, and the search text echoed without escaping
            sql = f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
            try:
                rows = db().execute(sql).fetchall()
            except sqlite3.Error as exc:
                return db_error(exc, sql)
            shown = q
        items = "".join(f'<li><a href="/product?id={pid}">{html.escape(name)}</a></li>'
                        for pid, name in rows) or "<li>No products found</li>"
        return page("Search", f"<h1>Results for: {shown}</h1><ul>{items}</ul>")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        message = ""
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if secure:
                if not secrets.compare_digest(request.form.get("csrf", ""), csrf_token()):
                    abort(400)
                row = db().execute("SELECT username, password FROM users WHERE username = ?",
                                   (username,)).fetchone()
                ok = bool(row) and check_password_hash(row[1], password)
            else:
                # Flaw: SQL built from input, plain text passwords, no CSRF token
                sql = (f"SELECT username FROM users WHERE username = '{username}' "
                       f"AND password = '{password}'")
                try:
                    ok = db().execute(sql).fetchone() is not None
                except sqlite3.Error as exc:
                    return db_error(exc, sql)
            if ok:
                session["user"] = "admin"
                return redirect("/account")
            message = "<p style='color:#b3261e'>Wrong username or password.</p>"
        hidden = f'<input type="hidden" name="csrf" value="{csrf_token()}">' if secure else ""
        form = (f"<h1>Login</h1>{message}<form method='post' action='/login'>{hidden}"
                "<label>Username</label><input name='username'>"
                "<label>Password</label><input name='password' type='password'>"
                "<p><button>Sign in</button></p></form>")
        return page("Login", form, 401 if message else 200)

    @app.get("/account")
    def account():
        if not session.get("user"):
            return redirect("/login")
        return page("Account", "<h1>Welcome back, admin</h1><p>No orders yet.</p>"
                               "<p><a href='/logout'>Logout</a></p>")

    @app.get("/logout")
    def logout():
        session.pop("user", None)
        return redirect("/")

    @app.get("/go")
    def go():
        target = request.args.get("next", "/")
        if secure and (not target.startswith("/") or target.startswith("//") or "\\" in target):
            target = "/"
        # Flaw (vulnerable mode): redirects to any address the link gives
        return redirect(target)

    @app.get("/download")
    def download():
        name = request.args.get("file", "")
        if secure:
            return send_from_directory(FILES, name, mimetype="text/plain")
        # Flaw: the file name can climb out of the files folder with ../
        try:
            with open(os.path.join(FILES, name), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(), 200, {"Content-Type": "text/plain; charset=utf-8"}
        except OSError:
            abort(404)

    if not secure:
        # Flaws: files that should never be reachable from the web
        @app.get("/.env")
        def env_file():
            return FAKE_ENV, 200, {"Content-Type": "text/plain; charset=utf-8"}

        @app.get("/backup/")
        def backup_listing():
            return ("<html><head><title>Index of /backup/</title></head><body>"
                    "<h1>Index of /backup/</h1><ul><li><a href='db.sql'>db.sql</a></li></ul>"
                    "</body></html>")

        @app.get("/backup/db.sql")
        def backup_sql():
            return FAKE_SQL, 200, {"Content-Type": "text/plain; charset=utf-8"}

        @app.get("/robots.txt")
        def robots():
            return "User-agent: *\nDisallow: /backup/\n", 200, {"Content-Type": "text/plain"}

    return app


def make_lab_server(secure: bool = False, host: str = "127.0.0.1", port: int = 5000):
    app = create_app(secure)
    handler = HardenedHandler if secure else QuietHandler
    return make_server(host, port, app, threaded=True, request_handler=handler), app


def main() -> None:
    ap = argparse.ArgumentParser(description="KedaiKita practice target")
    ap.add_argument("--secure", action="store_true", help="run the hardened version")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    server, app = make_lab_server(args.secure, port=args.port)
    mode = "HARDENED" if args.secure else "VULNERABLE (practice only, localhost only)"
    print(f"KedaiKita [{mode}] on http://127.0.0.1:{args.port}")
    if args.secure:
        print(f"admin password for this run: {app.config['ADMIN_PASSWORD']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

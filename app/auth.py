"""Пайдаланушыларды аутентификациялау және рөлдік қатынауды басқару (RBAC)."""
import functools

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from . import db

bp = Blueprint("auth", __name__)

ROLE_NAMES = {"admin": "Әкімші", "engineer": "Инженер", "translator": "Аудармашы"}


@bp.before_app_request
def load_user():
    uid = session.get("user_id")
    g.user = db.query("SELECT * FROM users WHERE id=?", (uid,), one=True) if uid else None


@bp.app_context_processor
def inject_roles():
    return {"ROLE_NAMES": ROLE_NAMES}


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @functools.wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                flash("Бұл әрекетке рұқсатыңыз жоқ", "error")
                return redirect(url_for("views.dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.query("SELECT * FROM users WHERE username=?", (username,), one=True)
        if user is None or not check_password_hash(user["password_hash"], password):
            db.audit(username or "?", "auth.fail", f"IP {request.remote_addr}")
            flash("Логин немесе құпиясөз қате", "error")
        else:
            session.clear()
            session["user_id"] = user["id"]
            db.audit(user["username"], "auth.login", f"IP {request.remote_addr}")
            nxt = request.args.get("next")
            return redirect(nxt if nxt and nxt.startswith("/") and not nxt.startswith("//")
                            else url_for("views.dashboard"))
    return render_template("login.html")


@bp.route("/logout")
def logout():
    if g.user:
        db.audit(g.user["username"], "auth.logout")
    session.clear()
    return redirect(url_for("auth.login"))

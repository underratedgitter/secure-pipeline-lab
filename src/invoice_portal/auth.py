import secrets
from dataclasses import dataclass

from flask import Blueprint, g, redirect, render_template, request, session, url_for
from flask.typing import ResponseReturnValue
from werkzeug.security import check_password_hash, generate_password_hash

from invoice_portal.db import get_db

bp = Blueprint("auth", __name__)

# Checked for unknown emails so that response time does not reveal which accounts exist.
UNKNOWN_USER_HASH = generate_password_hash(secrets.token_hex(32))


@dataclass(frozen=True)
class User:
    id: int
    customer_id: int
    name: str
    customer_name: str


def current_user() -> User:
    user: User = g.user
    return user


def require_login() -> ResponseReturnValue | None:
    row = (
        get_db()
        .execute(
            "SELECT users.id, customer_id, users.name, customers.name AS customer_name"
            " FROM users JOIN customers ON customers.id = customer_id WHERE users.id = ?",
            (session.get("user_id"),),
        )
        .fetchone()
    )
    if row is None:
        return redirect(url_for("auth.login"))
    g.user = User(**row)
    return None


@bp.get("/login")
def login() -> ResponseReturnValue:
    return render_template("login.html")


@bp.post("/login")
def submit_login() -> ResponseReturnValue:
    email = request.form.get("email", "").strip().lower()
    row = (
        get_db().execute("SELECT id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
    )
    password_hash = UNKNOWN_USER_HASH if row is None else row["password_hash"]
    valid = check_password_hash(password_hash, request.form.get("password", ""))
    if row is None or not valid:
        return render_template("login.html", error="Email or password is incorrect."), 401
    session.clear()
    session["user_id"] = row["id"]
    return redirect(url_for("invoices.search"))


@bp.post("/logout")
def logout() -> ResponseReturnValue:
    session.clear()
    return redirect(url_for("auth.login"))

import secrets
from collections.abc import Mapping
from pathlib import Path

from flask import Flask, Response, redirect, url_for
from flask.typing import ResponseReturnValue
from flask_wtf import CSRFProtect

from invoice_portal import auth, db, invoices, payments

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "object-src 'none'"
    ),
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

csrf = CSRFProtect()


def create_app(config: Mapping[str, object] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        DATABASE=str(Path(app.instance_path) / "portal.db"),
        DEMO_PASSWORD=None,
        MAX_CONTENT_LENGTH=64 * 1024,
        PAYMENT_SIGNING_KEY=None,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=True,
    )
    app.config.from_prefixed_env("INVOICE_PORTAL")
    app.config.update(config or {})
    if not app.config["SECRET_KEY"]:
        app.config["SECRET_KEY"] = secrets.token_hex(32)

    csrf.init_app(app)
    db.init_app(app)
    payments.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(invoices.bp)
    app.add_template_filter(format_money, "money")
    app.after_request(set_security_headers)

    @app.get("/")
    def home() -> ResponseReturnValue:
        return redirect(url_for("invoices.search"))

    @app.get("/healthz")
    def healthz() -> ResponseReturnValue:
        db.get_db().execute("SELECT 1")
        return {"status": "ok"}

    return app


def format_money(cents: int) -> str:
    return f"£{cents / 100:,.2f}"


def set_security_headers(response: Response) -> Response:
    response.headers.update(SECURITY_HEADERS)
    return response

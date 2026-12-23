import sqlite3

from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue

from invoice_portal.auth import current_user, require_login
from invoice_portal.db import get_db
from invoice_portal.payments import payment_link

MAX_NOTE_LENGTH = 2000

bp = Blueprint("invoices", __name__, url_prefix="/invoices")
bp.before_request(require_login)


def find_invoice(invoice_id: int) -> sqlite3.Row:
    row: sqlite3.Row | None = (
        get_db()
        .execute(
            "SELECT * FROM invoices WHERE id = ? AND customer_id = ?",
            (invoice_id, current_user().customer_id),
        )
        .fetchone()
    )
    if row is None:
        abort(404)
    return row


@bp.get("")
def search() -> ResponseReturnValue:
    q = request.args.get("q", "")
    rows = (
        get_db()
        .execute(
            "SELECT * FROM invoices WHERE customer_id = ? AND description LIKE ?"
            " ORDER BY due_on DESC",
            (current_user().customer_id, f"%{q}%"),
        )
        .fetchall()
    )
    return render_template("invoices.html", invoices=rows, q=q, user=current_user())


@bp.get("/<int:invoice_id>")
def detail(invoice_id: int) -> ResponseReturnValue:
    invoice = find_invoice(invoice_id)
    notes = (
        get_db()
        .execute(
            "SELECT body, created_at, users.name AS author FROM notes"
            " JOIN users ON users.id = author_id WHERE invoice_id = ? ORDER BY notes.id",
            (invoice_id,),
        )
        .fetchall()
    )
    return render_template(
        "invoice.html",
        invoice=invoice,
        notes=notes,
        max_note_length=MAX_NOTE_LENGTH,
        payment_url=payment_link(invoice["number"], invoice["amount_cents"]),
        user=current_user(),
    )


@bp.post("/<int:invoice_id>/notes")
def add_note(invoice_id: int) -> ResponseReturnValue:
    find_invoice(invoice_id)
    body = request.form.get("body", "").strip()
    if not 0 < len(body) <= MAX_NOTE_LENGTH:
        abort(400, f"A note needs between 1 and {MAX_NOTE_LENGTH} characters.")
    with get_db() as connection:
        connection.execute(
            "INSERT INTO notes (invoice_id, author_id, body) VALUES (?, ?, ?)",
            (invoice_id, current_user().id, body),
        )
    return redirect(url_for("invoices.detail", invoice_id=invoice_id))

import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from flask import Flask, current_app, g
from werkzeug.security import generate_password_hash

CUSTOMERS = [(1, "Harbour Coffee Roasters"), (2, "Pinewood Studio")]
USERS = [
    (1, 1, "amira@harbour.example", "Amira Haddad"),
    (2, 1, "jonas@harbour.example", "Jonas Weber"),
    (3, 2, "lena@pinewood.example", "Lena Okafor"),
]
INVOICES = [
    (1, 1, "LL-1001", "Espresso machine lease, October", 124000, "2026-11-14", "paid"),
    (2, 1, "LL-1002", "Espresso machine lease, November", 124000, "2026-12-14", "due"),
    (3, 1, "LL-1003", "Grinder service visit", 18550, "2026-12-21", "due"),
    (4, 2, "LL-2001", "Studio lighting hire", 86000, "2026-11-30", "paid"),
    (5, 2, "LL-2002", "Set construction deposit", 420000, "2027-01-08", "due"),
]
NOTES = [(1, 2, 1, "Please add PO 7741 to the next invoice.", "2026-11-18 09:12:00")]


def connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    connection: sqlite3.Connection = g.db
    return connection


def close_db(_error: BaseException | None) -> None:
    connection: sqlite3.Connection | None = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    path = Path(app.config["DATABASE"])
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with app.open_resource("schema.sql", "r") as schema, closing(connect(str(path))) as connection:
        connection.executescript(schema.read())
        seed(connection, app.config["DEMO_PASSWORD"])


def seed(connection: sqlite3.Connection, demo_password: object) -> None:
    """Load the demo data. Without a demo password, nobody can sign in."""
    password = secrets.token_hex(32) if demo_password is None else str(demo_password)
    password_hash = generate_password_hash(password)
    users = [(*user, password_hash) for user in USERS]
    with connection:
        connection.executemany("INSERT INTO customers VALUES (?, ?)", CUSTOMERS)
        connection.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", users)
        connection.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?, ?)", INVOICES)
        connection.executemany("INSERT INTO notes VALUES (?, ?, ?, ?, ?)", NOTES)

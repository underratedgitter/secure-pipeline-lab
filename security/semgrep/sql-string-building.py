import sqlite3

COLUMNS = "id, number"


def concatenated(db: sqlite3.Connection, q: str) -> None:
    sql = "SELECT * FROM invoices WHERE customer_id = ? AND number LIKE '%" + q + "%'"
    # ruleid: sql-string-building
    db.execute(sql, (1,))


def f_string(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute(f"SELECT * FROM invoices WHERE number = '{q}'")


def percent_format(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.cursor().execute("SELECT * FROM invoices WHERE number = '%s'" % q)  # noqa: UP031


def format_call(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.executescript("DELETE FROM notes WHERE body = '{}'".format(q))  # noqa: UP032


def appended(db: sqlite3.Connection, q: str) -> None:
    sql = "SELECT * FROM invoices WHERE number = "
    sql += q
    # ruleid: sql-string-building
    db.execute(sql)


def bound_parameter(db: sqlite3.Connection, q: str) -> None:
    # ok: sql-string-building
    db.execute("SELECT * FROM invoices WHERE number LIKE '%' || ? || '%'", (q,))


def built_value(db: sqlite3.Connection, q: str) -> None:
    sql = "SELECT * FROM invoices WHERE number LIKE ?"
    # ok: sql-string-building
    db.execute(sql, ("%" + q + "%",))
    # ok: sql-string-building
    db.execute(sql, (f"%{q}%",))


def constant_parts(db: sqlite3.Connection, newest_first: bool) -> None:
    sql = "SELECT " + COLUMNS + " FROM invoices"
    if newest_first:
        sql += " ORDER BY due_on DESC"
    # ok: sql-string-building
    db.execute(sql)

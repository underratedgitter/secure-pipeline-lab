import sqlite3
from collections.abc import Callable
from sqlite3 import Connection as Db
from string import Template

from invoice_portal.queries import NEWEST_FIRST, SELECT_INVOICES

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


def unknown_template(db: sqlite3.Connection, sql: str, q: str) -> None:
    # ruleid: sql-string-building
    db.execute(sql + q)
    # ruleid: sql-string-building
    db.execute(sql % q)
    # ruleid: sql-string-building
    db.execute(sql.format(q))
    # ruleid: sql-string-building
    db.execute(sql.format(number=q))
    # ruleid: sql-string-building
    db.execute(str.format(sql, q))


def imported_template(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute(SELECT_INVOICES + q)
    # ruleid: sql-string-building
    db.execute(SELECT_INVOICES + NEWEST_FIRST + q)


def percent_tuple(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute("SELECT %s FROM invoices WHERE number = '%s'" % ("id", q))  # noqa: UP031


def f_string_with_constant(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute(f"SELECT {COLUMNS} FROM invoices WHERE number = '{q}'")


def f_string_conversion_and_format(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute(f"SELECT * FROM invoices WHERE number = '{q!s}'")
    # ruleid: sql-string-building
    db.execute(f"SELECT * FROM invoices WHERE number = '{q:>12}'")
    # ruleid: sql-string-building
    db.execute(f"SELECT * FROM invoices WHERE number = '{q!s:>12}'")
    # ruleid: sql-string-building
    db.execute(f"SELECT {COLUMNS:>12} FROM invoices WHERE number = '{q:>12}'")


def other_string_methods(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute("SELECT * FROM invoices WHERE number = '{q}'".format_map({"q": q}))
    # ruleid: sql-string-building
    db.execute("SELECT * FROM invoices WHERE number = 'Q'".replace("Q", q))
    # ruleid: sql-string-building
    db.execute(Template("SELECT * FROM invoices WHERE number = '$q'").substitute(q=q))
    # ruleid: sql-string-building
    db.execute(Template("SELECT * FROM invoices WHERE number = '$q'").safe_substitute({"q": q}))


def joined(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    db.execute("".join(["SELECT * FROM invoices WHERE number = ", q]))
    # ruleid: sql-string-building
    db.execute(" ".join(("SELECT * FROM invoices WHERE number =", q)))
    parts = ["SELECT * FROM invoices WHERE number =", q]
    # ruleid: sql-string-building
    db.execute(" ".join(parts))


def joined_tuple_variable(db: sqlite3.Connection, q: str) -> None:
    parts = ("SELECT * FROM invoices WHERE number =", q)
    # ruleid: sql-string-building
    db.execute(" ".join(parts))
    more_parts: tuple[str, ...] = "SELECT * FROM invoices WHERE number =", q, "LIMIT 1"
    # ruleid: sql-string-building
    db.execute(" ".join(more_parts))


def joined_after_append(db: sqlite3.Connection, q: str) -> None:
    parts = ["SELECT * FROM invoices WHERE number ="]
    parts.append(q)
    # ruleid: sql-string-building
    db.execute(" ".join(parts))


def joined_after_extend(db: sqlite3.Connection, q: str) -> None:
    parts = ["SELECT * FROM invoices"]
    parts.extend(["WHERE number =", q])
    # ruleid: sql-string-building
    db.execute(" ".join(parts))


def joined_after_insert(db: sqlite3.Connection, q: str) -> None:
    parts = ["FROM invoices"]
    parts.insert(0, q)
    # ruleid: sql-string-building
    db.execute(" ".join(parts))


def method_in_variable(db: sqlite3.Connection, numbers: list[str]) -> None:
    run = db.cursor().execute
    for number in numbers:
        # ruleid: sql-string-building
        run("SELECT * FROM invoices WHERE number = " + number)


def method_on_class(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    sqlite3.Connection.execute(db, "SELECT * FROM invoices WHERE number = " + q)
    # ruleid: sql-string-building
    Db.executescript(db, "DELETE FROM notes WHERE body = " + q)


def method_by_name(db: sqlite3.Connection, q: str) -> None:
    # ruleid: sql-string-building
    getattr(db, "execute")("SELECT * FROM invoices WHERE number = " + q)  # noqa: B009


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


def constants_in_every_form(db: sqlite3.Connection) -> None:
    # ok: sql-string-building
    db.execute(f"SELECT {COLUMNS} FROM invoices")
    # ok: sql-string-building
    db.execute("SELECT {} FROM invoices".format(COLUMNS))  # noqa: UP032
    # ok: sql-string-building
    db.execute("SELECT %s FROM invoices" % COLUMNS)  # noqa: UP031
    # ok: sql-string-building
    db.execute(" ".join(["SELECT", COLUMNS, "FROM invoices"]))
    # ok: sql-string-building
    db.execute(Template("SELECT $columns FROM invoices").substitute(columns=COLUMNS))
    # ok: sql-string-building
    db.execute(SELECT_INVOICES + NEWEST_FIRST)


def constant_conversion_format_and_tuple(db: sqlite3.Connection) -> None:
    # ok: sql-string-building
    db.execute(f"SELECT {COLUMNS!s} FROM invoices")
    # ok: sql-string-building
    db.execute(f"SELECT {COLUMNS:>12} FROM invoices")
    parts = ("SELECT", COLUMNS, "FROM invoices")
    # ok: sql-string-building
    db.execute(" ".join(parts))


def number_in_query(db: sqlite3.Connection, q: str) -> None:
    # ok: sql-string-building
    db.execute("SELECT * FROM invoices LIMIT 1".replace("1", str(2)))
    # ok: sql-string-building
    db.execute("SELECT * FROM invoices LIMIT {}".format(10))  # noqa: UP032
    # ruleid: sql-string-building
    db.execute("SELECT * FROM invoices LIMIT {} OFFSET {}".format(10, q))  # noqa: UP032
    # ruleid: sql-string-building
    db.execute("SELECT * FROM invoices LIMIT 1".replace("1", str(q)))


def constant_clauses(db: sqlite3.Connection, q: str) -> None:
    clauses = ["SELECT * FROM invoices"]
    values = []
    if q:
        clauses.append("WHERE number = ?")
        values.append(q)
    clauses.extend(["ORDER BY due_on", "LIMIT 10"])
    # ok: sql-string-building
    db.execute(" ".join(clauses), values)


def counted_values(db: sqlite3.Connection, numbers: list[str]) -> None:
    seen = []
    for number in numbers:
        seen.append(number)
    # ok: sql-string-building
    db.execute(" ".join("?" * len(seen)), seen)


def chosen_query(db: sqlite3.Connection, queries: list[str], page: int) -> None:
    # ok: sql-string-building
    db.execute(queries[page + 1])


def constant_replacement(db: sqlite3.Connection, schema: str) -> None:
    # ok: sql-string-building
    db.executescript(schema.replace("notes", "comments"))


def other_methods(db: sqlite3.Connection, log: Callable[[str], None], q: str) -> None:
    run = log
    # ok: sql-string-building
    run("searching for " + q)
    # ok: sql-string-building
    getattr(db, "backup")("copy of " + q)  # noqa: B009


def built_in_another_function(q: str) -> str:
    return "SELECT * FROM invoices WHERE number = " + q


def known_gaps(db: sqlite3.Connection, sql: str, parts: list[str], q: str) -> None:
    # todoruleid: sql-string-building
    db.execute(built_in_another_function(q))
    # todoruleid: sql-string-building
    db.execute(sql)
    # todoruleid: sql-string-building
    db.execute(" ".join(parts))


def known_false_positives(db: sqlite3.Connection, ids: list[int]) -> None:
    marks = ", ".join("?" * len(ids))
    # todook: sql-string-building
    db.execute(f"SELECT * FROM invoices WHERE id IN ({marks})", ids)
    # todook: sql-string-building
    db.execute(f"SELECT * FROM invoices LIMIT {10}")

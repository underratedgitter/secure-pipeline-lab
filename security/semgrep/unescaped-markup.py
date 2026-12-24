from functools import partial

import markupsafe as ms
from flask import Flask
from jinja2.filters import do_mark_safe
from markupsafe import Markup, escape
from markupsafe import Markup as Html


def variable(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(body)


def f_string(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(f"<p>{body}</p>")


def import_aliases(body: str) -> list[Markup]:
    # ruleid: unescaped-markup
    first = Html(body)
    # ruleid: unescaped-markup
    second = ms.Markup(body)
    return [first, second]


def keyword(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(object=body)


def keyword_after_another(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(errors="strict", object=body)


def unpacked(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(*[body])


def changed_constant(body: str) -> Markup:
    html = "<p>"
    html += body
    # ruleid: unescaped-markup
    return Markup(html)


def class_in_variable(body: str) -> list[Markup]:
    mark = Markup
    # ruleid: unescaped-markup
    first = mark(body)
    # ruleid: unescaped-markup
    second = mark(object=body)
    return [first, second]


def mapped(bodies: list[str]) -> list[Markup]:
    # ruleid: unescaped-markup
    return list(map(Markup, bodies))


def mapped_literals(body: str, bodies: list[str]) -> list[Markup]:
    # ruleid: unescaped-markup
    first = list(map(Markup, ["<p>", body]))
    # ruleid: unescaped-markup
    second = list(map(Markup, ("<p>", body)))
    # ruleid: unescaped-markup
    third = list(map(Markup, ["<p>", *bodies]))
    # ruleid: unescaped-markup
    fourth = list(map(Markup, [f"<p>{body}</p>"]))
    # ruleid: unescaped-markup
    fifth = list(map(Markup, [item for item in bodies]))  # noqa: C416
    # ruleid: unescaped-markup
    return [*first, *second, *third, *fourth, *fifth, *map(Markup, (b for b in bodies))]


def jinja_safe_filter(body: str) -> list[Markup]:
    # ruleid: unescaped-markup
    first = do_mark_safe(body)
    # ruleid: unescaped-markup
    second = do_mark_safe(value=body)
    return [first, second]


def registered_as_filter(app: Flask) -> None:
    # ruleid: unescaped-markup
    app.add_template_filter(Markup, "html")
    # ruleid: unescaped-markup
    app.jinja_env.filters["html"] = Markup


def constant() -> Markup:
    # ok: unescaped-markup
    return Markup("<hr>")


def escaped_format(body: str) -> Markup:
    # ok: unescaped-markup
    return Markup("<p>{}</p>").format(body)


def escaped(body: str) -> Markup:
    # ok: unescaped-markup
    return Markup(escape(body))


def constants_in_every_form() -> list[Markup]:
    html = "<hr>"
    mark = Markup
    # ok: unescaped-markup
    return [Markup(), Markup(html), Markup(object="<hr>"), mark("<hr>"), do_mark_safe("<hr>")]


def constants_by_keyword_and_mapped(body: str) -> list[Markup]:
    # ok: unescaped-markup
    first = [do_mark_safe(value="<hr>"), do_mark_safe(value=escape(body))]
    # ok: unescaped-markup
    second = list(map(Markup, ["<p>", "</p>"]))
    # ok: unescaped-markup
    return [*first, *second, *map(Markup, ("<p>", "</p>"))]


def escaped_in_every_form(body: str, bodies: list[str]) -> list[Markup]:
    # ok: unescaped-markup
    first = [Markup(object=escape(body)), do_mark_safe(escape(body)), Markup.escape(body)]
    # ok: unescaped-markup
    return [*first, Markup("<p>") + body, Markup("<p>%s") % body, Markup("<br>").join(bodies)]


def type_check(body: object) -> bool:
    # ok: unescaped-markup
    return isinstance(body, Markup)


class Trusted(Markup):
    pass


def known_gaps(body: str) -> list[Markup]:
    # todoruleid: unescaped-markup
    first = Trusted(body)
    # todoruleid: unescaped-markup
    second = partial(Markup)(body)
    return [first, second]

from markupsafe import Markup, escape


def variable(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(body)


def f_string(body: str) -> Markup:
    # ruleid: unescaped-markup
    return Markup(f"<p>{body}</p>")


def constant() -> Markup:
    # ok: unescaped-markup
    return Markup("<hr>")


def escaped_format(body: str) -> Markup:
    # ok: unescaped-markup
    return Markup("<p>{}</p>").format(body)


def escaped(body: str) -> Markup:
    # ok: unescaped-markup
    return Markup(escape(body))

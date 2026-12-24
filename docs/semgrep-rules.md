# What my Semgrep rules cannot see

I wrote three rules in [security/semgrep](../security/semgrep). **A clean scan means that none of the patterns below were found, not that the code is safe.**

Each rule has a sample file next to it with the same name. Before the `sast` scan reads the code, [check_semgrep_rules.py](../security/check_semgrep_rules.py) runs Semgrep's rule tests and fails the build unless all three rules were tested on their own sample and matched it. It refuses a `paths` limit in the two Python rules, because Semgrep's rule tests ignore it: the rule would pass and then skip the code. It then scans templates it generates, within a time limit: very long tags, tags that never close, and an `.xhtml` file. In the samples:

- `ruleid` marks a line the rule must report.
- `ok` marks a line it must not report.
- `todoruleid` marks a known miss, and `todook` a known false alarm. Semgrep does not fail on either.

The samples are vulnerable on purpose. Nothing in this repository imports, runs or deploys them, but no check stops someone from importing one later. The code scan leaves out those three files by name, so it still reads any other file put in `security/semgrep`.

## sql-string-building

Reports SQL built from a non-constant string and passed to `execute`, `executemany` or `executescript`. It covers `+`, `+=`, `%`, f-strings (also with a conversion or format, such as `{q!s:>12}`), `format`, `format_map`, `replace`, `join` and `string.Template`. It also follows a method saved in a variable, called on the `sqlite3` class or fetched with `getattr`.

It cannot see:

- SQL built in another function, or received as a parameter and run as it is. The free version of Semgrep follows data inside one function only.
- `" ".join(parts)` when the unsafe part was not added to `parts` in the same function.
- Other ways to build a string, such as `re.sub` or `"".join(str(i) for i in ids)`.
- Other ways to run SQL, such as `functools.partial(db.execute)` or a library whose method has a different name.
- `query=` style keyword arguments. `sqlite3` refuses them, but some other database libraries accept them.
- Two upper-case names joined with `+`. The rule takes them to be imported constants.

It can report safe code:

- A list of `?` placeholders put into the query with an f-string or `+` looks the same as a value.
- A number written inside an f-string, such as `f"LIMIT {10}"`. In `format`, `replace` and `join`, only unsigned digits such as `10`, or `str(10)` written without spaces, are not reported. `-1`, `1.5` and `str( 10 )` are.

## unescaped-markup

Reports a non-constant value passed to `Markup`, by position or as `object=`. It covers import aliases, `Markup` saved in a variable, `map(Markup, ...)`, Jinja's `do_mark_safe` (also as `value=`), and `Markup` registered as a template filter.

It cannot see:

- Subclasses of `Markup`, or `functools.partial(Markup)`.
- Classes with their own `__html__` method, which Jinja also trusts.
- `Markup` passed to any other function, or kept in a list or dictionary and called from there.

It can report safe code: `map(Markup, parts)` is reported even when `parts` is a variable holding only constant strings. A list or tuple written inside the call is not reported if it holds only simple string literals: single or double quotes, no prefix such as `r`, no backslash and no comment in the list.

## unescaped-template-output

Reports the `safe` filter, `map("safe")` and any `autoescape` block whose value is not simply `true`. It skips comments, `raw` blocks and text inside quotes, as Jinja does.

It cannot see:

- Values that Python already marked as safe, or a custom filter that marks them.
- A filter whose name is in a variable, split up or written with escapes, such as `map(name)`, `map("sa" "fe")` or `map("sa\x66e")`.
- Some files that Jinja refuses to load, such as one with thousands of tags that never close. Semgrep can then drop every finding in the file without an error. Jinja cannot render such a file, so nothing in it reaches a browser.
- Escaping turned off in Python, such as `app.jinja_env.autoescape = False`.
- Templates written inside Python strings, or Jinja's optional line statements and custom delimiters.
- Templates with other file extensions. Flask does not escape those by default, and that includes `.jinja`, `.jinja2` and `.j2`. The rule reads these three, but it does not warn that escaping is off.
- Values placed where HTML escaping does not help, such as inside a `<script>` or an unquoted attribute.

It can report safe code: a filter name that starts with a separate `"safe"`, such as `map("safe" ~ "_label.more")`. It is not reported if the name ends with one more quoted string of only letters, digits and underscores, such as `map("safe" ~ "_label")`.

## All three

- A `nosemgrep` comment hides a finding, and the gate never learns about it. Reviewers should treat a new one like a new [exception](policy.md#exceptions).
- Semgrep skips files over 1 MB, and by default everything under `tests/`.

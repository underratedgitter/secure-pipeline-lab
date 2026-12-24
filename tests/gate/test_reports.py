import json
from pathlib import Path

import gate
import pytest

from tests.gate.workspace import CLEAN_REPORTS, FIXTURES, Workspace

ALL_SEVERITIES = '["critical", "high", "medium", "low", "info"]'
CANARY = "canary canary canary"
TEMPLATE = "src/invoice_portal/templates/invoices.html"
APP_CODE = "src/invoice_portal/db.py"


@pytest.mark.parametrize(
    ("report", "old", "new", "expected"),
    [
        ("gitleaks.json", "", "", "critical | gitleaks"),
        ("semgrep.json", '"ERROR"', '"CRITICAL"', "critical | semgrep"),
        ("semgrep.json", "", "", "high | semgrep"),
        ("semgrep.json", '"ERROR"', '"HIGH"', "high | semgrep"),
        ("semgrep.json", '"ERROR"', '"WARNING"', "medium | semgrep"),
        ("semgrep.json", '"ERROR"', '"MEDIUM"', "medium | semgrep"),
        ("semgrep.json", '"ERROR"', '"INFO"', "low | semgrep"),
        ("semgrep.json", '"ERROR"', '"LOW"', "low | semgrep"),
        ("trivy-deps.json", '"HIGH"', '"CRITICAL"', "critical | trivy"),
        ("trivy-deps.json", "", "", "high | trivy"),
        ("trivy-deps.json", '"HIGH"', '"MEDIUM"', "medium | trivy"),
        ("trivy-deps.json", '"HIGH"', '"LOW"', "low | trivy"),
        ("trivy-deps.json", '"HIGH"', '"UNKNOWN"', "medium | trivy"),
        ("zap.json", '"riskcode": "2"', '"riskcode": "3"', "high | zap"),
        ("zap.json", "", "", "medium | zap"),
        ("zap.json", '"riskcode": "2"', '"riskcode": "1"', "low | zap"),
        ("zap.json", '"riskcode": "2"', '"riskcode": "0"', "info | zap"),
    ],
)
def test_severity_mapping(
    workspace: Workspace, report: str, old: str, new: str, expected: str
) -> None:
    workspace.write_policy(block="[]", warn=ALL_SEVERITIES)
    workspace.use_fixture(report, old, new)
    assert workspace.run() == 0
    assert f"| warn | {expected} |" in workspace.output()


@pytest.mark.parametrize(
    ("report", "row"),
    [
        (
            "gitleaks.json",
            "| `generic-api-key` | `src/invoice_portal/payments.py:9` | `commit 4f1c2ab9` |",
        ),
        (
            "semgrep.json",
            "| `security.semgrep.sql-concat` | `src/invoice_portal/db.py:42` |  |",
        ),
        (
            "trivy-deps.json",
            "| `CVE-2023-30861` | `uv.lock` | `flask 2.2.2, fixed in 2.3.2, 2.2.5` |",
        ),
        (
            "trivy-image.json",
            "| `CVE-2011-3374` | `ledgerline:scan (debian 12.15)` "
            "| `apt 2.6.2, no fix available` |",
        ),
        (
            "trivy-image.json",
            "| `CVE-2023-30861` "
            "| `app/.venv/lib/python3.13/site-packages/flask-2.2.2.dist-info/METADATA` |",
        ),
        ("trivy-image.json", "| `private-key` | `/app/settings.ini:3` |"),
        ("zap.json", "| `10038-1` | `/login` |"),
    ],
)
def test_summary_locates_findings(workspace: Workspace, report: str, row: str) -> None:
    workspace.use_fixture(report)
    workspace.run()
    assert row in workspace.output()


def test_zap_alert_is_listed_once_per_url_path(workspace: Workspace) -> None:
    workspace.use_fixture("zap.json")
    workspace.run()
    assert "| zap.json | 0 | 0 | 2 | 0 | 0 |" in workspace.output()


def test_passing_findings_are_counted_but_not_listed(workspace: Workspace) -> None:
    workspace.use_fixture("semgrep.json", '"ERROR"', '"INFO"')
    assert workspace.run() == 0
    assert "| semgrep.json | 0 | 0 | 0 | 1 | 0 |" in workspace.output()
    assert "sql-concat" not in workspace.output()


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("report", CLEAN_REPORTS)
def test_missing_report_fails_in_both_modes(workspace: Workspace, mode: str, report: str) -> None:
    workspace.write_policy(mode=mode)
    (workspace.reports / report).unlink()
    assert workspace.run() == 2
    assert f"{report}: report is missing" in workspace.output()


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("content", ["", '[{"RuleID": ', "null", '"text"', "[1]"])
@pytest.mark.parametrize("report", CLEAN_REPORTS)
def test_malformed_report_fails_in_both_modes(
    workspace: Workspace, mode: str, content: str, report: str
) -> None:
    workspace.write_policy(mode=mode)
    workspace.write_report(report, content)
    assert workspace.run() == 2
    assert f"- {report}: " in workspace.output()


@pytest.mark.parametrize(
    ("report", "old", "new"),
    [
        ("gitleaks.json", '"RuleID"', '"Rule"'),
        ("gitleaks.json", '"StartLine": 9', '"StartLine": "9"'),
        ("semgrep.json", '"results"', '"findings"'),
        ("semgrep.json", '"ERROR"', '"SEVERE"'),
        ("trivy-deps.json", '"Severity"', '"Level"'),
        ("trivy-deps.json", '"HIGH"', '"high"'),
        ("trivy-image.json", '"PkgName"', '"Package"'),
        ("zap.json", '"alerts"', '"alert_list"'),
        ("zap.json", '"riskcode": "2"', '"riskcode": 2'),
        ("zap.json", '"riskcode": "2"', '"riskcode": "9"'),
    ],
)
def test_unexpected_schema_fails(workspace: Workspace, report: str, old: str, new: str) -> None:
    workspace.write_policy(mode="report")
    workspace.use_fixture(report, old, new)
    assert workspace.run() == 2


@pytest.mark.parametrize(
    ("report", "content"),
    [
        ("semgrep.json", '{"results": [], "errors": [], "paths": {"scanned": []}}'),
        ("trivy-deps.json", '{"SchemaVersion": 2, "ArtifactType": "filesystem"}'),
        ("zap.json", '{"@programName": "ZAP", "site": []}'),
    ],
)
def test_scan_that_covered_nothing_fails(workspace: Workspace, report: str, content: str) -> None:
    workspace.write_report(report, content)
    assert workspace.run() == 2


# One warning exactly as Semgrep 1.190.0 wrote it when it scanned this repository.
PARTIAL_REPORT = json.loads((FIXTURES / "semgrep-partial.json").read_text(encoding="utf-8"))
PARTIAL: dict[str, gate.Json] = PARTIAL_REPORT["errors"][0] | {"message": CANARY}
LOCATIONS: list[dict[str, gate.Json]] = PARTIAL_REPORT["errors"][0]["type"][1]
SPANS: list[dict[str, gate.Json]] = PARTIAL_REPORT["errors"][0]["spans"]


def partial_type(*locations: gate.Json) -> gate.Json:
    return ["PartialParsing", list(locations)]


def moved(path: str) -> dict[str, gate.Json]:
    """The same warning about another file, consistently in every location."""
    return PARTIAL | {
        "path": path,
        "type": partial_type(*(location | {"path": path} for location in LOCATIONS)),
        "spans": [span | {"file": path} for span in SPANS],
    }


def with_position(key: str, position: gate.Json) -> dict[str, gate.Json]:
    """The same warning with one position replaced, identically in both lists."""
    return PARTIAL | {
        "type": partial_type(LOCATIONS[0] | {key: position}),
        "spans": [SPANS[0] | {key: position}],
    }


def semgrep_report(**fields: gate.Json) -> str:
    return json.dumps(PARTIAL_REPORT | fields)


def assert_incomplete(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], mode: str, content: str
) -> None:
    workspace.write_policy(mode=mode)
    workspace.write_report("semgrep.json", content)
    assert workspace.run() == 2
    assert "- semgrep.json: " in workspace.output()
    captured = capsys.readouterr()
    assert "canary" not in captured.out + captured.err + workspace.output()


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize(
    "fields",
    [
        {"errors": [{"message": CANARY}]},
        {"errors": [PARTIAL, {"message": CANARY}]},
        {"errors": None},
        {"errors": [], "skipped_rules": [{"rule_id": CANARY, "details": CANARY}]},
        {"errors": [], "skipped_rules": None},
        {"errors": [], "paths": {"scanned": TEMPLATE}},
        {"paths": {"scanned": [TEMPLATE, False]}},
        {"paths": {"scanned": [TEMPLATE, ""]}},
        {"errors": [], "paths": {"scanned": [None]}},
    ],
)
def test_incomplete_semgrep_scan_fails_in_both_modes(
    workspace: Workspace,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    fields: dict[str, gate.Json],
) -> None:
    assert_incomplete(workspace, capsys, mode, semgrep_report(**fields))


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize(
    "changes",
    [
        {"level": "error"},
        {"code": 2},
        {"code": 3.0},
        {"code": True},
        {"message": None},
        {"rule_id": CANARY},
        {"path": APP_CODE},
        {"type": "Timeout"},
        {"type": "PartialParsing"},
        {"type": ["PartialParsing"]},
        {"type": ["PartialParsing", CANARY]},
        {"type": ["PartialParsing", LOCATIONS, CANARY]},
        {"type": ["OtherError", LOCATIONS]},
        {"type": partial_type(), "spans": []},
        {"type": partial_type(*LOCATIONS[:-1])},
        {"type": partial_type(*LOCATIONS[:-1], LOCATIONS[-1] | {"path": APP_CODE})},
        {"type": partial_type(*LOCATIONS[:-1], LOCATIONS[-1] | {"note": CANARY})},
        {"type": partial_type(*LOCATIONS[:-1], {"path": TEMPLATE})},
        {
            "type": partial_type(LOCATIONS[0] | {"end": CANARY}),
            "spans": [SPANS[0] | {"end": CANARY}],
        },
        {
            "type": partial_type(LOCATIONS[0] | {"end": {"line": 3}}),
            "spans": [SPANS[0] | {"end": {"line": 3}}],
        },
        {"spans": [SPANS[0] | {"start": {"line": True, "col": 1, "offset": 0}}, *SPANS[1:]]},
        with_position("start", {"line": True, "col": 1, "offset": 0}),
        with_position("start", {"line": 1.0, "col": 1, "offset": 0}),
        with_position("start", {"line": -1, "col": 1, "offset": 0}),
        with_position("start", {"line": 0, "col": 1, "offset": 0}),
        with_position("start", {"line": 1, "col": 0, "offset": 0}),
        with_position("start", {"line": 1, "col": 1, "offset": -1}),
        with_position("start", {"line": 4, "col": 1, "offset": 0}),
        with_position("start", {"line": 1, "col": 1, "offset": 86}),
        {"spans": None},
        {"spans": []},
        {"spans": SPANS[:-1]},
        {"spans": [*SPANS, SPANS[-1]]},
        {"spans": [*SPANS[:-1], SPANS[-1] | {"file": APP_CODE}]},
        {"spans": [*SPANS[:-1], SPANS[-1] | {"start": SPANS[0]["start"]}]},
        {"spans": [*SPANS[:-1], SPANS[-1] | {"note": CANARY}]},
    ],
)
def test_altered_partial_parsing_warning_fails_in_both_modes(
    workspace: Workspace,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    changes: dict[str, gate.Json],
) -> None:
    assert_incomplete(workspace, capsys, mode, semgrep_report(errors=[PARTIAL | changes]))


@pytest.mark.parametrize("key", sorted(PARTIAL))
def test_partial_parsing_warning_without_a_field_fails(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], key: str
) -> None:
    error: gate.Json = {name: value for name, value in PARTIAL.items() if name != key}
    assert_incomplete(workspace, capsys, "report", semgrep_report(errors=[error]))


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize(
    "path",
    [
        APP_CODE,
        "tests/gate/fixtures/page.html",
        "src/invoice_portal/templates/missing.html",
        f"{TEMPLATE}/",
        f"./{TEMPLATE}",
        TEMPLATE.replace("templates/", "templates//"),
        TEMPLATE.replace("templates/", "templates/../templates/"),
    ],
)
def test_partial_parsing_outside_the_templates_fails_in_both_modes(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], mode: str, path: str
) -> None:
    content = semgrep_report(errors=[moved(path)], paths={"scanned": [path]})
    assert_incomplete(workspace, capsys, mode, content)


def test_partly_parsed_template_must_have_been_scanned(
    workspace: Workspace, capsys: pytest.CaptureFixture[str]
) -> None:
    content = semgrep_report(paths={"scanned": [APP_CODE]}, errors=[PARTIAL])
    assert_incomplete(workspace, capsys, "report", content)


@pytest.mark.parametrize("linked", ["file", "directory"])
def test_partly_parsed_template_must_not_be_a_symlink(
    workspace: Workspace,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    linked: str,
) -> None:
    root, outside = tmp_path / "repo", tmp_path / "outside"
    template = root / TEMPLATE
    outside.mkdir()
    (outside / template.name).touch()
    link = template if linked == "file" else template.parent
    link.parent.mkdir(parents=True)
    link.symlink_to(outside / template.name if linked == "file" else outside)
    monkeypatch.setattr(gate, "ROOT", root.resolve())
    assert_incomplete(workspace, capsys, "report", semgrep_report(errors=[PARTIAL]))


@pytest.mark.parametrize("mode", ["report", "enforce"])
def test_partly_parsed_jinja_template_is_accepted(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    workspace.write_policy(mode=mode)
    workspace.write_report("semgrep.json", semgrep_report(errors=[PARTIAL]))
    assert workspace.run() == 0
    captured = capsys.readouterr()
    assert "canary" not in captured.out + captured.err + workspace.output()


def test_every_bad_report_is_named(workspace: Workspace) -> None:
    (workspace.reports / "gitleaks.json").unlink()
    workspace.write_report("zap.json", "{")
    assert workspace.run() == 2
    assert "gitleaks.json: report is missing" in workspace.output()
    assert "zap.json: report is not valid JSON" in workspace.output()


@pytest.mark.parametrize(
    ("report", "old"),
    [
        ("gitleaks.json", "REDACTED"),
        ("gitleaks.json", "feat: add payment links"),
        ("semgrep.json", "Query built from $QUERY"),
        ("semgrep.json", "requires login"),
        ("trivy-image.json", "key = ********"),
        ("zap.json", "<form>"),
        ("zap.json", "view=all"),
    ],
)
def test_secret_values_never_reach_the_output(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], report: str, old: str
) -> None:
    workspace.use_fixture(report, old, CANARY)
    assert workspace.run() in {0, 1}
    captured = capsys.readouterr()
    assert "canary" not in captured.out + captured.err + workspace.output()


@pytest.mark.parametrize(
    ("report", "content"),
    [
        ("gitleaks.json", f'[{{"Secret": "{CANARY}"'),
        ("gitleaks.json", f'[{{"Secret": "{CANARY}"}}]'),
        ("semgrep.json", f'"{CANARY}"'),
    ],
)
def test_malformed_report_errors_do_not_quote_it(
    workspace: Workspace, capsys: pytest.CaptureFixture[str], report: str, content: str
) -> None:
    workspace.write_report(report, content)
    assert workspace.run() == 2
    captured = capsys.readouterr()
    assert "canary" not in captured.out + captured.err + workspace.output()


def test_untrusted_paths_cannot_break_the_table(workspace: Workspace) -> None:
    workspace.use_fixture("semgrep.json", "src/invoice_portal/db.py", "a|b`c\\n::error::d")
    workspace.run()
    assert "| `a\\|b'c ::error::d:42` |" in workspace.output()


def test_summary_file_matches_stdout(
    workspace: Workspace, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace.use_fixture("gitleaks.json")
    workspace.run()
    assert capsys.readouterr().out.strip() == workspace.output().strip()

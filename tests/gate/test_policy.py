from datetime import date
from pathlib import Path

import gate
import pytest

from tests.gate.workspace import Workspace

VALID_FIELDS = {
    "tool": '"trivy"',
    "rule": '"CVE-2023-30861"',
    "path": '"uv.lock"',
    "reason": '"Cookie caching proxy is not used"',
    "expires": "2999-01-01",
}


def exception(**changes: str | None) -> str:
    """One [[exceptions]] entry; a change to None leaves the field out."""
    fields = {**VALID_FIELDS, **changes}
    lines = [f"{key} = {value}" for key, value in fields.items() if value is not None]
    return "\n".join(["[[exceptions]]", *lines, ""])


def test_clean_reports_pass(workspace: Workspace) -> None:
    assert workspace.run() == 0
    assert "**PASSED**" in workspace.output()


@pytest.mark.parametrize("report", ["gitleaks.json", "semgrep.json", "trivy-deps.json"])
def test_enforce_blocks_and_report_only_lists(workspace: Workspace, report: str) -> None:
    workspace.use_fixture(report)
    assert workspace.run() == 1
    assert "**BLOCKED: 1 blocking finding(s)**" in workspace.output()

    workspace.write_policy(mode="report")
    assert workspace.run() == 0
    assert "**REPORT ONLY: 1 finding(s) would block in enforce mode**" in workspace.output()
    assert "| block |" in workspace.output()


def test_warnings_do_not_block(workspace: Workspace) -> None:
    workspace.use_fixture("zap.json")
    assert workspace.run() == 0
    assert "| warn | medium | zap |" in workspace.output()


def test_unfixed_vulnerability_warns_when_ignored(workspace: Workspace) -> None:
    workspace.use_fixture("trivy-image.json")
    assert workspace.run() == 1
    assert "| warn | critical | trivy | `CVE-2011-3374` |" in workspace.output()
    assert "**BLOCKED: 2 blocking finding(s)**" in workspace.output()


def test_unfixed_vulnerability_blocks_when_not_ignored(workspace: Workspace) -> None:
    workspace.write_policy(ignore_unfixed="false")
    workspace.use_fixture("trivy-image.json")
    assert workspace.run() == 1
    assert "| block | critical | trivy | `CVE-2011-3374` |" in workspace.output()


def test_valid_exception_applies(workspace: Workspace) -> None:
    workspace.write_policy(extra=exception())
    workspace.use_fixture("trivy-deps.json")
    assert workspace.run() == 0
    assert "| excepted | high | trivy | `CVE-2023-30861` |" in workspace.output()


@pytest.mark.parametrize(
    "changes",
    [
        {"tool": '"semgrep"'},
        {"rule": '"CVE-2023-30862"'},
        {"path": '"other.lock"'},
        {"path": '"*"'},
    ],
)
def test_exception_must_match_exactly(workspace: Workspace, changes: dict[str, str | None]) -> None:
    workspace.write_policy(extra=exception(**changes))
    workspace.use_fixture("trivy-deps.json")
    assert workspace.run() == 1


def test_expired_exception_no_longer_applies(workspace: Workspace) -> None:
    workspace.write_policy(extra=exception(expires="2020-01-01"))
    workspace.use_fixture("trivy-deps.json")
    assert workspace.run() == 1
    assert "trivy `CVE-2023-30861` at `uv.lock` expired 2020-01-01" in workspace.output()


@pytest.mark.parametrize(("today", "exit_code"), [(date(2027, 1, 31), 0), (date(2027, 2, 1), 1)])
def test_exception_covers_its_expiry_date(
    workspace: Workspace, today: date, exit_code: int
) -> None:
    workspace.write_policy(extra=exception(expires="2027-01-31"))
    workspace.use_fixture("trivy-deps.json")
    assert gate.run(workspace.reports, workspace.policy, today)[0] == exit_code


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("field", VALID_FIELDS)
def test_incomplete_exception_is_rejected(workspace: Workspace, mode: str, field: str) -> None:
    workspace.write_policy(mode=mode, extra=exception(**{field: None}))
    assert workspace.run() == 2
    assert "policy: exceptions[0]" in workspace.output()


@pytest.mark.parametrize(
    "changes",
    [
        {"reason": '" "'},
        {"rule": "7"},
        {"tool": '"nmap"'},
        {"expires": '"2999-01-01"'},
        {"expires": "2999-01-01T00:00:00Z"},
        {"owner": '"someone"'},
    ],
)
def test_invalid_exception_is_rejected(
    workspace: Workspace, changes: dict[str, str | None]
) -> None:
    workspace.write_policy(extra=exception(**changes))
    assert workspace.run() == 2


@pytest.mark.parametrize(
    "content",
    [
        "",
        "[gate",
        '[gate]\nmode = "enforce"\n',
        '[gate]\nmode = "off"\nblock = []\nwarn = []\nignore_unfixed = true\n',
        '[gate]\nmode = "report"\nblock = ["severe"]\nwarn = []\nignore_unfixed = true\n',
        '[gate]\nmode = "report"\nblock = "high"\nwarn = []\nignore_unfixed = true\n',
        '[gate]\nmode = "report"\nblock = []\nwarn = []\nignore_unfixed = "yes"\n',
        '[gate]\nmode = "report"\nblock = []\nwarn = []\nignore_unfixed = true\n[exception]\n',
    ],
)
def test_invalid_policy_is_rejected(workspace: Workspace, content: str) -> None:
    workspace.policy.write_text(content, encoding="utf-8")
    assert workspace.run() == 2


def test_missing_policy_is_rejected(workspace: Workspace) -> None:
    workspace.policy.unlink()
    assert workspace.run() == 2


def test_shipped_policy_loads() -> None:
    gate.load_policy(Path(__file__).parents[2] / "security" / "policy.toml")

"""How the gate judges the kinds of result Trivy gives for the container image."""

import json
from datetime import date, timedelta

import gate
import pytest

from tests.gate.workspace import Workspace

SECRET: gate.Json = {"RuleID": "sendgrid-api-token", "Severity": "MEDIUM", "StartLine": 2}
PACKAGES: gate.Json = {"Target": "image packages", "Class": "os-pkgs", "Type": "debian"}


def image_report(*results: gate.Json) -> str:
    return json.dumps({"Results": [PACKAGES, *results]})


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])
def test_image_secret_blocks_whatever_its_severity(workspace: Workspace, severity: str) -> None:
    secret: gate.Json = {"RuleID": "sendgrid-api-token", "Severity": severity, "StartLine": 2}
    workspace.write_report(
        "trivy-image.json",
        image_report({"Target": "image layer 9", "Class": "secret", "Secrets": [secret]}),
    )
    assert workspace.run() == 1
    assert "| `sendgrid-api-token` | `image layer 9:2` |" in workspace.output()


def test_image_secret_can_still_be_excepted_until_the_exception_expires() -> None:
    today = date(2026, 12, 24)
    finding = gate.Finding(
        "trivy", gate.Severity.LOW, "some-rule", "image layer 9", line=2, secret=True
    )
    exception = gate.RiskException("trivy", "some-rule", "image layer 9", "A test value.", today)
    policy = gate.Policy(gate.Mode.ENFORCE, frozenset(), frozenset(), True, (exception,))
    assert policy.decide(finding, today) is gate.Decision.EXCEPTED
    assert policy.decide(finding, today + timedelta(days=1)) is gate.Decision.BLOCK


@pytest.mark.parametrize(
    "result",
    [
        {"Target": "a", "Class": "secret"},
        {"Target": "a", "Class": "secret", "Secrets": None},
        {"Target": "a", "Class": "secret", "Secrets": []},
        {"Target": "a", "Class": "secret", "Secrets": {}},
        {"Target": "a", "Class": "secret", "Secrets": [SECRET], "Vulnerabilities": []},
        {"Target": "a", "Class": "os-pkgs", "Secrets": [SECRET]},
        {"Target": "a", "Class": "os-pkgs", "Secrets": []},
        {"Target": "a", "Secrets": [SECRET]},
        {"Target": "a", "Class": "secrets"},
        {"Target": "a", "Class": None},
        {"Target": "a", "Class": ["secret"]},
    ],
)
def test_partial_image_result_fails(workspace: Workspace, result: gate.Json) -> None:
    workspace.write_report("trivy-image.json", image_report(result))
    assert workspace.run() == 2


def test_image_report_without_packages_fails(workspace: Workspace) -> None:
    secrets: gate.Json = {"Target": "a", "Class": "secret", "Secrets": [SECRET]}
    workspace.write_report("trivy-image.json", json.dumps({"Results": [secrets]}))
    assert workspace.run() == 2

import json
import os
import shutil
import subprocess
from itertools import pairwise
from pathlib import Path

import check_semgrep_rules
import pytest
from check_semgrep_rules import SAMPLES

ROOT = Path(__file__).parents[2]
RULES = Path("security/semgrep")
# Stands in for Docker: records its arguments, then fails like a broken rule or writes a report.
FAKE_DOCKER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$DOCKER_LOG"
case $* in
  *check_semgrep_rules.py*) exit "$RULE_CHECK_STATUS" ;;
  *) echo '{}' ;;
esac
"""


def sample_report(*rules: str) -> check_semgrep_rules.TestReport:
    """What `semgrep --test --json` writes when only these rules have a sample."""
    return {
        "config_missing_tests": [str(RULES / f"{rule}.yaml") for rule in SAMPLES.keys() - rules],
        "config_with_errors": [],
        "results": {
            str(RULES / f"{rule}.yaml"): {
                "checks": {
                    rule: {
                        "passed": True,
                        "matches": {
                            str(Path.cwd() / RULES / SAMPLES[rule]): {
                                "expected_lines": [2, 4],
                                "reported_lines": [2, 4],
                            }
                        },
                    }
                }
            }
            for rule in rules
        },
    }


def test_all_three_samples_pass() -> None:
    assert check_semgrep_rules.sample_problems(sample_report(*SAMPLES)) == []


@pytest.mark.parametrize("missing", SAMPLES)
def test_a_rule_without_its_sample_fails(missing: str) -> None:
    report = sample_report(*(SAMPLES.keys() - {missing}))

    assert check_semgrep_rules.sample_problems(report) == [
        f"{RULES / missing}.yaml has no sample",
        f"{SAMPLES[missing]} did not test {missing}",
    ]


def test_an_empty_test_run_fails() -> None:
    report = sample_report()
    report["config_missing_tests"] = []

    assert len(check_semgrep_rules.sample_problems(report)) == len(SAMPLES)


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ('"expected_lines": [2, 4]', '"expected_lines": [2, 4, 6]', "missed lines [6]"),
        ('"reported_lines": [2, 4]', '"reported_lines": [2, 4, 6]', "wrongly reported lines [6]"),
        ('"passed": true', '"passed": false', "missed lines []"),
        ("[2, 4]", "[]", "did not test"),
        ('"config_with_errors": []', '"config_with_errors": ["bad"]', "rule file error: bad"),
        ("unescaped-markup.py", "another.py", "another.py is not listed in SAMPLES"),
        ("semgrep/unescaped-markup", "semgrep/nested/unescaped-markup", "did not test"),
        ("semgrep/unescaped-markup.py", "semgrep/nested/unescaped-markup.py", "did not test"),
        ("semgrep/unescaped-markup.yaml", "semgrep/nested/unescaped-markup.yaml", "did not test"),
    ],
)
def test_a_wrong_sample_result_fails(old: str, new: str, expected: str) -> None:
    content = json.dumps(sample_report(*SAMPLES))
    assert old in content

    problems = check_semgrep_rules.sample_problems(json.loads(content.replace(old, new)))

    assert any(expected in problem for problem in problems)


@pytest.mark.parametrize("rule", ["sql-string-building", "unescaped-markup"])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("    severity:", '    paths: {include: ["never/*.py"]}\n    severity:'),
        ("    severity:", '    "paths" :\n      exclude: ["src/"]\n    severity:'),
        ("  - id:", "  - paths:\n      exclude: [src/]\n    id:"),
    ],
)
def test_a_python_rule_limited_to_some_paths_fails(
    tmp_path: Path, rule: str, old: str, new: str
) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / RULES, rules)
    assert check_semgrep_rules.path_limit_problems(rules) == []
    content = (rules / f"{rule}.yaml").read_text(encoding="utf-8")
    assert old in content

    (rules / f"{rule}.yaml").write_text(content.replace(old, new, 1), encoding="utf-8")

    assert check_semgrep_rules.path_limit_problems(rules) == [
        f"{rule}.yaml must not use paths: its sample would pass while it skips code"
    ]


def test_generated_templates_must_be_reported_exactly(tmp_path: Path) -> None:
    unsafe = check_semgrep_rules.write_templates(tmp_path)
    harmless = {path.name for path in tmp_path.iterdir()} - unsafe
    found: list[check_semgrep_rules.Finding] = [{"path": f"/tmp/{name}"} for name in unsafe]
    scanned = [f"/tmp/{name}" for name in (*unsafe, "long-harmless.html")]

    assert "page.xhtml" in unsafe
    assert harmless == {"page.txt", "long-harmless.html"}
    assert not check_semgrep_rules.template_problems(
        {"results": found, "errors": [], "paths": {"scanned": scanned}}, unsafe
    )
    assert check_semgrep_rules.template_problems(
        {
            "results": [{"path": "/tmp/page.txt"}],
            "errors": ["timeout"],
            "paths": {"scanned": ["/tmp/page.txt"]},
        },
        {"page.xhtml"},
    ) == [
        "scan error: timeout",
        "generated long-harmless.html was not scanned",
        "generated page.xhtml was not scanned",
        "generated page.xhtml was not reported",
        "generated page.txt was wrongly reported",
    ]


def test_a_scan_that_takes_too_long_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    slow = tmp_path / "semgrep"
    slow.write_text("#!/bin/sh\nexec sleep 20\n", encoding="utf-8")
    slow.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(check_semgrep_rules, "SECONDS_ALLOWED", 0.1)

    with pytest.raises(SystemExit, match="took longer than"):
        check_semgrep_rules.semgrep("--test")


def run_sast(root: Path, rule_check_status: int) -> tuple[int, list[str]]:
    """Run scan.sh with a stand-in for Docker. Returns its exit code and the Docker commands."""
    (root / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/scan.sh", root / "scripts")
    docker = root / "bin/docker"
    docker.parent.mkdir()
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = root / "docker.log"
    env = {
        "PATH": f"{docker.parent}{os.pathsep}{os.environ['PATH']}",
        "DOCKER_LOG": str(log),
        "RULE_CHECK_STATUS": str(rule_check_status),
    }
    done = subprocess.run(
        ["bash", "scripts/scan.sh", "sast"], cwd=root, env=env, capture_output=True, check=False
    )
    return done.returncode, log.read_text(encoding="utf-8").splitlines()


def test_the_code_scan_leaves_out_only_the_samples(tmp_path: Path) -> None:
    status, commands = run_sast(tmp_path, rule_check_status=0)

    words = commands[-1].split()
    excluded = [after for word, after in pairwise(words) if word == "--exclude"]
    assert status == 0
    assert sorted(excluded) == [f"/{RULES / sample}" for sample in SAMPLES.values()]
    assert all((ROOT / RULES / sample).is_file() for sample in SAMPLES.values())


def test_a_failed_rule_check_stops_the_sast_scan(tmp_path: Path) -> None:
    status, commands = run_sast(tmp_path, rule_check_status=1)

    assert status != 0
    assert len(commands) == 1
    assert not (tmp_path / "reports/semgrep.json").exists()

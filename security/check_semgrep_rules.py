"""Test the custom Semgrep rules. scripts/scan.sh runs this inside the Semgrep image.

Exit codes: 0 every rule works, 1 a rule, a sample or a generated template is wrong.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TypedDict

RULES = Path("security/semgrep")
TEMPLATE_RULE = RULES / "unescaped-template-output.yaml"
# Each rule and the sample that tests it. scan.sh leaves exactly these samples out of the code scan.
SAMPLES = {
    "sql-string-building": "sql-string-building.py",
    "unescaped-markup": "unescaped-markup.py",
    "unescaped-template-output": "unescaped-template-output.html",
}

UNSAFE = "{{ body | safe }}"
# Repeated tag openings that never close, and how often. A rule that retries from every opening
# loses the unsafe first line of these files without an error, or takes far too long.
MALFORMED = {
    "open": ("{{ ", 400),
    "brace": ("{", 1_200),
    "mixed": ("{{ {%", 240),
    "name": ("{{ x ", 2_400),
    "filter": ("{{ a|", 2_400),
    "spaces": ("{{ a |   ", 1_300),
    "map": ("{{ a|map(", 1_300),
    "block": ("{% ", 4_000),
    "dict": ('{{ {"a":', 1_500),
    "raw": ("{% raw %}", 13_000),
    "comment": ("{#", 60_000),
    "quote": ('{{\\"', 30_000),
}
LONG = {"names": "a ~ ", "strings": '"}} | safe" ~ ', "filters": "a|trim ~ "}
LONG_REPEATS = 10_000


class Lines(TypedDict):
    expected_lines: list[int]
    reported_lines: list[int]


class Check(TypedDict):
    passed: bool
    matches: dict[str, Lines]


class RuleFile(TypedDict):
    checks: dict[str, Check]


class TestReport(TypedDict):
    config_missing_tests: list[str]
    config_with_errors: list[object]
    results: dict[str, RuleFile]


class Finding(TypedDict):
    path: str


class ScanReport(TypedDict):
    results: list[Finding]
    errors: list[object]


def sample_problems(report: TestReport) -> list[str]:
    """`semgrep --test` also passes when a rule or a sample is missing, so check what really ran."""
    problems = [f"{config} has no sample" for config in report["config_missing_tests"]]
    problems += [f"rule file error: {error}" for error in report["config_with_errors"]]
    ran = set()
    for config, rule_file in report["results"].items():
        for rule, check in rule_file["checks"].items():
            for sample, lines in check["matches"].items():
                name = Path(sample).name
                expected, reported = set(lines["expected_lines"]), set(lines["reported_lines"])
                if expected:
                    ran.add((Path(config).name, rule, name))
                if not check["passed"] or expected != reported:
                    problems.append(
                        f"{name}: {rule} missed lines {sorted(expected - reported)}"
                        f" and wrongly reported lines {sorted(reported - expected)}"
                    )
    wanted = {(f"{rule}.yaml", rule, sample) for rule, sample in SAMPLES.items()}
    problems += [f"{sample} did not test {rule}" for _, rule, sample in sorted(wanted - ran)]
    problems += [f"{sample} is not listed in SAMPLES" for _, _, sample in sorted(ran - wanted)]
    return problems


def write_templates(folder: Path) -> set[str]:
    """Write the generated templates and return the names the rule must report."""
    unsafe = {"page.xhtml": UNSAFE}
    for name, (part, count) in MALFORMED.items():
        unsafe[f"malformed-{name}.html"] = f"{UNSAFE}\n{part * count}x"
    for name, part in LONG.items():
        unsafe[f"long-{name}.html"] = f"{{{{ {part * LONG_REPEATS}body | safe }}}}"
    harmless = {
        "page.txt": UNSAFE,
        "long-harmless.html": f"{{{{ {LONG['strings'] * LONG_REPEATS}body }}}}",
    }
    for name, content in (unsafe | harmless).items():
        (folder / name).write_text(content, encoding="utf-8")
    return set(unsafe)


def template_problems(report: ScanReport, unsafe: set[str]) -> list[str]:
    found = {Path(finding["path"]).name for finding in report["results"]}
    problems = [f"scan error: {error}" for error in report["errors"]]
    problems += [f"generated {name} was not reported" for name in sorted(unsafe - found)]
    problems += [f"generated {name} was wrongly reported" for name in sorted(found - unsafe)]
    return problems


def semgrep(*arguments: str | Path) -> str:
    command = ["semgrep", "scan", "--json", "--metrics", "off", "--disable-version-check"]
    done = subprocess.run([*command, *arguments], capture_output=True, text=True, check=False)
    if not done.stdout:
        sys.exit(f"check_semgrep_rules.py: Semgrep wrote no report\n{done.stderr}")
    return done.stdout


def main() -> int:
    samples: TestReport = json.loads(semgrep("--test", "--config", RULES, RULES))
    problems = sample_problems(samples)
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        unsafe = write_templates(folder)
        # Far more time than the rule needs, so that a slow machine does not fail the build.
        templates: ScanReport = json.loads(
            semgrep("--timeout", "30", "--config", TEMPLATE_RULE, folder)
        )
    problems += template_problems(templates, unsafe)
    for problem in problems:
        print(f"check_semgrep_rules.py: {problem}", file=sys.stderr)
    if not problems:
        print(f"check_semgrep_rules.py: {len(SAMPLES)} rules match their samples", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

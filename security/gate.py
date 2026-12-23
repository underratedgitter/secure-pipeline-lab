"""Decide whether the scanner reports allow a change to merge.

Exit codes: 0 pass, 1 blocked, 2 bad input (missing or malformed report or policy).
"""

import argparse
import html
import json
import sys
import tomllib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

type Json = dict[str, Json] | list[Json] | str | int | float | bool | None


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Mode(StrEnum):
    REPORT = "report"
    ENFORCE = "enforce"


class Decision(StrEnum):
    BLOCK = "block"
    WARN = "warn"
    EXCEPTED = "excepted"
    PASS = "pass"


class BadInputError(Exception):
    """A report or the policy cannot be trusted. Messages never quote input values."""


@dataclass(frozen=True)
class Finding:
    tool: str
    severity: Severity
    rule: str
    path: str
    line: int | None = None
    detail: str = ""
    unfixed: bool = False


@dataclass(frozen=True)
class RiskException:
    tool: str
    rule: str
    path: str
    reason: str
    expires: date

    def covers(self, finding: Finding, today: date) -> bool:
        return today <= self.expires and (self.tool, self.rule, self.path) == (
            finding.tool,
            finding.rule,
            finding.path,
        )


@dataclass(frozen=True)
class Policy:
    mode: Mode
    block: frozenset[Severity]
    warn: frozenset[Severity]
    ignore_unfixed: bool
    exceptions: tuple[RiskException, ...]

    def decide(self, finding: Finding, today: date) -> Decision:
        if any(exception.covers(finding, today) for exception in self.exceptions):
            return Decision.EXCEPTED
        if finding.severity in self.block:
            return Decision.WARN if finding.unfixed and self.ignore_unfixed else Decision.BLOCK
        return Decision.WARN if finding.severity in self.warn else Decision.PASS


SEMGREP_SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}
TRIVY_SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    # Not scored yet, so keep it visible as a warning.
    "UNKNOWN": Severity.MEDIUM,
}
ZAP_SEVERITIES = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}


def as_object(value: Json, name: str) -> dict[str, Json]:
    if not isinstance(value, dict):
        raise BadInputError(f"{name} must be an object")
    return value


def as_objects(value: Json, name: str) -> list[dict[str, Json]]:
    if not isinstance(value, list):
        raise BadInputError(f"{name} must be a list")
    return [as_object(item, f"{name}[{index}]") for index, item in enumerate(value)]


def text(source: dict[str, Json], key: str) -> str:
    value = source.get(key)
    if not isinstance(value, str) or not value:
        raise BadInputError(f"{key} must be a non-empty string")
    return value


def line_number(source: dict[str, Json], key: str) -> int:
    value = source.get(key)
    if not isinstance(value, int):
        raise BadInputError(f"{key} must be an integer")
    return value


def severity(source: dict[str, Json], key: str, mapping: dict[str, Severity]) -> Severity:
    value = text(source, key)
    if value not in mapping:
        raise BadInputError(f"{key} is not a known severity")
    return mapping[value]


def parse_gitleaks(report: Json) -> list[Finding]:
    return [
        Finding(
            tool="gitleaks",
            severity=Severity.CRITICAL,
            rule=text(leak, "RuleID"),
            path=text(leak, "File"),
            line=line_number(leak, "StartLine"),
            detail=f"commit {text(leak, 'Commit')[:8]}" if leak.get("Commit") else "",
        )
        for leak in as_objects(report, "report")
    ]


def is_position(value: Json) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == {"line", "col", "offset"}
        and all(type(number) is int for number in value.values())
    )


def is_scanned_template(path: Json, scanned: list[Json]) -> bool:
    if not isinstance(path, str) or path not in scanned:
        return False
    file = ROOT / path
    # Comparing text rejects symlinks and every other spelling of the path.
    return (
        PurePosixPath(path).full_match("src/invoice_portal/templates/*.html")
        and str(file.resolve()) == f"{ROOT}/{path}"
        and file.is_file()
    )


def is_partly_parsed_template(error: dict[str, Json], scanned: list[Json]) -> bool:
    """Accept only the warning Semgrep's HTML parser always gives for Jinja tags."""
    if set(error) != {"code", "level", "message", "path", "spans", "type"}:
        return False
    path, kind = error["path"], error["type"]
    if not (
        (error["code"], error["level"]) == (3, "warn")
        and isinstance(error["message"], str)
        and is_scanned_template(path, scanned)
        and isinstance(kind, list)
        and len(kind) == 2
        and kind[0] == "PartialParsing"
    ):
        return False
    locations = as_objects(kind[1], "locations")
    return (
        bool(locations)
        and all(
            set(location) == {"path", "start", "end"}
            and location["path"] == path
            and is_position(location["start"])
            and is_position(location["end"])
            for location in locations
        )
        # Semgrep repeats every location in spans, with path renamed to file.
        and error["spans"]
        == [
            {"file": path, "start": location["start"], "end": location["end"]}
            for location in locations
        ]
    )


def parse_semgrep(report: Json) -> list[Finding]:
    root = as_object(report, "report")
    scanned = as_object(root.get("paths"), "paths").get("scanned")
    if not isinstance(scanned, list) or not scanned:
        raise BadInputError("no files were scanned")
    # Errors quote source code, so only their number is reported.
    errors = as_objects(root.get("errors"), "errors")
    if unexpected := sum(not is_partly_parsed_template(error, scanned) for error in errors):
        raise BadInputError(f"the scan is incomplete: {unexpected} error(s)")
    if skipped := as_objects(root.get("skipped_rules", []), "skipped_rules"):
        raise BadInputError(f"the scan is incomplete: {len(skipped)} skipped rule(s)")
    # extra.message and extra.lines can quote source code, so neither is kept.
    return [
        Finding(
            tool="semgrep",
            severity=severity(
                as_object(match.get("extra"), "extra"), "severity", SEMGREP_SEVERITIES
            ),
            rule=text(match, "check_id"),
            path=text(match, "path"),
            line=line_number(as_object(match.get("start"), "start"), "line"),
        )
        for match in as_objects(root.get("results"), "results")
    ]


def parse_trivy(report: Json) -> list[Finding]:
    results = as_objects(as_object(report, "report").get("Results"), "Results")
    if not results:
        raise BadInputError("nothing was scanned")
    findings: list[Finding] = []
    for result in results:
        target = text(result, "Target")
        for vuln in as_objects(result.get("Vulnerabilities", []), "Vulnerabilities"):
            fixed = text(vuln, "FixedVersion") if vuln.get("FixedVersion") else None
            findings.append(
                Finding(
                    tool="trivy",
                    severity=severity(vuln, "Severity", TRIVY_SEVERITIES),
                    rule=text(vuln, "VulnerabilityID"),
                    path=text(vuln, "PkgPath") if vuln.get("PkgPath") else target,
                    detail=f"{text(vuln, 'PkgName')} {text(vuln, 'InstalledVersion')}, "
                    + (f"fixed in {fixed}" if fixed else "no fix available"),
                    unfixed=fixed is None,
                )
            )
        for secret in as_objects(result.get("Secrets", []), "Secrets"):
            findings.append(
                Finding(
                    tool="trivy",
                    severity=severity(secret, "Severity", TRIVY_SEVERITIES),
                    rule=text(secret, "RuleID"),
                    path=target,
                    line=line_number(secret, "StartLine"),
                )
            )
    return findings


def parse_zap(report: Json) -> list[Finding]:
    sites = as_objects(as_object(report, "report").get("site"), "site")
    if not sites:
        raise BadInputError("no site was scanned")
    findings: list[Finding] = []
    for site in sites:
        for alert in as_objects(site.get("alerts"), "alerts"):
            # Only the URL path is kept: queries, params and evidence can hold secrets.
            paths = {
                urlsplit(html.unescape(text(instance, "uri"))).path or "/"
                for instance in as_objects(alert.get("instances"), "instances")
            }
            findings.extend(
                Finding(
                    tool="zap",
                    severity=severity(alert, "riskcode", ZAP_SEVERITIES),
                    rule=text(alert, "alertRef"),
                    path=path,
                    detail=html.unescape(text(alert, "name")),
                )
                for path in sorted(paths or {"/"})
            )
    return findings


PARSERS: dict[str, Callable[[Json], list[Finding]]] = {
    "gitleaks.json": parse_gitleaks,
    "semgrep.json": parse_semgrep,
    "trivy-deps.json": parse_trivy,
    "trivy-image.json": parse_trivy,
    "zap.json": parse_zap,
}
TOOLS = frozenset({"gitleaks", "semgrep", "trivy", "zap"})


def load_reports(directory: Path) -> tuple[dict[str, list[Finding]], list[str]]:
    findings: dict[str, list[Finding]] = {}
    errors: list[str] = []
    for filename, parse in PARSERS.items():
        try:
            report: Json = json.loads((directory / filename).read_text(encoding="utf-8"))
            findings[filename] = parse(report)
        except FileNotFoundError:
            errors.append(f"{filename}: report is missing")
        except OSError:
            errors.append(f"{filename}: report cannot be read")
        except BadInputError as error:
            errors.append(f"{filename}: {error}")
        except (ValueError, RecursionError):
            errors.append(f"{filename}: report is not valid JSON")
    return findings, errors


def parse_severities(value: object, name: str) -> frozenset[Severity]:
    if not isinstance(value, list) or not all(item in list(Severity) for item in value):
        raise BadInputError(f"policy: {name} must be a list of {', '.join(Severity)}")
    return frozenset(Severity(item) for item in value)


def parse_exception(value: object, name: str) -> RiskException:
    fields = {"tool", "rule", "path", "reason", "expires"}
    if not isinstance(value, dict) or set(value) != fields:
        raise BadInputError(f"policy: {name} needs exactly {', '.join(sorted(fields))}")
    strings: dict[str, str] = {}
    for key in sorted(fields - {"expires"}):
        item: object = value[key]
        if not isinstance(item, str) or not item.strip():
            raise BadInputError(f"policy: {name}.{key} must be a non-empty string")
        strings[key] = item
    if strings["tool"] not in TOOLS:
        raise BadInputError(f"policy: {name}.tool must be one of {', '.join(sorted(TOOLS))}")
    expires: object = value["expires"]
    if not isinstance(expires, date) or isinstance(expires, datetime):
        raise BadInputError(f"policy: {name}.expires must be an unquoted date (YYYY-MM-DD)")
    return RiskException(**strings, expires=expires)


def load_policy(path: Path) -> Policy:
    try:
        document: dict[str, object] = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise BadInputError("policy: file is missing or cannot be read") from error
    except ValueError as error:
        raise BadInputError("policy: file is not valid TOML") from error
    if not set(document) <= {"gate", "exceptions"}:
        raise BadInputError("policy: only [gate] and [[exceptions]] are allowed")
    gate = document.get("gate")
    fields = {"mode", "block", "warn", "ignore_unfixed"}
    if not isinstance(gate, dict) or set(gate) != fields:
        raise BadInputError(f"policy: [gate] needs exactly {', '.join(sorted(fields))}")
    if gate["mode"] not in list(Mode):
        raise BadInputError(f"policy: mode must be one of {', '.join(Mode)}")
    ignore_unfixed: object = gate["ignore_unfixed"]
    if not isinstance(ignore_unfixed, bool):
        raise BadInputError("policy: ignore_unfixed must be true or false")
    exceptions = document.get("exceptions", [])
    if not isinstance(exceptions, list):
        raise BadInputError("policy: exceptions must be written as [[exceptions]]")
    return Policy(
        mode=Mode(gate["mode"]),
        block=parse_severities(gate["block"], "block"),
        warn=parse_severities(gate["warn"], "warn"),
        ignore_unfixed=ignore_unfixed,
        exceptions=tuple(
            parse_exception(item, f"exceptions[{index}]") for index, item in enumerate(exceptions)
        ),
    )


def code(value: str) -> str:
    """Render untrusted text as inline code that cannot break out of a table cell."""
    cleaned = " ".join(value.replace("`", "'").split())
    return f"`{cleaned.replace('|', '\\|')}`" if cleaned else ""


def render(
    policy: Policy,
    findings: dict[str, list[Finding]],
    decided: list[tuple[Decision, Finding]],
    today: date,
) -> str:
    blocked = sum(decision is Decision.BLOCK for decision, _ in decided)
    if policy.mode is Mode.ENFORCE:
        verdict = f"BLOCKED: {blocked} blocking finding(s)" if blocked else "PASSED"
    else:
        verdict = f"REPORT ONLY: {blocked} finding(s) would block in enforce mode"
    lines = [
        "## Security gate",
        "",
        f"**{verdict}**",
        "",
        f"| Report | {' | '.join(level.capitalize() for level in Severity)} |",
        f"| --- |{' ---: |' * len(Severity)}",
    ]
    for filename, items in findings.items():
        counts = Counter(item.severity for item in items)
        lines.append(f"| {filename} | {' | '.join(str(counts[level]) for level in Severity)} |")
    severities, decisions = list(Severity), list(Decision)
    listed = sorted(
        (entry for entry in decided if entry[0] is not Decision.PASS),
        key=lambda entry: (
            decisions.index(entry[0]),
            severities.index(entry[1].severity),
            entry[1].tool,
            entry[1].path,
            entry[1].line or 0,
            entry[1].rule,
        ),
    )
    if listed:
        lines += [
            "",
            "| Decision | Severity | Tool | Rule | Location | Detail |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    for decision, item in listed:
        location = item.path if item.line is None else f"{item.path}:{item.line}"
        cells = [decision, item.severity, item.tool, code(item.rule), code(location)]
        lines.append(f"| {' | '.join([*cells, code(item.detail)])} |")
    expired = [exception for exception in policy.exceptions if exception.expires < today]
    if expired:
        lines += ["", "Expired exceptions, no longer applied:", ""]
        lines += [
            f"- {item.tool} {code(item.rule)} at {code(item.path)} expired {item.expires}"
            for item in expired
        ]
    return "\n".join(lines) + "\n"


def run(reports: Path, policy_path: Path, today: date) -> tuple[int, str]:
    findings, errors = load_reports(reports)
    try:
        policy = load_policy(policy_path)
    except BadInputError as error:
        errors.append(str(error))
    if errors:
        problems = "\n".join(f"- {error}" for error in errors)
        return 2, f"## Security gate\n\n**FAILED: bad input**\n\n{problems}\n"
    decided = [
        (policy.decide(finding, today), finding) for items in findings.values() for finding in items
    ]
    blocked = any(decision is Decision.BLOCK for decision, _ in decided)
    exit_code = 1 if blocked and policy.mode is Mode.ENFORCE else 0
    return exit_code, render(policy, findings, decided, today)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate a change on its security scan reports.")
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--summary", type=Path, help="also write the Markdown summary here")
    args = parser.parse_args(argv)
    exit_code, summary = run(args.reports, args.policy, datetime.now(UTC).date())
    print(summary)
    if args.summary:
        args.summary.write_text(summary, encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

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
    secret: bool = False


@dataclass(frozen=True)
class Location:
    path: str
    start: tuple[int, int, int]
    end: tuple[int, int, int]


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
        # Trivy rates a secret by its format, which does not say what the secret opens.
        if finding.secret:
            return Decision.BLOCK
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


def whole_number(source: dict[str, Json], key: str, minimum: int) -> int:
    value = source.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise BadInputError(f"{key} must be a whole number of at least {minimum}")
    return value


def position(value: Json) -> tuple[int, int, int]:
    source = as_object(value, "position")
    if set(source) != {"line", "col", "offset"}:
        raise BadInputError("a position has unexpected fields")
    return (
        whole_number(source, "line", 1),
        whole_number(source, "col", 1),
        whole_number(source, "offset", 0),
    )


def parse_locations(value: Json, name: str, path_key: str) -> list[Location]:
    locations: list[Location] = []
    for item in as_objects(value, name):
        if set(item) != {path_key, "start", "end"}:
            raise BadInputError(f"{name} has unexpected fields")
        location = Location(text(item, path_key), position(item["start"]), position(item["end"]))
        # Compared separately: line and column can be in order when the offsets are not.
        if location.end[:2] < location.start[:2] or location.end[2] < location.start[2]:
            raise BadInputError(f"{name} has an end before its start")
        locations.append(location)
    return locations


def is_scanned_template(path: str, scanned: list[str]) -> bool:
    if path not in scanned:
        return False
    file = ROOT / path
    # Comparing text rejects symlinks and every other spelling of the path.
    return (
        PurePosixPath(path).full_match("src/invoice_portal/templates/*.html")
        and str(file.resolve()) == f"{ROOT}/{path}"
        and file.is_file()
    )


def is_partly_parsed_template(error: dict[str, Json], scanned: list[str]) -> bool:
    """Accept only the warning Semgrep's HTML parser always gives for Jinja tags."""
    kind = error.get("type")
    if (
        set(error) != {"code", "level", "message", "path", "spans", "type"}
        or not isinstance(kind, list)
        or len(kind) != 2
        or (kind[0], error["level"]) != ("PartialParsing", "warn")
        or whole_number(error, "code", 0) != 3
        or not text(error, "message")
    ):
        return False
    path = text(error, "path")
    locations = parse_locations(kind[1], "type", "path")
    return (
        is_scanned_template(path, scanned)
        and {location.path for location in locations} == {path}
        # Semgrep repeats every location in spans.
        and locations == parse_locations(error["spans"], "spans", "file")
    )


def parse_semgrep(report: Json) -> list[Finding]:
    root = as_object(report, "report")
    entries = as_object(root.get("paths"), "paths").get("scanned")
    if not isinstance(entries, list) or not entries:
        raise BadInputError("no files were scanned")
    scanned = [entry for entry in entries if isinstance(entry, str) and entry]
    if len(scanned) != len(entries):
        raise BadInputError("paths.scanned must hold only non-empty strings")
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
    if all(result.get("Class") == "secret" for result in results):
        raise BadInputError("no packages were scanned")
    findings: list[Finding] = []
    for result in results:
        target = text(result, "Target")
        kind = result.get("Class", "os-pkgs")
        if kind not in ("os-pkgs", "lang-pkgs", "secret"):
            raise BadInputError("a result has an unknown class")
        # Trivy lists secrets in results of their own, and gives none for an image without any.
        if (kind == "secret") != ("Secrets" in result) or (
            kind == "secret" and (not result["Secrets"] or "Vulnerabilities" in result)
        ):
            raise BadInputError("a secret result is incomplete")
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
                    secret=True,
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

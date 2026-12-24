"""scripts/scan.sh with a stand-in for Docker, so no scanner runs."""

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import gate
import pytest

from tests.gate.workspace import FIXTURES, Workspace

ROOT = Path(__file__).parents[2]
CANARY = "canary canary canary"
LAYERS: list[gate.Json] = [f"sha256:{digit * 64}" for digit in "abc"]
# Every command is noisy, and fails if $FAIL names it. "run" logs its arguments, then acts as
# Trivy: writes $RAW_REPORT and exits with $TRIVY_EXIT.
DOCKER = f"""#!/bin/sh
echo "{CANARY}" >&2
[ "$1" = "$FAIL" ] && exit 1
case $1 in
  run)
    echo "$@" >> "$DOCKER_LOG"
    cat "$RAW_REPORT"
    exit "$TRIVY_EXIT" ;;
  cp) echo '{{}}' > "$3" ;;
  *) echo "{CANARY}" ;;
esac
"""


class Scanner:
    """A copy of scan.sh in a repository of its own."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.log = root / "docker.log"
        self.raw = root / "raw.json"
        (root / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/scan.sh", root / "scripts")
        subprocess.run(["git", "init", "--quiet", root], check=True)
        for name in ("uv.lock", "pyproject.toml"):
            (root / name).touch()
        docker = root / "bin/docker"
        docker.parent.mkdir()
        docker.write_text(DOCKER, encoding="utf-8")
        docker.chmod(0o755)

    def run(
        self, scan: str, raw: str, trivy_exit: int = 0, fail: str = "", log: str = ""
    ) -> subprocess.CompletedProcess[str]:
        self.raw.write_text(raw, encoding="utf-8")
        return subprocess.run(
            ["bash", self.root / "scripts/scan.sh", scan],
            env={
                "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "DOCKER_LOG": str(self.log),
                "RAW_REPORT": str(self.raw),
                "TRIVY_EXIT": str(trivy_exit),
                "FAIL": fail,
                "SCAN_LOG": log,
            },
            capture_output=True,
            text=True,
        )

    def report(self, name: str) -> Path:
        return self.root / "reports" / name

    def image_findings(self) -> list[gate.Finding]:
        report = self.report("trivy-image.json").read_text(encoding="utf-8")
        return gate.parse_trivy(json.loads(report))


@pytest.fixture
def scanner(tmp_path: Path) -> Scanner:
    return Scanner(tmp_path / "repo")


def raw_image_report() -> str:
    """The image fixture, with text from the image everywhere Trivy 0.77.0 can put some."""
    report = gate.as_object(json.loads((FIXTURES / "trivy-image.json").read_text()), "report")
    report["ArtifactName"] = CANARY
    report["Metadata"] = {
        "OS": {"Family": "debian", "Name": CANARY},
        "ImageID": LAYERS[0],
        "DiffIDs": LAYERS,
        "ImageConfig": {
            "config": {"Env": [f"SETTING={CANARY}"]},
            "history": [{"created_by": f"RUN |1 SETTING={CANARY} /bin/sh -c true"}],
        },
    }
    for result in gate.as_objects(report["Results"], "Results"):
        result["Target"] = f"/app/{CANARY}"
        if "Vulnerabilities" in result:
            result["Packages"] = [{"Name": CANARY, "Layer": {"DiffID": LAYERS[0]}}]
        for vuln in gate.as_objects(result.get("Vulnerabilities", []), "Vulnerabilities"):
            vuln["PkgID"] = vuln["PkgPath"] = vuln["InstalledVersion"] = CANARY
            vuln["PkgIdentifier"] = {"PURL": CANARY}
            vuln["Layer"] = {"DiffID": LAYERS[0], "CreatedBy": CANARY}
        for secret in gate.as_objects(result.get("Secrets", []), "Secrets"):
            secret["Match"] = CANARY
            secret["Code"] = {"Lines": [{"Number": 2, "Content": CANARY, "Highlighted": CANARY}]}
            secret["Layer"] = {
                "DiffID": LAYERS[2],
                "CreatedBy": f"RUN |1 SETTING={CANARY} /bin/sh -c true",
            }
            secret["AddedByALaterTrivy"] = CANARY
    return json.dumps(report)


def image_report(*results: gate.Json, layers: gate.Json = LAYERS) -> str:
    """The given results in a report that is otherwise fit to store."""
    packages: gate.Json = {"Target": "a", "Class": "os-pkgs", "Type": "debian"}
    return json.dumps(
        {"Metadata": {"ImageID": LAYERS[0], "DiffIDs": layers}, "Results": [packages, *results]}
    )


def secret_result(**fields: gate.Json) -> gate.Json:
    secret: dict[str, gate.Json] = {
        "RuleID": "github-pat",
        "Severity": "CRITICAL",
        "StartLine": 7,
        "Layer": {"DiffID": LAYERS[1]},
    }
    return {"Target": f"/{CANARY}", "Class": "secret", "Secrets": [secret | fields]}


def package_result(**fields: gate.Json) -> gate.Json:
    vulnerability: dict[str, gate.Json] = {
        "VulnerabilityID": "CVE-2026-00000",
        "PkgName": "apt",
        "InstalledVersion": "1.0",
        "Severity": "HIGH",
        "Layer": {"DiffID": LAYERS[1]},
    }
    return {"Target": "a", "Class": "lang-pkgs", "Vulnerabilities": [vulnerability | fields]}


@pytest.mark.parametrize(
    ("scan", "scanners"), [("image", "--scanners vuln,secret "), ("deps", "--scanners vuln ")]
)
def test_only_the_image_is_searched_for_secrets(scanner: Scanner, scan: str, scanners: str) -> None:
    assert scanner.run(scan, raw_image_report()).returncode == 0
    assert scanners in scanner.log.read_text(encoding="utf-8")


def test_image_scan_does_not_reuse_cached_layers(scanner: Scanner) -> None:
    scanner.run("image", raw_image_report())
    assert "--cache-backend memory " in scanner.log.read_text(encoding="utf-8")


def test_secret_in_the_image_blocks_without_being_quoted(
    scanner: Scanner, workspace: Workspace, capfd: pytest.CaptureFixture[str]
) -> None:
    scan = scanner.run("image", raw_image_report())
    assert scan.returncode == 0
    stored = scanner.report("trivy-image.json").read_text(encoding="utf-8")
    assert "canary" not in stored + scan.stdout + scan.stderr

    workspace.write_report("trivy-image.json", stored)
    assert workspace.run() == 1
    assert "| block | high | trivy | `private-key` | `image layer 3:3` |" in workspace.output()
    assert "canary" not in workspace.output() + capfd.readouterr().out


def test_stripping_the_image_report_keeps_every_vulnerability(scanner: Scanner) -> None:
    raw = raw_image_report()
    assert scanner.run("image", raw).returncode == 0

    # Only text from the image changes: the path, and the installed version in the detail.
    expected = [
        replace(
            finding,
            path="image layer 3" if finding.line else "image layer 1",
            detail=finding.detail.replace(CANARY, "in the image"),
        )
        for finding in gate.parse_trivy(json.loads(raw))
    ]
    assert len(expected) > 1
    assert scanner.image_findings() == expected


def test_secret_outside_the_layers_is_placed_in_the_image_settings(scanner: Scanner) -> None:
    assert scanner.run("image", image_report(secret_result(Layer=None))).returncode == 0
    assert [finding.path for finding in scanner.image_findings()] == ["image settings"]


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("libdebconfclient0", "libdebconfclient0"),
        ("python3.13-minimal", "python3.13-minimal"),
        ("libstdc++6", "libstdc++6"),
        ("PyYAML", "PyYAML"),
        ("a1b2c3d4e5f6g7h8", "unusual-name"),
        ("two words", "unusual-name"),
        ("line\n", "unusual-name"),
        ("A" * 20, "unusual-name"),
        ("a-" * 40, "unusual-name"),
    ],
)
def test_only_ordinary_package_names_are_kept(scanner: Scanner, name: str, shown: str) -> None:
    assert scanner.run("image", image_report(package_result(PkgName=name))).returncode == 0
    [finding] = scanner.image_findings()
    assert finding.detail == f"{shown} in the image, no fix available"


def test_a_local_log_leads_from_a_finding_to_its_file(scanner: Scanner, tmp_path: Path) -> None:
    log = tmp_path / "scan.log"
    scan = scanner.run("image", raw_image_report(), log=str(log))
    assert scan.returncode == 0
    assert "canary" not in scan.stdout + scan.stderr
    assert f"image layer 3:3 private-key /app/{CANARY}\n" in log.read_text(encoding="utf-8")
    assert log.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("scan", ["secrets", "sast", "deps", "image", "dast"])
def test_a_finished_scan_hides_raw_output(scanner: Scanner, scan: str) -> None:
    done = scanner.run(scan, raw_image_report())
    assert done.returncode == 0
    assert "canary" not in done.stdout + done.stderr


@pytest.mark.parametrize(
    ("scan", "fail", "step"),
    [
        ("secrets", "run", "running the secrets scan"),
        ("sast", "run", "running the sast scan"),
        ("deps", "run", "running Trivy"),
        ("image", "build", "building the image"),
        ("image", "save", "saving the image"),
        ("image", "run", "running Trivy"),
        ("dast", "build", "building the image"),
        ("dast", "network", "starting the app"),
        ("dast", "run", "starting the app"),
        ("dast", "cp", "running ZAP"),
    ],
)
def test_a_failed_scan_names_the_step_and_hides_raw_output(
    scanner: Scanner, tmp_path: Path, scan: str, fail: str, step: str
) -> None:
    log = tmp_path / "scan.log"
    done = scanner.run(scan, raw_image_report(), fail=fail, log=str(log))
    assert done.returncode == 1
    assert "canary" not in done.stdout + done.stderr
    assert f"scan.sh: failed while {step}" in done.stderr
    assert f"SCAN_LOG=/tmp/scan.log scripts/scan.sh {scan}" in done.stderr
    assert CANARY in log.read_text(encoding="utf-8")
    assert list((scanner.root / "reports").iterdir()) == []


@pytest.mark.parametrize(
    ("raw", "trivy_exit"),
    [
        (raw_image_report(), 1),
        ("", 0),
        (f'{{"Results": "{CANARY}"', 0),
        (json.dumps({"Metadata": {"DiffIDs": LAYERS}, "Results": CANARY}), 0),
        (json.dumps({"Metadata": {"DiffIDs": LAYERS}, "Results": []}), 0),
        (json.dumps({"Metadata": {"DiffIDs": LAYERS}, "Results": [secret_result()]}), 0),
        (image_report({"Target": "a", "Class": "secret"}), 0),
        (image_report({"Target": "a", "Class": "secret", "Secrets": CANARY}), 0),
        (image_report({"Target": "a", "Class": "secret", "Secrets": []}), 0),
        (image_report({"Target": "a", "Class": "os-pkgs", "Secrets": [CANARY]}), 0),
        (image_report({"Target": "a", "Secrets": CANARY}), 0),
        (image_report({"Target": "a", "Class": CANARY}), 0),
        (image_report(secret_result(RuleID=None)), 0),
        (image_report(secret_result(RuleID=CANARY)), 0),
        (image_report(secret_result(Severity=CANARY)), 0),
        (image_report(secret_result(StartLine=CANARY)), 0),
        (image_report(secret_result(Layer={})), 0),
        (image_report(secret_result(Layer={"DiffID": CANARY})), 0),
        (image_report(package_result(VulnerabilityID=CANARY)), 0),
        (image_report(package_result(FixedVersion=[CANARY])), 0),
        (image_report(package_result(Layer=None)), 0),
        (image_report(layers=[CANARY]), 0),
        (image_report(layers=None), 0),
    ],
)
def test_image_report_that_cannot_be_trusted_is_not_stored(
    scanner: Scanner, raw: str, trivy_exit: int
) -> None:
    scan = scanner.run("image", raw, trivy_exit)
    assert scan.returncode == 1
    assert "canary" not in scan.stdout + scan.stderr
    # Not even as a leftover temporary file.
    assert list((scanner.root / "reports").iterdir()) == []


def test_dependency_report_is_stored_unchanged(scanner: Scanner) -> None:
    raw = (FIXTURES / "trivy-deps.json").read_text(encoding="utf-8")
    assert scanner.run("deps", raw).returncode == 0
    assert scanner.report("trivy-deps.json").read_text(encoding="utf-8") == raw

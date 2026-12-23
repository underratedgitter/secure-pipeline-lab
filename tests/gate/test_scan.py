"""scripts/scan.sh with a stand-in for Docker, so no scanner runs."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import gate
import pytest

from tests.gate.workspace import FIXTURES, Workspace

ROOT = Path(__file__).parents[2]
CANARY = "canary canary canary"
# Logs its arguments, then acts as Trivy: writes $RAW_REPORT and exits with $TRIVY_EXIT.
DOCKER = """#!/bin/sh
[ "$1" = run ] || exit 0
echo "$@" >> "$DOCKER_LOG"
cat "$RAW_REPORT"
exit "$TRIVY_EXIT"
"""


class Scanner:
    """A copy of scan.sh in a repository of its own."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.log = root / "docker.log"
        self.raw = root / "raw.json"
        (root / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/scan.sh", root / "scripts")
        for name in ("uv.lock", "pyproject.toml"):
            (root / name).touch()
        docker = root / "bin/docker"
        docker.parent.mkdir()
        docker.write_text(DOCKER, encoding="utf-8")
        docker.chmod(0o755)

    def run(self, scan: str, raw: str, trivy_exit: int = 0) -> subprocess.CompletedProcess[str]:
        self.raw.write_text(raw, encoding="utf-8")
        return subprocess.run(
            ["bash", self.root / "scripts/scan.sh", scan],
            env={
                "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "DOCKER_LOG": str(self.log),
                "RAW_REPORT": str(self.raw),
                "TRIVY_EXIT": str(trivy_exit),
            },
            capture_output=True,
            text=True,
        )

    def report(self, name: str) -> Path:
        return self.root / "reports" / name


@pytest.fixture
def scanner(tmp_path: Path) -> Scanner:
    return Scanner(tmp_path / "repo")


def raw_image_report() -> str:
    """The image fixture, plus every place where Trivy 0.77.0 was seen to quote the image."""
    report = gate.as_object(json.loads((FIXTURES / "trivy-image.json").read_text()), "report")
    report["Metadata"] = {
        "OS": {"Family": "debian", "Name": "12.15"},
        "ImageID": "sha256:0123",
        "ImageConfig": {
            "config": {"Env": [f"SETTING={CANARY}"]},
            "history": [{"created_by": f"RUN |1 SETTING={CANARY} /bin/sh -c true"}],
        },
    }
    for result in gate.as_objects(report["Results"], "Results"):
        for secret in gate.as_objects(result.get("Secrets", []), "Secrets"):
            secret["Match"] = CANARY
            secret["Code"] = {"Lines": [{"Number": 2, "Content": CANARY, "Highlighted": CANARY}]}
            secret["Layer"] = {"CreatedBy": f"RUN |1 SETTING={CANARY} /bin/sh -c true"}
            secret["AddedByALaterTrivy"] = CANARY
    return json.dumps(report)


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
    assert "| block | high | trivy | `private-key` | `/app/settings.ini:3` |" in workspace.output()
    assert "canary" not in workspace.output() + capfd.readouterr().out


def test_stripping_the_image_report_keeps_every_vulnerability(scanner: Scanner) -> None:
    scanner.run("image", raw_image_report())
    raw = json.loads(raw_image_report())
    stored = json.loads(scanner.report("trivy-image.json").read_text(encoding="utf-8"))
    assert gate.parse_trivy(stored) == gate.parse_trivy(raw)


def test_dependency_report_is_stored_unchanged(scanner: Scanner) -> None:
    raw = (FIXTURES / "trivy-deps.json").read_text(encoding="utf-8")
    assert scanner.run("deps", raw).returncode == 0
    assert scanner.report("trivy-deps.json").read_text(encoding="utf-8") == raw


@pytest.mark.parametrize(
    ("raw", "trivy_exit"),
    [
        (raw_image_report(), 1),
        ("", 0),
        (f'{{"Results": "{CANARY}"', 0),
        (json.dumps({"Metadata": {}, "Results": CANARY}), 0),
        (json.dumps({"Metadata": {}, "Results": [{"Target": "a", "Secrets": CANARY}]}), 0),
        (json.dumps({"Metadata": {}, "Results": []}), 0),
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

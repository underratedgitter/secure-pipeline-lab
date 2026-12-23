import json
import shutil
from pathlib import Path

import gate

FIXTURES = Path(__file__).parent / "fixtures"
CLEAN_TRIVY: gate.Json = {"SchemaVersion": 2, "Results": [{"Target": "uv.lock"}]}
CLEAN_REPORTS: dict[str, gate.Json] = {
    "gitleaks.json": [],
    "semgrep.json": {"results": [], "errors": [], "paths": {"scanned": ["src/app.py"]}},
    "trivy-deps.json": CLEAN_TRIVY,
    "trivy-image.json": CLEAN_TRIVY,
    "zap.json": {"site": [{"@name": "http://ledgerline-scan:8000", "alerts": []}]},
}


class Workspace:
    """Reports and a policy on disk. Every report starts clean, in enforce mode."""

    def __init__(self, root: Path) -> None:
        self.reports = root / "reports"
        self.policy = root / "policy.toml"
        self.summary = root / "summary.md"
        self.reports.mkdir()
        for name, report in CLEAN_REPORTS.items():
            self.write_report(name, json.dumps(report))
        self.write_policy()

    def write_report(self, name: str, content: str) -> None:
        (self.reports / name).write_text(content, encoding="utf-8")

    def use_fixture(self, name: str, old: str = "", new: str = "") -> None:
        """Install a fixture, optionally with one piece of its text replaced."""
        shutil.copy(FIXTURES / name, self.reports / name)
        if old:
            content = (FIXTURES / name).read_text(encoding="utf-8")
            assert old in content
            self.write_report(name, content.replace(old, new))

    def write_policy(
        self,
        *,
        mode: str = "enforce",
        block: str = '["critical", "high"]',
        warn: str = '["medium"]',
        ignore_unfixed: str = "true",
        extra: str = "",
    ) -> None:
        self.policy.write_text(
            f'[gate]\nmode = "{mode}"\nblock = {block}\nwarn = {warn}\n'
            f"ignore_unfixed = {ignore_unfixed}\n{extra}",
            encoding="utf-8",
        )

    def run(self) -> int:
        return gate.main(
            [
                f"--reports={self.reports}",
                f"--policy={self.policy}",
                f"--summary={self.summary}",
            ]
        )

    def output(self) -> str:
        return self.summary.read_text(encoding="utf-8")

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[2]


def bash(command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", "-c", command], cwd=ROOT, capture_output=True, text=True)


def test_walkthrough_blocks_as_the_readme_shows() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    walkthrough = readme.partition("\n## See it block something\n")[2]
    blocks = re.findall(r"^```\w+\n(.*?)^```$", walkthrough, re.MULTILINE | re.DOTALL)
    # The first block is the clone.
    commands, expected = blocks[1:3]

    # On its own first, because the echo after it hides the gate's exit code.
    gate = bash(commands.splitlines()[0])
    assert gate.returncode == 1, gate.stderr
    assert "**BLOCKED: 2 blocking finding(s)**" in gate.stdout

    assert bash(commands).stdout == expected

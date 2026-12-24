import re
import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
README = (ROOT / "README.md").read_text(encoding="utf-8")
CLONE = """\
git clone https://github.com/underratedgitter/secure-pipeline-lab.git
cd secure-pipeline-lab
"""
GATE = (
    "uv run --no-project python security/gate.py"
    " --reports examples/blocked --policy security/policy.toml"
)
ECHO = 'echo "exit code: $?"'


def check_walkthrough(readme: str) -> None:
    """Run the fixed gate command, never README text, once the README matches it."""
    start, end = "\n## See it block something\n", "\n## The planted flaws\n"
    section = readme.partition(start)[2].partition(end)[0]
    fence = re.compile(r"^```([^\n]*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
    blocks = fence.findall(section)
    assert blocks[:-1] == [("sh", CLONE), ("sh", f"{GATE}\n{ECHO}\n")], "unexpected commands"
    # Markdown also allows indented and ~~~ fences, which the pattern above does not read.
    assert not re.search("```|~~~", fence.sub("", section)), "unexpected commands"
    language, expected = blocks[-1]
    assert language == "text"

    gate = subprocess.run(shlex.split(GATE), cwd=ROOT, capture_output=True, text=True)
    assert gate.returncode == 1, gate.stderr
    assert "**BLOCKED: 2 blocking finding(s)**" in gate.stdout
    assert f"{gate.stdout}exit code: {gate.returncode}\n" == expected


def test_walkthrough_blocks_as_the_readme_shows() -> None:
    check_walkthrough(README)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (ECHO, f"{ECHO}\ntrue"),
        (GATE, f"true\n{GATE}"),
        (GATE, f"{GATE}; true"),
        (GATE, GATE.replace("examples/blocked", "reports")),
        (ECHO, "echo 'exit code: 1'"),
        (CLONE, f"{CLONE}true\n"),
        ("```text\n", "```sh\ntrue\n```\n\n```text\n"),
        ("```text\n", "~~~sh\ntrue\n~~~\n\n```text\n"),
        ("```text\n", "  ```sh\n  true\n  ```\n\n```text\n"),
    ],
)
def test_other_commands_in_the_walkthrough_fail_without_running(
    monkeypatch: pytest.MonkeyPatch, old: str, new: str
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a command was run")

    monkeypatch.setattr(subprocess, "run", refuse)
    assert README.count(old) == 1
    with pytest.raises(AssertionError, match="unexpected commands"):
        check_walkthrough(README.replace(old, new))

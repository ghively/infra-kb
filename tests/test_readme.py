import contextlib
import io
import shlex
import tempfile
import unittest
from pathlib import Path

from infra_kb.ask import answer, render
from infra_kb.cli import EXAMPLE_QUESTION, main
from infra_kb.store import REPO_ROOT
from tests.helpers import kb


class ReadmeTests(unittest.TestCase):
    def test_readme_example_matches_real_output(self):
        """The README promises the example is printed exactly as the demo prints it."""
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(EXAMPLE_QUESTION, readme)
        block = readme.split("The answer, exactly as the demo prints it:", 1)[1].split("```")[1]
        k = kb()
        output = render(answer(k, EXAMPLE_QUESTION), k.as_of).splitlines()
        for line in block.strip("\n").splitlines():
            if line.strip() in ("", "..."):
                continue
            with self.subTest(line=line):
                self.assertIn(line, output)


def ab_cases(mode: str) -> list[tuple[list[str], list[str]]]:
    """The A or B commands in the README's A/B section, with the output lines it shows for each."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("### A/B:", 1)[1].split("\n## ", 1)[0]
    cases = []
    for block in section.split("```")[1::2]:
        current = None
        for line in block.splitlines():
            if line[:5] in ("A  $ ", "B  $ "):
                current = None
                if line[0] == mode:
                    argv = shlex.split(line[5:])
                    assert argv[:3] == ["python3", "-m", "infra_kb"], line
                    current = (argv[3:], [])
                    cases.append(current)
            elif current is not None and line.strip():
                current[1].append(line[3:])
    return cases


def check_ab(test: unittest.TestCase, mode: str) -> None:
    """Run each command for real and find every README line in its output."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for argv, expected in ab_cases(mode):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main(["--db", str(Path(tmp) / f"{mode}.sqlite"), *argv])
            lines = out.getvalue().splitlines()
            for want in expected:
                with test.subTest(command=" ".join(argv), line=want):
                    if want.endswith("  ..."):
                        prefix = want[: -len("  ...")]
                        test.assertTrue(any(l.startswith(prefix) for l in lines), lines)
                    else:
                        test.assertIn(want, lines)


class ReadmeABTests(unittest.TestCase):
    def test_standard_side_of_the_ab_section_matches_real_output(self):
        cases = ab_cases("A")
        self.assertEqual(len(cases), 9)
        check_ab(self, "A")


if __name__ == "__main__":
    unittest.main()

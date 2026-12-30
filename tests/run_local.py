"""Run the local regression suites without dispatching GitHub Actions."""
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def main():
    node = shutil.which("node")
    if not node:
        print("로컬 화면 테스트에 Node.js 22가 필요합니다.", file=sys.stderr)
        return 1

    for command in (
        [node, "--test", "tests/test_web_state.js", "tests/test_release_ui.cjs"],
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"],
    ):
        result = subprocess.run(command, cwd=ROOT)
        if result.returncode:
            return result.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())

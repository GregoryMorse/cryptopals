"""Install the pinned Manim project and the repository's Python environment."""

import argparse
import sys

from _common import ROOT, entrypoint, run, tool_environment, venv_python


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-lean", action="store_true", help="Skip Lean installation"
    )
    args = parser.parse_args()
    run(["git", "submodule", "update", "--init", "vendor/manim"])
    if not venv_python().is_file():
        run([sys.executable, "-m", "venv", ROOT / ".venv"])
    run(
        [
            venv_python(),
            "-m",
            "pip",
            "install",
            "-e",
            "vendor/manim",
            "-e",
            ".[video,dev]",
        ]
    )
    if not args.skip_lean:
        toolchain = (
            (ROOT / "lean" / "lean-toolchain").read_text(encoding="utf-8").strip()
        )
        run(["elan", "toolchain", "install", toolchain], env=tool_environment())
    run([venv_python(), "-m", "manimext", "doctor"])


if __name__ == "__main__":
    entrypoint(main)

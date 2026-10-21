"""Launch the film tools with the local virtual environment on any platform."""

import sys

from _common import entrypoint, python, run

EPISODE_COMMANDS = {
    "plan",
    "execute",
    "thumbnail",
    "render",
    "review-pack",
    "review",
    "export",
    "deliver",
    "transcribe",
}


def main():
    args = sys.argv[1:] or ["start"]
    if args[0] in EPISODE_COMMANDS and (len(args) == 1 or args[1].startswith("-")):
        args.insert(1, "1.1")
    run([python(), "-m", "manimext", *args])


if __name__ == "__main__":
    entrypoint(main)

"""Capture and validate source-backed terminal output from a plan's commands."""

import json
import os
import subprocess
import sys
from pathlib import Path

from manimext.production import file_hash, output_dir, tool_environment


def result_path(plan):
    return output_dir(plan) / "terminal-results.json"


def source_hashes(plan, language):
    return {
        name: file_hash(plan.root / name) for name in plan.programs[language]["sources"]
    }


def capture_programs(plan):
    if not plan.programs:
        raise ValueError("The video plan has no terminal programs")
    env = tool_environment()
    env.update(
        {
            key: str(plan.root / value)
            for key, value in plan.presentation.get("tool_environment", {}).items()
        }
    )
    paths = [
        str((plan.root / Path(value).expanduser()).resolve())
        for value in plan.presentation.get("tool_paths", [])
    ]
    env["PATH"] = os.pathsep.join(paths + [env.get("PATH", "")])
    records = {}
    for language, spec in plan.programs.items():
        command = [
            part.format(python=sys.executable, workspace=plan.root)
            for part in spec["command"]
        ]
        result = subprocess.run(
            command,
            cwd=plan.root / spec.get("cwd", "."),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise ValueError(
                f"{language} command failed (exit {result.returncode}): {detail}"
            )
        expected = spec["expected_stdout"].strip()
        if result.stdout.strip() != expected:
            raise ValueError(
                f"{language} printed a different result: {result.stdout!r}"
            )
        records[language] = {
            "stdout": result.stdout.strip(),
            "exit_code": result.returncode,
            "sources": source_hashes(plan, language),
            "command": command,
        }
    result_path(plan).write_text(json.dumps(records, indent=2), encoding="utf-8")
    return records


def load_result(plan, language):
    path = result_path(plan)
    instruction = (
        f"Run python -m manimext execute {plan.episode} to verify the terminal output."
    )
    if not path.is_file():
        raise ValueError(instruction)
    result = json.loads(path.read_text(encoding="utf-8"))[language]
    if (
        result.get("exit_code") != 0
        or result.get("stdout") != plan.programs[language]["expected_stdout"].strip()
        or result.get("sources") != source_hashes(plan, language)
    ):
        raise ValueError(instruction)
    return result


if __name__ == "__main__":
    from manimext.plan import load_plan

    plan = load_plan(sys.argv[1])
    capture_programs(plan)
    print(f"{plan.episode}: all declared terminal programs verified.")

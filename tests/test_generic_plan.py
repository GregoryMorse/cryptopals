"""Exercise a plan outside the Cryptopals tree and arbitrary delivery names."""

import json
from dataclasses import replace

import pytest

from manimext.executions import capture_programs, load_result
from manimext.plan import load_plan
from manimext.publishing import delivery_files


def test_external_plan_commands_use_its_workspace_and_detect_stale_sources(tmp_path):
    source = tmp_path / "demo.py"
    source.write_text('print("a standalone programming film")', encoding="utf-8")
    plan_file = tmp_path / "DemoPlan.py"
    plan_file.write_text(
        "from manimext.plan import Cue, VideoPlan\n"
        "PLAN = VideoPlan(episode='demo', artifact_stem='DemoFilm',\n"
        f"workspace={str(tmp_path)!r},\n"
        "title='A programming lesson', author='Author', scene='DemoScene',\n"
        "source_file='demo.py', description='', tags=(), links={},\n"
        "thumbnail={}, pronunciation={}, publication={},\n"
        "cues=(Cue('intro', 'Opening', 3, 'A short example.', ''),),\n"
        "programs={'python': {'command': ['{python}', 'demo.py'],\n"
        "'sources': ['demo.py'], 'expected_stdout': "
        "'a standalone programming film'}})\n",
        encoding="utf-8",
    )
    plan = load_plan(str(plan_file))
    assert plan.root == tmp_path.resolve()
    capture_programs(plan)
    assert load_result(plan, "python")["stdout"] == "a standalone programming film"
    assert json.loads((tmp_path / "outputs/demo/terminal-results.json").read_text())
    source.write_text('print("edited")', encoding="utf-8")
    with pytest.raises(ValueError, match="verify"):
        load_result(plan, "python")
    with pytest.raises(ValueError, match="different result"):
        capture_programs(plan)


def test_artifact_names_are_plan_driven_and_path_safe():
    plan = replace(load_plan("1.2"), episode="demo", artifact_stem="CustomFilm")
    files = delivery_files(plan)
    assert "CustomFilm.mp4" in files and "CustomFilm.en.srt" in files
    assert "YouTube1_1.mp4" not in files and "YouTube1_2.mp4" not in files
    for name in ("../escape", "/absolute", "folder/name"):
        with pytest.raises(ValueError, match="safe filenames"):
            replace(plan, artifact_stem=name)


def test_declared_command_failure_reports_its_stderr(tmp_path):
    spec = {
        "command": [
            "{python}",
            "-c",
            "import sys; sys.stderr.write('missing dependency'); sys.exit(7)",
        ],
        "sources": [],
        "expected_stdout": "",
    }
    plan = replace(
        load_plan("1.2"),
        workspace=str(tmp_path),
        presentation={},
        programs={"demo": spec},
    )
    with pytest.raises(ValueError, match=r"exit 7.*missing dependency"):
        capture_programs(plan)

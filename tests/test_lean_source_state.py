"""Source-state checks for offline Lean packages."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_lean_source_state as state  # noqa: E402


@pytest.mark.parametrize(
    ("head", "diff", "extra", "error"),
    [
        ("other", b"", b"", "Wrong revision"),
        ("version", b"Model.lean\0", b"", "Changed package"),
        ("version", b"", b"New.lean\0", "Untracked"),
    ],
)
def test_inconsistent_dependency(tmp_path, monkeypatch, head, diff, extra, error):
    item = {"name": "example", "rev": "version", "type": "git"}
    root = tmp_path.resolve()
    repo = root / "example"
    repo.mkdir()

    def fake_git(path, command, *args):
        assert path == repo
        if command == "rev-parse":
            return (str(repo) if args[0] == "--show-toplevel" else head).encode()
        return {"diff": diff, "ls-files": extra}[command]

    monkeypatch.setattr(state, "git", fake_git)
    with pytest.raises(ValueError, match=error):
        state.package_state(root, item)


def test_rc3_patch_is_the_only_allowed_mathlib_change(tmp_path, monkeypatch):
    item = {"name": "mathlib", "rev": "version", "type": "git"}
    root = tmp_path.resolve()
    repo = root / "mathlib"
    target = repo / state.ALIAS_FILE
    target.parent.mkdir(parents=True)
    old = b"before\n" + state.typetags.ALIAS + b"after\n"
    new = b"before\nafter\n"
    monkeypatch.setattr(
        state.typetags, "ORIGINAL_SHA256", state.sha256(old).hexdigest()
    )
    monkeypatch.setattr(state.typetags, "PATCHED_SHA256", state.sha256(new).hexdigest())

    def fake_git(path, command, *args):
        if command == "rev-parse":
            return (str(repo) if args[0] == "--show-toplevel" else "version").encode()
        return {
            "diff": state.ALIAS_FILE.encode() + b"\0",
            "ls-files": b"",
            "show": old,
        }[command]

    monkeypatch.setattr(state, "git", fake_git)
    target.write_bytes(new)
    assert state.package_state(root, item)["changes"] == [state.ALIAS_FILE]
    target.write_bytes(new + b"extra\n")
    with pytest.raises(ValueError, match="Unexpected TypeTags edit"):
        state.package_state(root, item)

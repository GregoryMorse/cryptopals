"""The remote proof bundle must not overwrite or escape its isolated directory."""

import hashlib
import io
import json
import tarfile
import tomllib

import pytest

from scripts import check_curve_order59_remote as remote


def test_snapshot_rejects_changed_proof_source(tmp_path):
    proof = tmp_path / "proof.lean"
    proof.write_text("example : True := trivial\n", encoding="utf-8")
    snapshot = {
        "toolchain": remote.TOOLCHAIN,
        "files": {"proof.lean": hashlib.sha256(proof.read_bytes()).hexdigest()},
        "generatedFiles": {},
    }
    (tmp_path / "curve-order59-snapshot.json").write_text(json.dumps(snapshot))
    remote.verify_snapshot(tmp_path)
    proof.write_text("example : False := by sorry\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Source snapshot changed"):
        remote.verify_snapshot(tmp_path)


def test_launch_refuses_existing_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(remote.platform, "system", lambda: "Linux")
    monkeypatch.setattr(remote.Path, "home", lambda: tmp_path)
    prior = tmp_path / "curve-order59-existing"
    prior.mkdir()
    marker = prior / "keep.txt"
    marker.write_text("existing result")
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        remote.launch(str(tmp_path / "not-needed.tar.gz"), prior.name)
    assert marker.read_text() == "existing result"


@pytest.mark.parametrize("symbolic_link", (False, True))
def test_archive_cannot_escape_staging_directory(tmp_path, monkeypatch, symbolic_link):
    monkeypatch.setattr(remote.platform, "system", lambda: "Linux")
    monkeypatch.setattr(remote.Path, "home", lambda: tmp_path)
    archive = tmp_path / "unsafe.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        member = tarfile.TarInfo("../outside.txt" if not symbolic_link else "link")
        if symbolic_link:
            member.type = tarfile.SYMTYPE
            member.linkname = "../outside.txt"
            bundle.addfile(member)
        else:
            member.size = 4
            bundle.addfile(member, io.BytesIO(b"data"))
    with pytest.raises(ValueError, match="archive member"):
        remote.launch(str(archive), "curve-order59-rejected")
    assert not (tmp_path / "outside.txt").exists()


def test_focused_configuration_preserves_dependencies_and_memory_caps():
    original = '''name = "example"
weakLeanArgs = ["-M", "4096"]
defaultTargets = ["A", "Unrelated"]
[[lean_lib]]
name = "A"
weakLeanArgs = ["-M", "2048"]
needs = ["RequiredAudit"]
[[lean_lib]]
name = 'RequiredAudit'
weakLeanArgs = ["-M", "3072"]
[[lean_lib]]
name = "Unrelated"
'''
    focused = tomllib.loads(remote.focused_configuration(original, ["A"], ["A"]))
    assert focused["weakLeanArgs"] == ["-M", "4096"]
    assert focused["defaultTargets"] == ["A"]
    assert focused["lean_lib"] == tomllib.loads(original)["lean_lib"][:2]

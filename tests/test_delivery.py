from dataclasses import replace

import pytest

from manimext.delivery import latest_take, upload_fields, write_upload_page
from manimext.plan import load_plan
from manimext.production import plan_hash


def test_upload_page_preserves_copy_fields_and_reports_missing_captions(tmp_path):
    plan = load_plan("1.1")
    write_upload_page(plan, tmp_path, "YouTube1_1.mp4")
    page = (tmp_path / "UPLOAD.html").read_text(encoding="utf-8")
    assert page.startswith("<!doctype html>")
    assert "Captions are pending" in page
    assert 'data-copy="description"' in page
    assert "https://www.rfc-editor.org/info/rfc4648/" in page
    assert "00:00 Same bytes." in page
    assert (tmp_path / "title.txt").read_text(encoding="utf-8") == plan.title
    assert (tmp_path / "description.txt").read_text(
        encoding="utf-8"
    ) == plan.youtube_description()
    assert "<textarea" in page and "C#" in page


@pytest.mark.parametrize(
    "change",
    [
        {"title": "x" * 101},
        {"description": "x" * 5001},
        {"title": "bad <title>"},
        {"tags": ("x" * 501,)},
    ],
)
def test_invalid_upload_fields_fail_before_encoding(change):
    with pytest.raises(ValueError):
        upload_fields(replace(load_plan("1.1"), **change))


def test_latest_take_skips_a_newer_incompatible_script(tmp_path, monkeypatch):
    import json

    import manimext.delivery as delivery

    monkeypatch.setattr(delivery, "output_dir", lambda _: tmp_path)
    folder = tmp_path / "takes"
    folder.mkdir()
    plan = load_plan("1.1")
    for name, revision in [
        ("20261004-old", plan_hash(plan)),
        ("20261005-new", "other"),
    ]:
        (folder / f"{name}.wav").write_bytes(b"audio")
        (folder / f"{name}.json").write_text(json.dumps({"plan_sha256": revision}))
    assert latest_take(plan).name == "20261004-old.wav"

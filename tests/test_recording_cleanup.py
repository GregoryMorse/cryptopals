"""Destructive retake cleanup must preserve shared clips, live jobs and final cuts."""

import json
import threading

import pytest

from manimext.cleanup import RecordingCleanup
from manimext.plan import load_plan
from manimext.production import plan_hash
from manimext.publishing import DeliveryJobs

OLD = "20261006T100000Z-aaaaaaaa"
NEW = "20261006T110000Z-bbbbbbbb"
FINAL = "20261005T172615Z-ad755530"
OWNER = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"
GEN = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
NEXT_GEN = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


@pytest.fixture
def store(tmp_path):
    folder = tmp_path / "episode"
    (folder / "takes").mkdir(parents=True)
    deliveries = DeliveryJobs(load_plan("1.1"), folder)
    cleanup = RecordingCleanup(folder, deliveries)
    try:
        yield cleanup, deliveries, folder
    finally:
        deliveries.close()


def camera(folder, number):
    name = f"camera-{number:032x}.webm"
    (folder / "takes" / name).write_bytes(b"camera data")
    return name


def take(folder, name, clips=()):
    (folder / "takes" / (name + ".wav")).write_bytes(b"saved audio")
    data = {
        "plan_sha256": plan_hash(load_plan("1.1")),
        "camera": {
            "enabled": True,
            "clips": [
                {"file": clip, "media_start": 0, "media_end": 10} for clip in clips
            ],
        },
    }
    (folder / "takes" / (name + ".json")).write_text(json.dumps(data))
    return data


def draft(folder, name, parent="deliveries"):
    path = folder / parent / name / "nested"
    path.mkdir(parents=True)
    (path / "scratch.txt").write_text("obsolete")
    return path.parent


def update(cleanup, action, **options):
    return cleanup.update(
        {"owner": OWNER, "generation": GEN, "action": action, **options}
    )


def test_chapter_retake_deletes_replaced_data_but_keeps_shared_clip(store):
    cleanup, _, folder = store
    shared, discarded, replacement = [camera(folder, n) for n in range(3)]
    take(folder, OLD, [shared, discarded])
    draft(folder, OLD)
    draft(folder, OLD, "transcriptions")
    renders = folder / "renders" / "source.mp4"
    renders.parent.mkdir()
    renders.write_bytes(b"animation template")
    result = update(
        cleanup, "retake", supersedes=OLD, clips=[shared, replacement], settled=True
    )
    assert result["files"] == 5
    assert not (folder / "takes" / (OLD + ".wav")).exists()
    assert not (folder / "takes" / (OLD + ".json")).exists()
    assert not (folder / "takes" / discarded).exists()
    assert (folder / "takes" / shared).exists()
    assert (folder / "takes" / replacement).exists()
    assert not (folder / "deliveries" / OLD).exists()
    assert not (folder / "transcriptions" / OLD).exists()
    assert renders.read_bytes() == b"animation template"


def test_full_retake_clears_old_files_protects_final_and_another_tab(store):
    cleanup, _, folder = store
    old_clip, final_clip, other_clip, new_clip = [camera(folder, n) for n in range(4)]
    take(folder, OLD, [old_clip])
    take(folder, FINAL, [final_clip])
    take(folder, NEW, [other_clip])
    draft(folder, OLD)
    final = draft(folder, FINAL + "-captions-12345678")
    (final / "YouTube1_1.mp4").write_bytes(b"published cut")
    # An open second tab pins its saved session and unsaved camera footage.
    cleanup.update(
        {
            "owner": OTHER,
            "generation": GEN,
            "take": NEW,
            "clips": [other_clip],
            "settled": True,
        }
    )
    # A new upload can finish before the browser's fresh-take request arrives.
    cleanup.uploaded(OWNER, NEXT_GEN, new_clip)
    result = cleanup.update({"owner": OWNER, "generation": NEXT_GEN, "action": "fresh"})
    assert result["deferred"] == 1
    assert not (folder / "takes" / old_clip).exists()
    assert not (folder / "takes" / (OLD + ".wav")).exists()
    assert (folder / "takes" / (FINAL + ".wav")).exists()
    assert (folder / "takes" / final_clip).exists()
    assert (folder / "takes" / (NEW + ".wav")).exists()
    assert (folder / "takes" / other_clip).exists()
    assert (folder / "takes" / new_clip).exists()
    assert (final / "YouTube1_1.mp4").read_bytes() == b"published cut"
    cleanup.update({"owner": OTHER, "generation": GEN, "action": "release"})
    assert not (folder / "takes" / (NEW + ".wav")).exists()
    assert not (folder / "takes" / other_clip).exists()


def test_saving_replaces_previous_sessions_only_after_new_one_exists(store):
    cleanup, _, folder = store
    shared, old_only = camera(folder, 1), camera(folder, 2)
    take(folder, OLD, [shared, old_only])
    take(folder, NEW, [shared])
    update(cleanup, "save", take=NEW, clips=[shared], settled=True)
    assert (folder / "takes" / (NEW + ".wav")).exists()
    assert (folder / "takes" / (NEW + ".json")).exists()
    assert not (folder / "takes" / (OLD + ".wav")).exists()
    assert (folder / "takes" / shared).exists()
    assert not (folder / "takes" / old_only).exists()


@pytest.mark.parametrize("manager", ["export", "transcription"])
def test_active_job_defers_cleanup_until_worker_completion(store, manager):
    cleanup, deliveries, folder = store
    clip = camera(folder, 1)
    take(folder, OLD, [clip])
    jobs = deliveries if manager == "export" else deliveries.transcription
    job = jobs.job(OLD)
    job.update(status="running")
    result = update(cleanup, "fresh")
    assert result["deferred"] == 1
    assert (folder / "takes" / (OLD + ".wav")).exists()
    assert (folder / "takes" / clip).exists()
    job.update(status="cancelled")
    jobs.on_complete()
    assert not (folder / "takes" / (OLD + ".wav")).exists()
    assert not (folder / "takes" / clip).exists()


def test_completed_export_keeps_its_original_take_and_footage(store):
    cleanup, deliveries, folder = store
    clip = camera(folder, 1)
    take(folder, OLD, [clip])
    job = deliveries.job(OLD)
    job.update(status="running")
    update(cleanup, "fresh")
    final = draft(folder, OLD)
    (final / "YouTube1_1.mp4").write_bytes(b"finished")
    job.update(status="ready")
    deliveries.on_complete()
    assert (folder / "takes" / (OLD + ".wav")).exists()
    assert (folder / "takes" / clip).exists()


def test_failed_save_allocation_is_protected_until_transaction_finishes(store):
    cleanup, _, folder = store
    take(folder, OLD)
    (folder / "takes" / (NEW + ".wav")).write_bytes(b"upload in progress")
    cleanup.pending_takes.add(NEW)
    update(cleanup, "fresh")
    assert (folder / "takes" / (NEW + ".wav")).exists()
    cleanup.pending_takes.remove(NEW)
    cleanup.collect()
    assert not (folder / "takes" / (NEW + ".wav")).exists()


def test_finished_delivery_metadata_protects_camera_without_raw_manifest(store):
    cleanup, _, folder = store
    needed, garbage = camera(folder, 1), camera(folder, 2)
    data = take(folder, FINAL, [needed])
    (folder / "takes" / (FINAL + ".json")).unlink()
    final = draft(folder, FINAL)
    (final / "YouTube1_1.mp4").write_bytes(b"published")
    (final / "delivery.json").write_text(json.dumps(data))
    update(cleanup, "fresh")
    assert (folder / "takes" / needed).exists()
    assert not (folder / "takes" / garbage).exists()


def test_unreadable_retained_session_preserves_camera_footage(store):
    cleanup, _, folder = store
    clip = camera(folder, 1)
    take(folder, FINAL, [clip])
    (folder / "takes" / (FINAL + ".json")).write_text("broken JSON")
    final = draft(folder, FINAL)
    (final / "YouTube1_1.mp4").write_bytes(b"published")
    result = update(cleanup, "fresh")
    assert result["warnings"]
    assert (folder / "takes" / clip).exists()


def test_partial_encoder_output_is_removed_as_a_draft(store):
    cleanup, _, folder = store
    take(folder, OLD)
    path = draft(folder, OLD)
    (path / "captions.pending.mp4").write_bytes(b"incomplete encoder output")
    update(cleanup, "fresh")
    assert not path.exists()


def test_late_upload_and_late_sync_cannot_resurrect_closed_tab(store):
    cleanup, _, folder = store
    update(cleanup, "fresh")
    update(cleanup, "release")
    clip = camera(folder, 1)
    cleanup.uploaded(OWNER, GEN, clip)
    update(cleanup, "retain", clips=[clip])
    assert OWNER not in cleanup.owners
    assert not (folder / "takes" / clip).exists()


def test_cleanup_never_follows_links_or_deletes_other_output_folders(store, tmp_path):
    cleanup, _, folder = store
    outside = tmp_path / "other-episode"
    outside.mkdir()
    important = outside / "keep.txt"
    important.write_text("untouched")
    (folder / "deliveries").mkdir()
    linked = folder / "deliveries" / OLD
    try:
        linked.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires Windows developer mode")
    take(folder, OLD)
    result = update(cleanup, "fresh")
    assert result["warnings"]
    assert important.read_text() == "untouched"
    assert linked.is_symlink()
    with pytest.raises(ValueError):
        cleanup.safe(outside / "keep.txt")


@pytest.mark.parametrize(
    "change",
    [
        {"clips": ["../other/camera.webm"]},
        {"take": "../outside"},
        {"owner": "../bad"},
        {"generation": None},
        {"action": "delete-folder"},
    ],
)
def test_invalid_cleanup_request_leaves_files_untouched(store, change):
    cleanup, _, folder = store
    clip = camera(folder, 1)
    take(folder, OLD, [clip])
    with pytest.raises(ValueError):
        cleanup.update({"owner": OWNER, "generation": GEN, "action": "fresh", **change})
    assert (folder / "takes" / clip).exists()
    assert (folder / "takes" / (OLD + ".wav")).exists()


def test_job_submission_is_serialized_with_deletion(store):
    cleanup, deliveries, folder = store
    take(folder, OLD)
    errors = []
    entered = threading.Event()

    def start():
        entered.set()
        try:
            deliveries.start(OLD)
        except ValueError as error:
            errors.append(str(error))

    with cleanup.lock:
        thread = threading.Thread(target=start)
        thread.start()
        assert entered.wait(timeout=2)
        update(cleanup, "fresh")
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert errors == ["Save WAV + session first"]
    assert deliveries.worker is None


def test_absolute_and_parent_traversal_cannot_escape_output_folder(store, tmp_path):
    cleanup, _, folder = store
    outside = tmp_path / "keep.txt"
    outside.write_text("untouched")
    for path in (outside, folder / "takes" / ".." / ".." / "keep.txt"):
        with pytest.raises(ValueError):
            cleanup.safe(path)
    assert outside.read_text() == "untouched"


def test_committed_pending_take_is_no_longer_obsolete_when_its_tab_closes(store):
    cleanup, _, folder = store
    take(folder, NEW)
    cleanup.pending_takes.add(NEW)
    update(cleanup, "fresh")
    cleanup.pending_takes.remove(NEW)
    update(cleanup, "save", take=NEW, settled=True)
    update(cleanup, "release")
    assert (folder / "takes" / (NEW + ".wav")).exists()
    assert (folder / "takes" / (NEW + ".json")).exists()

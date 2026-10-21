"""Checkpoint integrity for the long Challenge 56 reference experiment."""

import json

import pytest

import scripts.audit_rc4_reference_run as audit_module
from Python.Set7 import reference_run_56
from Python.Set7.rc4_qualification import QualifiedCalibration
from Python.Set7.reference_run_56 import run
from Python.Set7.Solution7_56 import COOKIE, reference_counts
from scripts.audit_rc4_reference_run import _pooled_interior_diagnostic, audit


def test_reference_run_resumes_and_rejects_corrupt_histogram(tmp_path):
    partial = run(2, 1, output_dir=tmp_path)
    assert partial["status"] == "checkpointed"
    assert partial["completedQueries"] == 1
    assert audit(tmp_path / "reference-2.json")["scoredPositions"] == 0
    assert (
        audit(tmp_path / "reference-2.json")["scoredPositionsWithMarginCertificate"]
        == 0
    )

    result = run(2, output_dir=tmp_path)
    assert result["status"] == "no-margin-certificate"
    assert result["sampleQueries"] == 32
    assert len(bytes.fromhex(result["candidateHex"])) == 30
    assert len(result["margins"]) == 30
    assert result["hostMarginThreshold"] == str(2 * 2 * 8193)
    assert result["hostMarginCertificatePresent"] is False
    assert result["conditionalBoundApplies"] is False
    assert result["unconditionalFailureBoundCertified"] is False
    assert result["referenceObservedGuardPresent"] is True
    independent = audit(
        tmp_path / "reference-2.json",
        tmp_path / "reference-2-result.json",
    )
    assert independent["crossLanguageResultMatches"] is True
    assert independent["candidateHex"] == result["candidateHex"]
    assert independent["pooledKnownCookieZ16Samples"] == 16 * 2
    assert independent["pooledKnownCookieZ32Samples"] == 14 * 2
    assert set(independent["pooledKnownCookieMaxRateDifference"]) == {"z16", "z32"}

    result_path = tmp_path / "reference-2-result.json"
    tampered = json.loads(result_path.read_text())
    tampered["margins"][0] = str(int(tampered["margins"][0]) + 1)
    result_path.write_text(json.dumps(tampered))
    with pytest.raises(ValueError, match="disagrees on margins"):
        audit(tmp_path / "reference-2.json", result_path)

    checkpoint = tmp_path / "reference-2.json"
    state = json.loads(checkpoint.read_text())
    assert state["Completed"] == [2] * 16
    assert all(sum(row) == 2 for row in state["Z16"] + state["Z32"])

    state["Z16"][0][0] += 1
    checkpoint.write_text(json.dumps(state))
    with pytest.raises(ValueError, match="Invalid RC4 histogram checkpoint"):
        run(2, output_dir=tmp_path)


def test_known_cookie_pooling_undoes_both_alignment_xors(tmp_path):
    run(2, 1, output_dir=tmp_path)
    checkpoint = tmp_path / "reference-2.json"
    state = json.loads(checkpoint.read_text())
    state["Z16"][0] = [0] * 256
    state["Z32"][0] = [0] * 256
    state["Z16"][0][0xF0 ^ COOKIE[0]] = 1
    state["Z32"][0][0xE0 ^ COOKIE[16]] = 1
    checkpoint.write_text(json.dumps(state))
    diagnostic = audit(checkpoint)
    assert diagnostic["pooledKnownCookieTopByte"] == {"z16": 0xF0, "z32": 0xE0}


def test_interior_plug_in_uses_published_modes_and_exact_thresholds():
    z16, z32 = reference_counts()
    assert _pooled_interior_diagnostic(list(z16), z16)["allObservedChecksPass"]
    assert _pooled_interior_diagnostic(list(z32), z32)["allObservedChecksPass"]
    flattened = list(z32)
    mode = max(range(256), key=z32.__getitem__)
    rival = max((value for value in range(256) if value != mode), key=z32.__getitem__)
    flattened[rival] += flattened[mode] - flattened[rival]
    flattened[mode] -= flattened[mode] - z32[rival]
    assert not _pooled_interior_diagnostic(flattened, z32)["checks"]["publishedModeGap"]


def test_checkpoint_replace_retries_windows_sharing_violation(tmp_path, monkeypatch):
    target = tmp_path / "checkpoint.json"
    target.write_bytes(b"old")
    real_replace = reference_run_56.os.replace
    calls = 0

    class SharingViolation(OSError):
        winerror = 32

    def transient(source, destination):
        nonlocal calls
        calls += 1
        if calls <= 2:
            raise SharingViolation("file temporarily held by a reader")
        real_replace(source, destination)

    monkeypatch.setattr(reference_run_56.os, "replace", transient)
    monkeypatch.setattr(reference_run_56.time, "sleep", lambda _: None)
    reference_run_56._write_atomically(target, b"new")
    assert calls == 3
    assert target.read_bytes() == b"new"

    def always_blocked(source, destination):
        raise SharingViolation("file held for too long")

    monkeypatch.setattr(reference_run_56.os, "replace", always_blocked)
    with pytest.raises(SharingViolation):
        reference_run_56._write_atomically(target, b"latest")
    assert target.read_bytes() == b"new"
    assert target.with_name(target.name + ".tmp").read_bytes() == b"latest"


def test_reference_run_makes_exactly_the_reported_oracle_queries(tmp_path, monkeypatch):
    actual_queries = 0
    original_oracle = reference_run_56.Rc4CookieOracle

    class CountingOracle(original_oracle):
        def encrypt(self, request):
            nonlocal actual_queries
            actual_queries += 1
            return super().encrypt(request)

    monkeypatch.setattr(reference_run_56, "Rc4CookieOracle", CountingOracle)
    first = run(2, 1, output_dir=tmp_path)
    assert first["completedQueries"] == actual_queries == 1
    final = run(2, output_dir=tmp_path)
    assert final["sampleQueries"] == actual_queries == 32


def test_reference_run_recovers_newer_valid_temporary_checkpoint(tmp_path):
    run(2, 1, output_dir=tmp_path)
    checkpoint = tmp_path / "reference-2.json"
    newer = json.loads(checkpoint.read_text())
    newer["Completed"][0] = 2
    newer["Z16"][0][0] += 1
    newer["Z32"][0][0] += 1
    temporary = checkpoint.with_name(checkpoint.name + ".tmp")
    temporary.write_text(json.dumps(newer))

    resumed = run(2, 1, output_dir=tmp_path)
    assert resumed["completedQueries"] == 3
    assert json.loads(checkpoint.read_text())["Completed"][:2] == [2, 1]
    assert not temporary.exists()


def test_reference_run_ignores_incomplete_temporary_checkpoint(tmp_path):
    run(2, 1, output_dir=tmp_path)
    checkpoint = tmp_path / "reference-2.json"
    checkpoint.with_name(checkpoint.name + ".tmp").write_text("{")
    resumed = run(2, 1, output_dir=tmp_path)
    assert resumed["completedQueries"] == 2


def test_reference_run_rejects_nonmonotone_temporary_histogram(tmp_path):
    run(2, 1, output_dir=tmp_path)
    checkpoint = tmp_path / "reference-2.json"
    altered = json.loads(checkpoint.read_text())
    original_bin = altered["Z16"][0].index(1)
    altered["Completed"][0] = 2
    altered["Z16"][0][original_bin] = 0
    altered["Z16"][0][(original_bin + 1) % 256] = 2
    altered["Z32"][0][0] += 1
    checkpoint.with_name(checkpoint.name + ".tmp").write_text(json.dumps(altered))

    resumed = run(2, 1, output_dir=tmp_path)
    assert resumed["completedQueries"] == 2


def test_reference_run_recovers_valid_temporary_when_main_is_corrupt(tmp_path):
    run(2, 1, output_dir=tmp_path)
    checkpoint = tmp_path / "reference-2.json"
    state = json.loads(checkpoint.read_text())
    state["Completed"][0] = 2
    state["Z16"][0][0] += 1
    state["Z32"][0][0] += 1
    checkpoint.with_name(checkpoint.name + ".tmp").write_text(json.dumps(state))
    checkpoint.write_text("{")

    resumed = run(2, 1, output_dir=tmp_path)
    assert resumed["completedQueries"] == 3
    assert json.loads(checkpoint.read_text())["Completed"][:2] == [2, 1]


def test_qualified_audit_binds_receipt_and_refuses_uncertified_release(
    tmp_path, monkeypatch
):
    """Small control-flow fixture; it makes no RC4 probability claim."""
    run(2, output_dir=tmp_path)
    receipt = QualifiedCalibration(1 << 45, "ab" * 32, "cd" * 32)
    monkeypatch.setattr(audit_module, "REFERENCE_CONDITIONAL_SAMPLE_BUDGET", 2)
    monkeypatch.setattr(audit_module, "load_qualified_calibration", lambda _: receipt)
    stem = f"reference-qualified-2-{receipt.result_sha256}"
    checkpoint = tmp_path / f"{stem}.json"
    result_path = tmp_path / f"{stem}-result.json"
    (tmp_path / "reference-2.json").rename(checkpoint)
    (tmp_path / "reference-2-result.json").rename(result_path)
    result = json.loads(result_path.read_text())
    result.update(
        {
            "qualifiedCalibration": True,
            "calibrationResultSha256": receipt.result_sha256,
            "calibrationCheckpointSha256": receipt.checkpoint_sha256,
            "populationHypothesis": "RC4ScoreMomentTotal.Interior",
            "populationHypothesisProved": False,
            "conditionalTotalFailureBound": "2^-128",
            "conditionalBoundApplies": True,
            "releasedCandidateHex": None,
        }
    )
    result_path.write_text(json.dumps(result))
    calibration_path = tmp_path / "synthetic-calibration-result.json"
    checked = audit(checkpoint, result_path, calibration_result_path=calibration_path)
    assert checked["calibrationReceiptMatches"] is True
    assert checked["crossLanguageResultMatches"] is True
    with pytest.raises(ValueError, match="needs its calibration receipt"):
        audit(checkpoint, result_path)
    result["releasedCandidateHex"] = result["candidateHex"]
    result_path.write_text(json.dumps(result))
    with pytest.raises(ValueError, match="releasedCandidateHex"):
        audit(checkpoint, result_path, calibration_result_path=calibration_path)

"""Test source-only selection and exact axiom checks without an existing Lake build."""

import json
import sys
from hashlib import sha256
from math import gcd
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_lean_source_state as state  # noqa: E402
import replay_fixed_validation as validation  # noqa: E402
import replay_tracked_lean as replay  # noqa: E402


def test_fixed_validation_matches_frozen_sample_and_proof():
    ledger = replay.ledger
    ledger.check_statistical_acceptance(json.loads(ledger.LEDGER.read_bytes()))


def test_cached_validation_separates_primary_and_secondary(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["replay_fixed_validation.py"])
    monkeypatch.setattr(validation, "replay", lambda _: pytest.fail("unexpected build"))
    validation.main()
    report = capsys.readouterr().out
    assert "No new trials" in report and "post hoc" in report
    assert "47 128/128 97.1591% 97.6867%" in " ".join(report.split())
    assert "48 64/64 94.3990% 95.4270%" in " ".join(report.split())
    assert "no guarantee" in report


@pytest.mark.parametrize(
    "field, replacement",
    [
        ("jointCoverageAtLeast", "99/100"),
        ("upperFailureMillionths", {"47": 50000, "48": 50000}),
        ("lowerSuccessMillionths", {"47": 976867, "48": 954270}),
        ("secondaryBenchmark", {"minimumSuccess": "19/20", "postHoc": False}),
        ("appliesTo", "all-keys"),
        ("otherInputsOrHostsCovered", True),
        ("unconditionalPopulationGuarantee", True),
        ("completeChallengeAcceptance", True),
        ("proof", "Cryptopals.FiniteValidation.observed47"),
    ],
)
def test_accepted_confidence_cannot_be_extended(field, replacement):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    data["statisticalAcceptance47and48"][field] = replacement
    with pytest.raises(ValueError, match="Statistical acceptance"):
        ledger.check_statistical_acceptance(data)


@pytest.mark.parametrize("change", ["optional", "reopen", "drop", "dependency"])
def test_statistical_decision_only_closes_reliability(change):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    units = data["exactRemainingWorkUnits"]
    if change == "optional":
        data["remainingByLayer"]["optionalStronger47and48"]["gateCount"] = 1
    elif change == "reopen":
        units.append({"id": "F07-B2"})
    elif change == "drop":
        units.remove(next(u for u in units if u["id"] == "F07-C2"))
    else:
        next(u for u in units if u["id"] == "F07-C1")["dependsOn"] = ["F07-B2"]
    with pytest.raises(ValueError, match="resource and host"):
        ledger.check_statistical_acceptance(data)


@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "replacement",
        "timeout",
        "wrong_bytes",
        "overconfident",
        "loose",
        "confidence",
        "count",
        "queries",
        "axiom",
    ],
)
def test_fixed_validation_rejects_adjustments_even_after_repinning(tmp_path, change):
    ledger = replay.ledger
    entry = json.loads(ledger.LEDGER.read_bytes())["counterexamples47and48"]
    record = json.loads((ledger.ROOT / entry["validation"]).read_bytes())
    if change == "missing":
        record["rows"].pop()
    elif change == "replacement":
        record["rows"][0][2] = record["rows"][1][2]
    elif change == "timeout":
        record["rows"][0][3] = "timeout"
    elif change == "wrong_bytes":
        record["rows"][0][4] -= 1
    elif change == "overconfident":
        record["outcomes"]["47"]["upperMillionths"] -= 1
    elif change == "loose":
        record["outcomes"]["48"]["upperMillionths"] += 1
    elif change == "confidence":
        record["simultaneousConfidence"] = "99/100"
    elif change == "count":
        record["outcomes"]["48"]["trials"] += 1
    elif change == "queries":
        record["axiomDependencies"].popitem()
    elif change == "axiom":
        record["axiomDependencies"]["Cryptopals.FiniteValidation.coverage"].append(
            "extra"
        )
    raw = json.dumps(record).encode()
    temp = tmp_path / "study.json"
    temp.write_bytes(raw)
    entry.update(validation=str(temp), validationSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError):
        ledger.check_fixed_validation(entry)


def test_supplemental_bounds_match_live_sources():
    ledger = replay.ledger
    ledger.check_supplemental_bounds(json.loads(ledger.LEDGER.read_bytes()))


@pytest.mark.parametrize(
    "change",
    [
        {"prospective": True},
        {"replacesPrimaryAnalysis": True},
        {"unconditionalPopulationGuarantee": True},
        {"rule": "one-clean-group"},
        {"trials": [128, 128]},
        {"observedFailures": [0, 1]},
        {"jointLowerSuccessMillionths": {"47": 976868, "48": 954270}},
        {"jointLowerSuccessMillionths": {"47": 976867, "48": 954271}},
        {"otherOutcomeLowerSuccessMillionths": 1},
        {"jointLowerCoverageAtLeast": "99/100"},
        {
            "maximumFalsePositiveProbability": {
                "numerator": str(19**192),
                "denominator": str(20**192),
            }
        },
    ],
)
def test_joint_calculation_rejects_relabeling_or_pooling(tmp_path, change):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["jointZero"]).read_bytes())
    rec.update(change)
    raw = json.dumps(rec).encode()
    path = tmp_path / "secondary.json"
    path.write_bytes(raw)
    pins.update(jointZero=str(path), jointZeroSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="joint zero-failure"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    "change",
    [
        "completeF07B1",
        "hostCorrespondence",
        "probabilityClaim",
        "inputs",
        "axioms",
        "source",
        "peakComponents",
        "entryBudgetMax",
        "measuredSortComparisons",
        "refinementProductAndNumeratorMagnitudeBits",
    ],
)
def test_interval_bounds_reject_drift_after_repinning(tmp_path, change):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["intervalGrowth"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckIntervalGrowth.lean"]
    if change == "inputs":
        rec["inputsSha256Lf"].pop("lean/PaddingIntervals.lean")
        rec["restoredProjectModules"] -= 1
    elif change == "axioms":
        proof["axiomDependencies"]["Cryptopals.IntervalGrowth.width768"].clear()
    elif change == "source":
        proof["sha256Lf"] = "0" * 64
    elif change in rec["bounds"]:
        rec["bounds"][change] = 0
    else:
        rec[change] = True
    raw = json.dumps(rec).encode()
    path = tmp_path / "cost.json"
    path.write_bytes(raw)
    pins.update(
        intervalGrowth=str(path), intervalGrowthSha256Lf=sha256(raw).hexdigest()
    )
    with pytest.raises(ValueError, match="interval|IntervalGrowth"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("precondition", "budget <= 2000000"),
        ("maxSelections", 2000000),
        ("directPrefixSlots", 0),
        ("physicalMemoryClaim", True),
        ("completeF07B1", True),
        ("hostCorrespondence", True),
        ("parentSha256Lf", "0" * 64),
        ("newProjectModules", 7),
        ("additionalInputsSha256Lf", {}),
        ("packedStateBits", 89811),
        ("fourListSnapshotBits", 2 * 89812),
        ("euclideanRegisterBits", 790),
        ("hybridEuclideanFrames", 0),
        ("floorSumCharge", "11144472455423999999"),
        ("axioms", []),
        ("warnings", 1),
        ("source", "0" * 64),
    ],
)
def test_interval_phase_rejects_relabelled_costs_and_proofs(
    tmp_path, field, replacement
):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["intervalPhase"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckIntervalBitCost.lean"]
    if field == "axioms":
        proof["axiomDependencies"]["Cryptopals.IntervalBitCost.priced768"] = replacement
    elif field == "warnings":
        proof["runs"][0][field] = replacement
    elif field == "source":
        proof["sha256Lf"] = replacement
    elif field in rec["profiles"]["256"]:
        rec["profiles"]["256"][field] = replacement
    else:
        rec[field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "phase.json"
    path.write_bytes(raw)
    pins.update(intervalPhase=str(path), intervalPhaseSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="interval phase|IntervalBitCost"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("completeF07B1", True),
        ("probabilityClaim", True),
        ("physicalMemoryClaim", True),
        ("callbackInternalsPriced", True),
        ("hostCorrespondence", True),
        ("budget", 2_000_001),
        ("parentSha256Lf", "0" * 64),
        ("parentRuns", {}),
        ("recheckedParentQueries", 69),
        ("externalInputs", {}),
        ("freshExternalFingerprint", False),
        ("assumptions", ["budget <= 2000000"]),
        ("signedBits", 791),
        ("powers", "0"),
        ("admin", "0"),
        ("total", "11150119243806325463"),
        ("floorStackBits", 382844),
        ("parityStackBits", 256),
        ("registerPayloadBits", 12656),
        ("combinedPayloadBits", 754462),
        ("axioms", []),
        ("warnings", 1),
        ("source", "0" * 64),
    ],
)
def test_interval_budget_rejects_relabelled_scope_and_proofs(
    tmp_path, field, replacement
):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["intervalBudget"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckIntervalWorkspace.lean"]
    if field == "axioms":
        proof["axiomDependencies"]["Cryptopals.IntervalWorkspace.live_image"] = (
            replacement
        )
    elif field == "warnings":
        proof["runs"][0][field] = replacement
    elif field == "source":
        proof["sha256Lf"] = replacement
    elif field in rec["profiles"]["256"]:
        rec["profiles"]["256"][field] = replacement
    else:
        rec[field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "budget.json"
    path.write_bytes(raw)
    pins.update(
        intervalBudget=str(path), intervalBudgetSha256Lf=sha256(raw).hexdigest()
    )
    with pytest.raises(ValueError, match="interval budget|IntervalWorkspace"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize("p", [2, 3, 5, 11, 101])
def test_coprime_inspection_count_including_zero_and_early_stops(p):
    # For q > 2*quota+1, the count only depends on the smaller prime.
    q = 211
    calls = 0
    inspected = 0
    for target in range(101):
        while calls < target:
            inspected += 1
            calls += gcd(inspected + 1, p * q) == 1
        assert inspected == target + target // (p - 1)
        assert inspected <= 2 * target
        if p > 2:
            assert inspected <= target + target // 2
        if p > target + 1:
            assert inspected == target


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("completeF07B1", True),
        ("completeWorkspace", True),
        ("hostCorrespondence", True),
        ("physicalMemoryClaim", True),
        ("callbackInternalsPriced", True),
        ("probabilityClaim", True),
        ("budget", 2_000_001),
        ("assumptions", ["n < 2^width"]),
        ("externalInputs", {}),
        ("additionalInputsSha256Lf", {}),
        ("additionalImports", ["RSAEntry"]),
        ("parentRuns", {}),
        ("recheckedParentQueries", 117),
        ("parentSha256Lf", "0" * 64),
        ("exactInspections", "u"),
        ("first", 1),
        ("maxInspections", 2_000_000),
        ("maxOddInspections", 2_999_999),
        ("pair", "0"),
        ("loop", "0"),
        ("alternate", "0"),
        ("exit", "0"),
        ("prefix", "0"),
        ("scaled", "0"),
        ("total", "936200794564379502722"),
        ("quotientStackBits", 1180416),
        ("signedFieldBits", 11535),
        ("byteBufferBits", 1536),
        ("combinedPayloadBits", 5858096),
        ("axioms", []),
        ("warnings", 1),
        ("source", "0" * 64),
    ],
)
def test_integer_budget_rejects_relabelled_scope_and_proofs(
    tmp_path, field, replacement
):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["integerBudget"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckIntegerBudget.lean"]
    if field == "axioms":
        proof["axiomDependencies"]["Cryptopals.IntegerBudget.width768"] = replacement
    elif field == "warnings":
        proof["runs"][0][field] = replacement
    elif field == "source":
        proof["sha256Lf"] = replacement
    elif field in rec["prefix"]:
        rec["prefix"][field] = replacement
    elif field in rec["profiles"]["768"]:
        rec["profiles"]["768"][field] = replacement
    else:
        rec[field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "integer.json"
    path.write_bytes(raw)
    pins.update(integerBudget=str(path), integerBudgetSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="integer budget|IntegerBudget"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("completeF07B1", True),
        ("hostCorrespondence", True),
        ("physicalMemoryClaim", True),
        ("callbackInternalsPriced", True),
        ("probabilityClaim", True),
        ("diagnosticHistory", True),
        ("transitionCoverageComplete", True),
        ("scope", "unrestricted"),
        ("assumptions", []),
        ("budget", 2_000_001),
        ("slots", ["context", "entry"]),
        ("freshExternalFingerprint", False),
        ("restoredProjectModules", 105),
        ("parentRuns", {}),
        ("recheckedParentQueries", 179),
        ("parentSha256Lf", "0" * 64),
        ("combinedPayloadBits", 5858096),
        ("tagBits", 7),
        ("fieldsPerRow", 31),
        ("signedBits", 2327),
        ("rowBits", 74496),
        ("rowsBits", 893964),
        ("totalBits", 6752069),
        ("axioms", []),
        ("warnings", 1),
        ("source", "0" * 64),
    ],
)
def test_live_space_rejects_relabelled_scope_and_proofs(tmp_path, field, replacement):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["liveSpace"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckLiveWhole.lean"]
    if field == "axioms":
        proof["axiomDependencies"]["Cryptopals.LiveWhole.whole768"] = replacement
    elif field == "warnings":
        proof["runs"][0][field] = replacement
    elif field == "source":
        proof["sha256Lf"] = replacement
    elif field in rec:
        rec[field] = replacement
    else:
        rec["profiles"]["768"][field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "live.json"
    path.write_bytes(raw)
    pins.update(liveSpace=str(path), liveSpaceSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="live storage|LiveWhole"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("completeChallengeAcceptance", True),
        ("precomputedAnswersRequired", True),
        ("physicalMemoryClaim", True),
        ("hostCorrespondence", True),
        ("callbackInternalsPriced", True),
        ("diagnosticHistory", True),
        ("probabilityClaim", True),
        ("assumptions", []),
        ("slots", []),
        ("tag", {"callerBits": 8, "directionBits": 1}),
        ("budget", 2_000_001),
        ("gate", "F07-C1"),
        ("model", "host-runtime"),
        ("entryPoints", ["Cryptopals.ReturnBridge.width256"]),
        ("descentTransitions", ["floor", "power", "pair", "byte"]),
        ("returnTransitions", ["power", "pair", "byte"]),
        ("partialSnapshots", ["idle", "commit"]),
        ("profiles", {}),
        ("parentSha256Lf", "0" * 64),
        ("freshExternalFingerprint", False),
        ("restoredProjectModules", 105),
        ("recheckedParentQueries", 240),
        ("parentRuns", {}),
        ("warnings", 1),
        ("axioms", []),
        ("sha256Lf", "0" * 64),
    ],
)
def test_return_storage_rejects_relabelled_scope_and_proofs(
    tmp_path, field, replacement
):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["returnSpace"]).read_bytes())
    proof = rec["proofs"]["scripts/CheckReturnBridge.lean"]
    if field == "warnings":
        proof["runs"][0][field] = replacement
    elif field == "axioms":
        proof["axiomDependencies"]["Cryptopals.ReturnBridge.width768"] = replacement
    elif field == "sha256Lf":
        proof[field] = replacement
    else:
        rec[field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "returns.json"
    path.write_bytes(raw)
    pins.update(returnSpace=str(path), returnSpaceSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="return storage|ReturnBridge"):
        ledger.check_supplemental_bounds(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("status", "all-hosts"),
        ("entryPoints", {"47": "Cryptopals.ReturnBridge.width256"}),
        ("maximumCalls", 2_000_001),
        ("workspaceBits", {"47": 1194309, "48": 6752070}),
        ("arithmeticUnits", {}),
        ("assumption", "none"),
        ("excludes", []),
        ("receiptSha256Lf", "0" * 64),
        ("completeChallengeAcceptance", True),
    ],
)
def test_resource_acceptance_keeps_host_evidence_separate(field, replacement):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    data["resourceAcceptance47and48"][field] = replacement
    with pytest.raises(ValueError, match="Resource decision"):
        ledger.check_resource_acceptance(data)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("completeF07C1", True),
        ("hostExecution", True),
        ("allValuesFitInt32", True),
        ("parentSha256Lf", "0" * 64),
        ("exactBits", [255, 767]),
        ("byteLengths", [33, 97]),
        ("quota", 2_000_001),
        ("inspectionCursorMax", 4_000_001),
        ("attemptsMax", 2_000_000),
        ("windowsMax", 1_999_999),
        ("rangeCountMax", [486_000_000, 1_509_999_999]),
        ("proofs", {}),
    ],
)
def test_public_widths_are_mathematical_prerequisites(tmp_path, field, replacement):
    ledger = replay.ledger
    data = json.loads(ledger.LEDGER.read_bytes())
    pins = data["supplemental47and48"]
    rec = json.loads((ledger.ROOT / pins["publicWidths"]).read_bytes())
    rec[field] = replacement
    raw = json.dumps(rec).encode()
    path = tmp_path / "widths.json"
    path.write_bytes(raw)
    pins.update(publicWidths=str(path), publicWidthsSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="public width"):
        ledger.check_supplemental_bounds(data)


def test_failure_law_evidence_matches_the_live_sources():
    ledger = replay.ledger
    entry = json.loads(ledger.LEDGER.read_bytes())["counterexamples47and48"]
    ledger.check_failure_laws(entry)


@pytest.mark.parametrize(
    "change",
    [
        "wrongDomain",
        "rounding",
        "strict",
        "key",
        "repeated",
        "missing",
        "failed",
        "zero",
        "units",
        "count",
        "padding",
        "prime_threshold",
        "warning",
    ],
)
def test_failure_laws_reject_overstatement_even_after_repinning(tmp_path, change):
    ledger = replay.ledger
    entry = json.loads(ledger.LEDGER.read_bytes())["counterexamples47and48"]
    record = json.loads((ledger.ROOT / entry["lawCheck"]).read_bytes())
    if change == "wrongDomain":
        record["worstCaseOverUnrestrictedLaws"]["48"] = 0
    elif change == "rounding":
        record["uniformLowerBounds"]["48"]["denominator"] -= 1
    elif change == "strict":
        record["uniformLowerBounds"]["47"]["strict"] = True
    elif change == "key":
        record["fixture47MatchesCounterexampleModulus"] = True
    elif change == "repeated":
        record["distinctSuccessfulFixturesPerChallenge"]["48"] = 4
    elif change == "missing":
        record["axiomDependencies"].popitem()
    elif change == "failed":
        record["runs"][-1]["exitCode"] = 1
    elif change == "warning":
        record["runs"][-1]["warnings"] = 1
    elif change == "zero":
        record["uniformCeilings"]["48"]["all"] = "((p-1)*(q-1))/(p*q)"
    elif change == "units":
        record["uniformCeilings"]["48"]["units"] = record["uniformCeilings"]["48"][
            "positive"
        ]
    elif change == "count":
        record["uniformCeilings"]["47"]["minimumSuccesses"] += 1
    elif change == "padding":
        record["uniformLowerBounds"]["47"]["numerator"] += 1
    elif change == "prime_threshold":
        record["largePrimeLower48"]["minimumPrime"] -= 1
    raw = json.dumps(record).encode()
    temp = tmp_path / "laws.json"
    temp.write_bytes(raw)
    entry.update(lawCheck=str(temp), lawCheckSha256Lf=sha256(raw).hexdigest())
    with pytest.raises(ValueError):
        ledger.check_failure_laws(entry)


def small_plan(order=("A", "B", "C")):
    graphs = {"A": [], "B": ["A"], "C": []}
    plan = {
        "toolchain": "test",
        "sourcePins": {},
        "queries": {},
        "serialOrder": list(order),
        "allPrerequisites": graphs,
        "projectImports": {"A": [], "B": [], "C": []},
    }
    digest = replay.fingerprint
    expected = {
        "toolchain": "test",
        "graph": {
            "graphSha256": digest(graphs),
            "projectImportsSha256": digest(plan["projectImports"]),
            "serialOrderSha256": digest(list(order)),
        },
        "sourceAndGitPinsSha256": digest({}),
        "scanner": {"queryScheduleSha256": digest({})},
        "focusedRoots": {"pair": ["B"]},
        "focusedClosures": {"pair": {"moduleSetSha256": digest(["A", "B"])}},
        "allTracked": {"moduleSetSha256": digest(["A", "B", "C"])},
    }
    return plan, expected


def test_replay_includes_lake_prerequisites_and_separate_roots():
    plan, forecast = small_plan()
    assert replay.checked_scope(plan, forecast, "pair") == ["A", "B"]
    assert replay.checked_scope(plan, forecast, "all") == ["A", "B", "C"]


@pytest.mark.parametrize(
    "section", ["queries", "sourcePins", "allPrerequisites", "projectImports"]
)
def test_modified_schedule_is_rejected(section):
    plan, forecast = small_plan()
    plan[section]["A"] = ["changed"]
    with pytest.raises(ValueError, match="Stale build or query plan"):
        replay.checked_scope(plan, forecast, "pair")


def test_wrong_build_order_fails_even_when_pinned():
    plan, forecast = small_plan(("B", "A", "C"))
    with pytest.raises(ValueError, match="Bad prerequisite order"):
        replay.checked_scope(plan, forecast, "pair")


def test_exact_names_and_standard_axioms():
    raw = "'N.x'' depends on axioms: [propext,\n Quot.sound]\n"
    assert replay.exact_queries(raw, ["N.x'"]) == {"N.x'": ["Quot.sound", "propext"]}
    with pytest.raises(ValueError, match="Unapproved"):
        replay.exact_queries(raw.replace("propext", "other"), ["N.x'"])
    with pytest.raises(ValueError, match="reordered"):
        replay.exact_queries(raw, ["N.x"])
    with pytest.raises(ValueError, match="Inconsistent"):
        replay.exact_queries(
            raw + raw.replace("propext", "Classical.choice"), ["N.x'", "N.x'"]
        )


def test_memory_caps_start_at_2048_and_use_configured_exceptions():
    package = {"weakLeanArgs": ["-M", "4096"]}
    assert replay.caps({}, package) == [2048, 4096]
    assert replay.caps({"moreLeanArgs": ["-M", "3072"]}, package) == [2048, 3072, 4096]
    with pytest.raises(ValueError, match="Unmodeled"):
        replay.caps({"name": "A", "moreLeanArgs": ["-x"]}, package)


def test_lean_path_excludes_previous_project_builds(monkeypatch, tmp_path):
    project = tmp_path / "lean"
    ext = project / ".lake/packages/mathlib/.lake/build/lib/lean"
    ext.mkdir(parents=True)
    work = tmp_path / "isolated"
    work.mkdir()
    monkeypatch.setattr(replay, "LEAN", project)
    monkeypatch.setenv("LEAN_PATH", str(project / ".lake/build/lib/lean"))
    path = replay.isolated_env(work)["LEAN_PATH"]
    assert path.split(replay.os.pathsep) == [str(work.resolve()), str(ext.resolve())]


def test_published_common_closure_matches_all_joint_proofs():
    bench = replay.ROOT / "docs/benchmarks"
    clean = json.loads((bench / "common-failure47-48-fresh-closure.json").read_bytes())
    proof = json.loads((bench / "common-failure47-48-proofs.json").read_bytes())
    tracked = json.loads(replay.forecast.TARGET.read_bytes())
    expected = tracked["focusedClosures"]["47-48-common"]
    assert clean["passed"] and clean["freshProjectSources"]
    assert not clean["allTrackedProjectModules"]
    assert clean["toolchain"] == tracked["toolchain"]
    assert (
        replay.fingerprint(sorted(clean["serialOrder"])) == expected["moduleSetSha256"]
    )
    assert (
        len(set(clean["serialOrder"]))
        == clean["summary"]["modules"]
        == expected["modules"]
    )
    assert set(clean["sourcePins"]) == {
        replay.forecast.module_file(m) for m in clean["serialOrder"]
    } | set(replay.forecast.CONFIG_FILES)
    source_state = json.loads(state.RECEIPT.read_bytes())
    summary = source_state["scopedReplayInputs"][
        "common-failure47-48-fresh-closure.json"
    ]
    assert summary["unchangedProjectModules"] == expected["modules"]
    assert (
        summary["receiptSha256Lf"]
        == sha256(
            replay.forecast.normalize_lf(
                (bench / "common-failure47-48-fresh-closure.json").read_bytes()
            )
        ).hexdigest()
    )
    for path, pins in clean["sourcePins"].items():
        raw = replay.forecast.normalize_lf((replay.ROOT / path).read_bytes())
        if path == "lean/lakefile.toml":
            assert sha256(raw).hexdigest() == tracked["configurationSha256Lf"][path]
            previous = replay.forecast.normalize_lf(
                state.git(state.LEAN, "cat-file", "blob", pins["gitBlob"])
            )
            assert state.lake_additions(previous, raw) == summary["addedLakeRoots"]
            raw = previous
        assert sha256(raw).hexdigest() == pins["sha256Lf"]
    assert clean["summary"]["distinctNames"] == len(clean["axioms"]) == 244
    assert (
        len(clean["compilations"])
        == expected["modules"] + clean["inventory"]["generatedBatches"]
    )
    assert set(clean["serialOrder"]) <= clean["compilations"].keys()
    assert all(rows[-1]["exitCode"] == 0 for rows in clean["compilations"].values())
    assert all(set(deps) <= replay.ALLOWED_AXIOMS for deps in clean["axioms"].values())
    assert {name: clean["axioms"][name] for name in proof["theorems"]} == proof[
        "axiomDependencies"
    ]


def test_supporting_groups_preserve_numeric_prefix_and_dependencies():
    plan, forecast = small_plan()
    forecast["focusedRoots"]["66-numeric-domain"] = ["B"]
    forecast["focusedClosures"]["66-numeric-domain"] = forecast["focusedClosures"][
        "pair"
    ]
    assert replay.supplemental_scope(plan, forecast, ["B", "C"]) == (["A", "B"], ["C"])
    with pytest.raises(ValueError, match="omits"):
        replay.supplemental_scope(plan, forecast, ["C"])
    with pytest.raises(ValueError, match="Missing supplemental"):
        replay.supplemental_scope(plan, forecast, ["B", "D"])


def test_supporting_group_repeats_must_have_identical_axioms():
    base = {"N.x": ["propext"], "N.y": []}
    joined = replay.merge_queries(base, {"N.y": [], "N.z": ["Quot.sound"]})
    assert len(joined) == 3
    with pytest.raises(ValueError, match="Changed dependencies"):
        replay.merge_queries(base, {"N.y": ["propext"]})
    evidence = {"theorems": ["N.x", "N.y"], "axiomDependencies": base}
    replay.verify_supported_names(evidence, joined)
    with pytest.raises(ValueError, match="Missing or changed"):
        replay.verify_supported_names(evidence, {"N.x": ["propext"]})
    with pytest.raises(ValueError, match="Incomplete support"):
        replay.verify_supported_names({**evidence, "theorems": ["N.x"]}, joined)


def test_full_receipt_requires_exact_scoped_comparison(monkeypatch, tmp_path):
    monkeypatch.setattr(replay, "OUTPUT", tmp_path)
    paths = {"A": "lean/A.lean"}
    sources = {"lean/A.lean": {}, **dict.fromkeys(replay.forecast.CONFIG_FILES)}
    sample = {
        "group": "all",
        "plan": {"sourcePins": sources, "toolchain": "test"},
        "paths": paths,
        "modules": ["A"],
        "jobs": {"static": {"A": ["N.x"]}, "generated": []},
        "inventory": {"queryNamesRoundTripped": 1},
        "runs": {
            "A": [
                {"warnings": 0, "seconds": 1, "peakWorkingSetBytes": 1, "exitCode": 0}
            ]
        },
        "axioms": {"N.x": []},
        "checks": 1,
    }
    receipt = tmp_path / "clean-closure-all.json"
    with pytest.raises(ValueError, match="Missing scoped comparison"):
        replay.save_receipt(**sample)
    with pytest.raises(ValueError, match="changed scoped"):
        replay.save_receipt(**sample, registration=("pin", {"N.x": ["propext"]}))
    assert not receipt.exists()
    with pytest.raises(ValueError, match="Missing supporting"):
        replay.save_receipt(**sample, registration=("pin", {"N.x": []}))
    with pytest.raises(ValueError, match="changed supporting"):
        replay.save_receipt(
            **sample,
            registration=("pin", {"N.x": []}),
            support={"other": {"N.x": ["propext"]}},
        )
    replay.save_receipt(
        **sample, registration=("pin", {"N.x": []}), support={"other": {"N.x": []}}
    )
    assert (
        json.loads(receipt.read_bytes())["supportingComparison"]["alsoRegistered"] == 1
    )
    assert json.loads(receipt.read_bytes())["scopedComparison"] == {
        "inventorySha256Lf": "pin",
        "distinctNames": 1,
        "dependenciesSha256": replay.fingerprint({"N.x": []}),
    }


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("accepted", "positive claim"),
        ("hash", "Changed proof evidence"),
        ("missingModule", "Incomplete counterexample replay"),
        ("failedJob", "Incomplete counterexample replay"),
        ("failedOriginal", "Incomplete counterexample proof group"),
        ("wrongSource", "Changed counterexample replay input"),
        ("missingName", "Unmatched counterexample names"),
        ("extraAxiom", "Unmatched counterexample names"),
        ("otherAllowedAxioms", "Unmatched counterexample names"),
    ],
)
def test_counterexample_evidence_rejects_overclaim(tmp_path, mutation, message):
    ledger = replay.ledger
    live = json.loads(ledger.LEDGER.read_bytes())
    entry = live["counterexamples47and48"]
    plan = json.loads(replay.forecast.TARGET.read_bytes())
    proof = json.loads((ledger.ROOT / entry["proof"]).read_bytes())
    fresh = json.loads((ledger.ROOT / entry["replay"]).read_bytes())
    module = fresh["serialOrder"][0]
    name = proof["theorems"][0]
    if mutation == "accepted":
        entry["positiveBoundEstablished"] = True
    elif mutation == "missingModule":
        fresh["serialOrder"].pop()
    elif mutation == "failedJob":
        fresh["compilations"]["GeneratedClosureQuery0000"][-1]["exitCode"] = 1
    elif mutation == "failedOriginal":
        proof["freshCompile"][proof["freshModules"][0]]["exitCode"] = 1
    elif mutation == "wrongSource":
        fresh["sourcePins"][f"lean/{module}.lean"]["sha256Lf"] = "0" * 64
    elif mutation == "missingName":
        fresh["axioms"]["replacement"] = fresh["axioms"].pop(name)
    elif mutation == "extraAxiom":
        fresh["axioms"][name].append("extra")
    elif mutation == "otherAllowedAxioms":
        fresh["axioms"][name] = [] if fresh["axioms"][name] else ["propext"]
    for field, receipt in (("proof", proof), ("replay", fresh)):
        raw = json.dumps(receipt).encode("utf-8")
        file = tmp_path / f"{field}.json"
        file.write_bytes(raw)
        entry[field] = str(file)
        entry[field + "Sha256Lf"] = sha256(raw).hexdigest()
    if mutation == "hash":
        entry["proofSha256Lf"] = "0" * 64
    with pytest.raises(ValueError, match=message):
        ledger.check_counterexamples(live, plan)

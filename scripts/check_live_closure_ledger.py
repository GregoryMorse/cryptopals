"""Check the live Cryptopals closure ledger's counts and document pointers.

This checks accounting and receipt presence, not the truth of Lean theorems or
the validity of their source-law premises.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from math import prod
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "LIVE_CLOSURE_LEDGER.json"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def check_live_summaries(name: str, content: str, data: dict) -> None:
    """Catch obsolete live indexes immediately below a correct banner."""
    seen = set()
    for line in content.splitlines()[:12]:
        if line.startswith("## Historical"):
            break
        if not line.startswith(
            (
                "> **Live verdict",
                "**Live ",
                "**Current index",
                "**Reconciled live index",
            )
        ):
            continue
        require(line not in seen, f"Duplicate live summary in {name}")
        seen.add(line)
        plain = line.replace("**", "")
        for count, kind in re.findall(
            r"\b(\d+)[ -](?:(?:exact|remaining|acceptance) )*"
            r"(gates?|work units?|units?|identified exit tests?)\b",
            plain,
        ):
            expected = (
                data["openGateCount"]
                if kind.startswith("gate")
                else data["exactRemainingWorkUnitCount"]
            )
            require(int(count) == expected, f"Stale {kind} count in {name}")
        for challenge in re.findall(
            r"\b(\d{1,2}) (?:is|remains|remains separately) open\b", plain
        ):
            require(
                int(challenge) in data["openChallengeIds"],
                f"Stale open challenge {challenge} in {name}",
            )


def check_premises(rows: list[dict], text: str) -> None:
    """Compare the human-readable summary with the exact per-row fractions."""
    bounds = {
        "`0`": Fraction(0),
        "`2^-128`": Fraction(1, 2**128),
        "`2001/2^256`": Fraction(2001, 2**256),
        "`(2^88+2^62+2^39+1)/2^222`": Fraction(2**88 + 2**62 + 2**39 + 1, 2**222),
        "`3/2^130`": Fraction(3, 2**130),
    }
    displayed = re.findall(r"^\| (\d+) \| ([^|]+?) \| (.+?) \|$", text, re.MULTILINE)
    require(len(displayed) == len(rows) == 66, "Missing or extra premise row")
    counts = Counter()
    for row, (idx, label, scope) in zip(rows, displayed, strict=True):
        require(int(idx) == row["challenge"] and scope.strip(), "Premise row order")
        if row["status"] == "open":
            require(label == "Open" and "registeredBound" not in row, "Open bound")
            counts["Open"] += 1
            continue
        value = row["registeredBound"]
        limit = Fraction(value["numerator"], value["denominator"])
        require(
            bounds.get(label) == limit <= bounds["`2^-128`"], f"Premise bound for {idx}"
        )
        if limit == 0:
            counts["Zero"] += 1
        elif limit == bounds["`2^-128`"]:
            counts["`2^-128`"] += 1
        else:
            counts["Positive, strictly below `2^-128`"] += 1
    for label, count in counts.items():
        require(text.count(f"| {label} | {count} |") == 1, f"Premise count for {label}")


def check_registration(data: dict, plan: dict) -> dict:
    """Require one scoped disposition per challenge in the current inventory."""
    path = ROOT / data["scopedInventory"]
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(
        sha256(raw).hexdigest() == data["scopedInventorySha256Lf"],
        "Changed challenge inventory",
    )
    registry = json.loads(raw)
    rows = registry["orderedRows"]
    require(
        registry["passed"]
        and not registry["freshCombinedBuild"]
        and not registry["nativeReleaseChecked"]
        and not registry["completeF24"]
        and registry["queryScheduleSha256"] == plan["scanner"]["queryScheduleSha256"]
        and [row["challenge"] for row in rows] == list(range(1, 67))
        and [r["challenge"] for r in rows if r["status"] == "scoped"]
        == data["acceptedChallengeIds"]
        and [r["challenge"] for r in rows if r["status"] == "open"]
        == data["openChallengeIds"]
        == registry["open"]
        and registry["scoped"] == data["acceptedCount"],
        "Challenge or release status differs from inventory",
    )
    check_premises(
        rows, (ROOT / "docs/CHALLENGE_PREMISES.md").read_text(encoding="utf-8")
    )
    for source, digest in registry["archiveSha256Lf"].items():
        evidence = (ROOT / source).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(evidence).hexdigest() == digest, f"Changed source {source}")
    for item in data["exactRemainingWorkUnits"] + data["openAcceptanceGates"]:
        if item["id"] == "F24":
            require(
                f"{plan['graph']['modules']:,}" in item["exit"],
                "Stale F24 source count",
            )
    for step in data["gateExecutionPlan"]:
        if step["gate"] == "F24":
            require(
                f"{plan['graph']['modules']:,}" in step["nextEvidence"],
                "Stale registration plan",
            )
    return registry


def check_registered_replay(data: dict, registry: dict) -> None:
    raw = (ROOT / data["scopedReplay"]).read_bytes().replace(b"\r\n", b"\n")
    require(
        sha256(raw).hexdigest() == data["scopedReplaySha256Lf"], "Changed scoped replay"
    )
    receipt = json.loads(raw)
    context, summary = receipt["context"], receipt["summary"]
    require(
        receipt["passed"]
        and not receipt["freshProjectSources"]
        and not receipt["allTrackedProjectModules"]
        and not receipt["nativeReleaseChecked"]
        and context["scopedInventorySha256Lf"]
        == data["scopedInventorySha256Lf"]
        == receipt["scopedComparison"]["inventorySha256Lf"]
        and context["open"] == registry["open"]
        and context["toolchain"] == registry["toolchain"]
        and context["importModules"]
        == summary["rebuiltModules"] + summary["prebuiltModules"]
        and summary["rebuiltModules"] == len(receipt["evidence"]["compiled"])
        and summary["directQueryImports"] == registry["declarationModules"]
        and summary["warnings"] == 0,
        "Scoped replay inventory or coverage changed",
    )
    expected = {
        name: g["axioms"] for g in registry["axiomGroups"] for name in g["names"]
    }
    observed = {}
    for job in receipt["evidence"]["queries"]:
        require(not observed.keys() & job["axioms"].keys(), "Repeated scoped query")
        observed.update(job["axioms"])
    require(
        observed == expected
        and len(observed)
        == registry["distinctNames"]
        == receipt["scopedComparison"]["distinctNames"],
        "Scoped replay names or dependencies differ",
    )


def checked_json(path: str, expected: str) -> dict:
    raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == expected, f"Changed proof evidence {path}")
    return json.loads(raw)


def check_fixed_validation(entry: dict) -> dict:
    """Check the prospective sample, integer confidence limits and Lean receipt."""
    rec = checked_json(entry["validation"], entry["validationSha256Lf"])
    design, rows = rec["design"], rec["rows"]
    sizes = {47: 128, 48: 64}
    frozen = dict(design, rows=[r[:3] for r in rows])
    digest = sha256((json.dumps(frozen, indent=2) + "\n").encode()).hexdigest()
    require(
        digest
        == rec["designSha256Lf"]
        == "6066ecf23206a991bf3f684c2e1a45cf3bab811f787e89a5aee6d5a0212536b2"
        and rec["simultaneousConfidence"] == "19/20"
        and len(rows) == sum(sizes.values())
        and {(r[0], r[1]) for r in rows}
        == {(ch, i) for ch, n in sizes.items() for i in range(n)},
        "Changed validation design, population or missing trial",
    )
    for source, expected in design["sourceSha256Lf"].items():
        raw = (ROOT / source).read_bytes().replace(b"\r\n", b"\n")
        require(
            sha256(raw).hexdigest() == expected, f"Changed validation input {source}"
        )
    for ch, _, blob, status, used, elapsed in rows:
        stream = bytes.fromhex(blob)
        # Rejections consume bytes too. Check the recorded stopping position.
        require(
            status == "ok"
            and 0 < elapsed < 600
            and 0 < used <= len(stream) == 96
            and stream[used - 1] != 0
            and sum(b != 0 for b in stream[:used]) == {47: 18, 48: 38}[ch],
            "Unexpected fixed validation outcome or entropy consumption",
        )
    for ch, n in sizes.items():
        stats = rec["outcomes"][str(ch)]
        a = stats["upperMillionths"]
        d = design["grid"]
        # With zero failures the lower tail is (1-p)^n. Verify both
        # adjacent grid points, without floating-point rounding.
        require(
            stats["trials"] == n
            and stats["failures"] == 0
            and 0 < a < d
            and 40 * (d - a) ** n <= d**n < 40 * (d - a + 1) ** n,
            "Incorrect one-sided binomial confidence limit",
        )
    src = (ROOT / rec["proof"]).read_bytes().replace(b"\r\n", b"\n")
    queries = re.findall(r"^#print axioms (\S+)", src.decode(), re.MULTILINE)
    deps = rec["axiomDependencies"]
    require(
        rec["proof"] == "scripts/CheckFiniteValidation.lean"
        and sha256(src).hexdigest() == rec["proofSha256Lf"]
        and rec["toolchain"] == "leanprover/lean4:v4.35.0-rc3"
        and rec["runs"][-1]["exitCode"] == rec["runs"][-1]["warnings"] == 0
        and len(queries) == 12
        and queries[-3:] == ["observed47", "observed48", "coverage"]
        and list(deps) == [f"Cryptopals.FiniteValidation.{n}" for n in queries]
        and all(
            set(v) <= {"propext", "Quot.sound", "Classical.choice"}
            for v in deps.values()
        ),
        "Invalid confidence proof record",
    )
    return rec


def check_statistical_acceptance(data: dict) -> None:
    """Keep the accepted reliability decision separate from full challenge approval."""
    evidence = data["counterexamples47and48"]
    record = check_fixed_validation(evidence)
    decision = data["statisticalAcceptance47and48"]
    require(
        decision["unit"] == "F07-B2"
        and decision["status"] == "accepted-under-fixed-message-validation"
        and decision["claimType"] == "simultaneous-one-sided-confidence"
        and decision["appliesTo"] == "python-reference-fixed-key-and-message"
        and decision["receipt"] == evidence["validation"]
        and decision["evidenceCommit"] == "20ca72a019240dd218f5c5dc61a4ee64ec58871f"
        and decision["proof"] == "Cryptopals.FiniteValidation.coverage"
        and decision["proof"] in record["axiomDependencies"]
        and decision["jointCoverageAtLeast"] == record["simultaneousConfidence"]
        and decision["upperFailureMillionths"]
        == {ch: v["upperMillionths"] for ch, v in record["outcomes"].items()}
        and decision["lowerSuccessMillionths"]
        == {
            ch: 1_000_000 - v["upperMillionths"] for ch, v in record["outcomes"].items()
        }
        and decision["secondaryBenchmark"]
        == dict(
            minimumSuccess="19/20",
            source="supplemental47and48.jointZero",
            postHoc=True,
            sameTrials=True,
            replacesPrimary=False,
            guaranteesNextTwenty=False,
        )
        and decision["otherInputsOrHostsCovered"] is False
        and decision["unconditionalPopulationGuarantee"] is False
        and decision["completeChallengeAcceptance"] is False,
        "Statistical acceptance exceeds the fixed-message evidence",
    )
    optional = data["remainingByLayer"]["optionalStronger47and48"]
    units = {u["id"]: u for u in data["exactRemainingWorkUnits"]}
    require(
        optional["challengeIds"] == [47, 48]
        and optional["gateCount"] == optional["workUnitCount"] == 0
        and "F07-B2" not in units
        and "F07-B1" not in units
        and {"F07-C1", "F07-C2"} <= units.keys()
        and units["F07-C1"]["dependsOn"] == []
        and units["F07-C2"]["dependsOn"] == ["F07-C1"]
        and {47, 48} <= set(data["openChallengeIds"]),
        "F07-B2 must leave resource and host obligations separate",
    )


def check_resource_acceptance(data: dict) -> None:
    """Keep mathematical space and costs separate from full host acceptance."""
    pins = data["supplemental47and48"]
    decision = data["resourceAcceptance47and48"]
    rec = checked_json(pins["returnSpace"], pins["returnSpaceSha256Lf"])
    integer = checked_json(pins["integerBudget"], pins["integerBudgetSha256Lf"])
    widths = {"47": "256", "48": "768"}
    require(
        decision["unit"] == rec["gate"] == "F07-B1"
        and decision["status"] == "accepted-for-fixed-mathematical-layout"
        and decision["receipt"] == pins["returnSpace"]
        and decision["receiptSha256Lf"] == pins["returnSpaceSha256Lf"]
        and decision["maximumCalls"] == rec["budget"] == 2_000_000
        and decision["entryPoints"]
        == {ch: f"Cryptopals.ReturnBridge.width{w}" for ch, w in widths.items()}
        and list(decision["entryPoints"].values()) == rec["entryPoints"]
        and decision["workspaceBits"]
        == {ch: rec["profiles"][w]["totalBits"] for ch, w in widths.items()}
        and decision["arithmeticUnits"]
        == {ch: integer["profiles"][w]["total"] for ch, w in widths.items()}
        and decision["assumption"]
        == (
            "One arithmetic evaluation with its caller groups retained. "
            "The mathematical input bounds, typed operation sites and partial "
            "snapshots are explicit in the proofs."
        )
        and decision["excludes"]
        == [
            "callback-internal-work",
            "diagnostic-history",
            "physical-allocation",
            "host-correspondence",
            "probability",
        ]
        and decision["completeChallengeAcceptance"] is False
        and data["remainingByLayer"]["challengeResults"]["gateIds"] == ["F07-C"]
        and all(
            data["challengeResultWork"][ch]["gates"] == ["F07-C"]
            and data["challengeResultWork"][ch]["status"] == "open"
            for ch in widths
        ),
        "Resource decision exceeds the mathematical workspace evidence",
    )


def check_supplemental_proof(
    rec: dict, stem: str, names: list[str], *, pinned_lists: bool = False
) -> None:
    """Check the precise query order and axiom lists against the Lean source."""
    src = f"scripts/Check{stem}.lean"
    raw = (ROOT / src).read_bytes().replace(b"\r\n", b"\n")
    proof = rec["proofs"][src]
    runs = proof["runs"]
    deps = proof["axiomDependencies"]
    full = ["Classical.choice", "Quot.sound", "propext"]
    exceptions = {
        "width_bits": ["propext"],
        "public_history": ["Quot.sound", "propext"],
    }
    require(
        rec["passed"] is True
        and rec["toolchain"] == "leanprover/lean4:v4.35.0-rc3"
        and sha256(raw).hexdigest() == proof["sha256Lf"]
        and len(runs) == 1
        and runs[0]["leanCapMiB"] == 2048
        and runs[0]["warnings"] == runs[0]["exitCode"] == 0
        and re.findall(r"^#print axioms (\S+)", raw.decode(), re.MULTILINE) == names
        and list(deps) == [f"Cryptopals.{stem}.{name}" for name in names]
        and all(
            (set(ax) <= set(full) if pinned_lists else ax == exceptions.get(name, full))
            for name, ax in zip(names, deps.values(), strict=True)
        ),
        f"Stale {stem} proof or incorrect axiom report",
    )


def check_joint_validation(data: dict) -> dict:
    """Verify the secondary joint test against the original observations."""
    pins = data["supplemental47and48"]
    primary = data["counterexamples47and48"]
    sample = checked_json(primary["validation"], primary["validationSha256Lf"])
    trial = checked_json(pins["jointZero"], pins["jointZeroSha256Lf"])
    results = [sample["outcomes"][ch] for ch in ("47", "48")]
    n = min(trial["trials"])
    floors = trial["jointLowerSuccessMillionths"]
    require(
        trial["prospective"]
        is trial["unconditionalPopulationGuarantee"]
        is trial["replacesPrimaryAnalysis"]
        is False
        and trial["appliesTo"] == data["statisticalAcceptance47and48"]["appliesTo"]
        and trial["validation"] == primary["validation"]
        and trial["validationSha256Lf"] == primary["validationSha256Lf"]
        and trial["compilerSha256"] == sample["compilerSha256"]
        and trial["proofs"][sample["proof"]]["axiomDependencies"]
        == sample["axiomDependencies"]
        and trial["trials"] == [r["trials"] for r in results] == [128, 64]
        and trial["observedFailures"] == [r["failures"] for r in results] == [0, 0]
        and trial["rule"] == "both-counts-zero"
        and trial["jointLowerCoverageAtLeast"] == "19/20"
        and trial["otherOutcomeLowerSuccessMillionths"] == 0
        and floors == {"47": 976867, "48": 954270}
        and all(
            20 * floors[ch] ** draws
            <= 10 ** (6 * draws)
            < 20 * (floors[ch] + 1) ** draws
            for ch, draws in zip(("47", "48"), trial["trials"], strict=True)
        )
        and trial["nullHypothesis"] == "either-failure-rate-at-least-1/20"
        and trial["maximumFalsePositiveProbability"]
        == {"numerator": str(19**n), "denominator": str(20**n)}
        and 37524 * 20**n < 10**6 * 19**n < 37525 * 20**n,
        "Incorrect joint zero-failure calculation or scope",
    )
    check_supplemental_proof(
        trial,
        "FiniteValidation",
        [name.rsplit(".", 1)[1] for name in sample["axiomDependencies"]],
    )
    check_supplemental_proof(
        trial,
        "AllClear",
        [
            "clean_mass",
            "joint",
            "nineteen_of_twenty",
            "error_decimal",
            "boundary",
            "grid_limits",
            "lower_coverage",
            "observed_coverage",
        ],
    )

    return trial


def check_supplemental_bounds(data: dict) -> None:
    """The secondary test and the interval cost theorem have separate scopes."""
    trial = check_joint_validation(data)
    pins = data["supplemental47and48"]
    cost = checked_json(pins["intervalGrowth"], pins["intervalGrowthSha256Lf"])
    inputs = cost["inputsSha256Lf"]
    # Pin the complete source manifest so deleting an input can't hide a stale import.
    manifest = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
    require(
        sha256(manifest).hexdigest()
        == "6903788528e02b70633d660e171c4eb13f05abfc04f60f507389315401ee849a"
        and cost["restoredProjectModules"] == sum(p.endswith(".lean") for p in inputs)
        and all(
            sha256((ROOT / p).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == h
            for p, h in inputs.items()
        ),
        "Changed interval proof inputs",
    )
    budget = 2_000_000
    ratio = 2**15
    components = 2 + 3 * budget // ratio
    total = budget * components
    widths = [256, 768]
    require(
        cost["completeF07B1"]
        is cost["hostCorrespondence"]
        is cost["probabilityClaim"]
        is False
        and cost["freshExternalFingerprint"] is False
        and cost["externalIdentityFrom"] == data["cleanSourceCheckpoint"]["receipt"]
        and cost["compilerSha256"] == trial["compilerSha256"]
        and cost["imports"]
        == [
            "PaddingWholeWork47",
            "PaddingWindowThreshold48",
            "PaddingMergedSeparation47",
            "PaddingPublicEarlyController47",
        ]
        and cost["bounds"]
        == dict(
            widths=widths,
            minRatio=ratio,
            entryBudgetMax=budget,
            peakComponents=components,
            perStepProposals=components,
            proposals=total,
            mergePasses=total,
            measuredSortComparisons=total,
            finalPublicPowers=3,
            refinementProductAndNumeratorMagnitudeBits=[
                2 * (w - 16) + 5 for w in widths
            ],
        ),
        "Invalid interval bound or unsupported whole-run claim",
    )
    check_supplemental_proof(
        cost,
        "IntervalGrowth",
        [
            "width_product",
            "refined_narrow",
            "linear_proposals",
            "cap_iff",
            "cap_mono",
            "initial_control",
            "transition_charge",
            "advance",
            "raw_ordered",
            "linear_sort",
            "row_bits",
            "width_bits",
            "prefix_cost",
            "public_history",
            "public_cost",
            "default_capacity",
            "full_width_cost",
            "width256",
            "width768",
        ],
    )
    check_interval_phase(pins, cost)


def interval_profile(width: int, budget: int) -> dict:
    """Recompute the two numeric instances with exact integer arithmetic."""
    bits = width - 14
    exponent = bits + 21
    register = 3 * exponent + 2
    frames = budget * bits * (8 * bits)
    charge = 7 * register + 19 * register**2
    state = 2 * 185 * bits + bits + 1 + 21 + 8
    return dict(
        endpointBits=bits,
        argumentExponent=exponent,
        euclideanRegisterBits=register,
        compactDepthTotal=budget * (bits + 1),
        hybridEuclideanFrames=frames,
        perFrameCharge=charge,
        floorSumCharge=str(frames * charge),
        packedStateBits=state,
        fourListSnapshotBits=2 * state + 2 * 185 * 2 * bits,
    )


def check_interval_phase(pins: dict, parent: dict) -> None:
    """Validate the supplements against their parent and all eight new imports."""
    rec = checked_json(pins["intervalPhase"], pins["intervalPhaseSha256Lf"])
    extra = rec["additionalInputsSha256Lf"]
    manifest = json.dumps(extra, sort_keys=True, separators=(",", ":")).encode()
    require(
        rec["parent"] == pins["intervalGrowth"]
        and rec["parentSha256Lf"] == pins["intervalGrowthSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["freshExternalFingerprint"] is False
        and rec["restoredProjectModules"] == parent["restoredProjectModules"] == 63
        and rec["newProjectModules"] == len(extra) == 8
        and rec["additionalImports"]
        == [
            "PaddingEuclidDepth47",
            "PaddingFastSourceChoice47",
            "PaddingFastQuotientCertificate47",
        ]
        and sha256(manifest).hexdigest()
        == "933fcdb809cc7eb32696cf266c0caf3c9fdfed115135a01501eea23ffce7dd71"
        and all(
            sha256((ROOT / path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            == digest
            for path, digest in extra.items()
        ),
        "Changed interval phase imports or parent",
    )
    budget = parent["bounds"]["entryBudgetMax"]
    require(
        rec["completeF07B1"]
        is rec["hostCorrespondence"]
        is rec["probabilityClaim"]
        is rec["physicalMemoryClaim"]
        is False
        and rec["precondition"] == "initial + budget <= 2000000"
        and rec["singleBudgetMax"] == rec["maxWindows"] == budget
        and rec["maxSelections"] == budget + 1
        and rec["directPrefixSlots"] == 8 * budget
        and rec["profiles"]
        == {str(w): interval_profile(w, budget) for w in (256, 768)},
        "Invalid interval phase arithmetic, storage or scope",
    )
    proofs = rec["proofs"]
    lists = {path: record["axiomDependencies"] for path, record in proofs.items()}
    encoded = json.dumps(lists, sort_keys=True, separators=(",", ":")).encode()
    # Freeze all 70 axiom lists, including the 19 rechecked imports.
    require(
        sha256(encoded).hexdigest()
        == "de0dba0570d23d0a438a40a4fd99b784059293b09f1ccdb7be78d55a6e612a23"
        and lists["scripts/CheckIntervalGrowth.lean"]
        == parent["proofs"]["scripts/CheckIntervalGrowth.lean"]["axiomDependencies"],
        "Changed interval phase axiom lists",
    )
    for stem, count in (
        ("IntervalGrowth", 19),
        ("IntervalArithmetic", 20),
        ("IntervalStorage", 17),
        ("IntervalBitCost", 14),
    ):
        src = f"scripts/Check{stem}.lean"
        deps = lists[src]
        names = [name.removeprefix(f"Cryptopals.{stem}.") for name in deps]
        require(len(names) == count, "Missing interval phase theorem")
        check_supplemental_proof(rec, stem, names, pinned_lists=True)
    check_interval_budget(pins, rec)


def interval_budget_profile(width: int, budget: int) -> dict:
    """Recompute all five arithmetic allowances and the joint encoding size."""
    phase = interval_profile(width, budget)
    d = phase["endpointBits"]
    register = phase["euclideanRegisterBits"]
    w = register + 1

    def fee(linear, products, divisions):
        return linear * w + (products + 2 * divisions) * w**2

    windows = 8 * fee(9, 4, 2) + d * fee(17, 4, 1) + fee(26, 4, 2)
    states = budget + 1
    rows = 185
    charges = dict(
        selections=states * 2 * w + budget * (windows + 6 * w),
        refinements=budget * rows * (2 * fee(9, 4, 2) + 6 * w),
        admin=states * (rows * 5 * w + 3 * w + fee(12, 3, 1)) + rows * 4 * w + 6 * w,
        powers=3 * (fee(1, 0, 1) + width * fee(2, 2, 5) + 2 * w),
        euclid=int(phase["floorSumCharge"]),
    )
    stacks = dict(
        floorStackBits=1 + 2 * d * register,
        parityStackBits=1 + width,
        registerPayloadBits=1 + 16 * register,
    )
    return dict(
        signedBits=w,
        **{name: str(charge) for name, charge in charges.items()},
        total=str(sum(charges.values())),
        **stacks,
        combinedPayloadBits=phase["fourListSnapshotBits"] + sum(stacks.values()),
    )


def check_interval_budget(pins: dict, parent: dict) -> None:
    """Tie the numerical bounds to the exact proofs and the rechecked imports."""
    rec = checked_json(pins["intervalBudget"], pins["intervalBudgetSha256Lf"])
    runs = rec["parentRuns"]
    require(
        rec["parent"] == pins["intervalPhase"]
        and rec["parentSha256Lf"] == pins["intervalPhaseSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["freshExternalFingerprint"] is True
        and proof_digest(rec["externalInputs"])
        == "c007f111aa30967e4f68df718f0e90bec7b3b957a15392135aa869704ff5914a"
        and rec["restoredProjectModules"]
        == parent["restoredProjectModules"] + parent["newProjectModules"]
        and rec["recheckedParentQueries"] == 70
        and runs.keys() == parent["proofs"].keys()
        and all(
            len(run) == 1
            and run[0]["leanCapMiB"] == 2048
            and run[0]["exitCode"] == run[0]["warnings"] == 0
            for run in runs.values()
        ),
        "Changed interval budget dependencies or parent replay",
    )
    budget = parent["singleBudgetMax"]
    require(
        rec["completeF07B1"]
        is rec["hostCorrespondence"]
        is rec["physicalMemoryClaim"]
        is rec["callbackInternalsPriced"]
        is rec["probabilityClaim"]
        is False
        and rec["scope"]
        == (
            "Interval arithmetic and a lossless code for four lists, "
            "two pending stacks and sixteen registers"
        )
        and rec["assumptions"]
        == [
            "2^(width-1) <= n < 2^width",
            "initial + budget <= 2000000",
            "e < 2^width",
            "x < n",
        ]
        and rec["budget"] == budget
        and rec["profiles"]
        == {str(w): interval_budget_profile(w, budget) for w in (256, 768)},
        "Invalid interval budget arithmetic, storage or scope",
    )
    lists = {
        path: record["axiomDependencies"] for path, record in rec["proofs"].items()
    }
    require(
        proof_digest(lists)
        == "8da882b26dad2dce4f28f9d5d611ead82e0ee4f0300ec92dbdac830334e15046",
        "Changed interval budget axiom lists",
    )
    for stem, count in (
        ("IntervalPrimitives", 14),
        ("IntervalVisits", 13),
        ("IntervalBudget", 7),
        ("IntervalWorkspace", 14),
    ):
        deps = lists[f"scripts/Check{stem}.lean"]
        names = [name.removeprefix(f"Cryptopals.{stem}.") for name in deps]
        require(len(names) == count, "Missing interval budget theorem")
        check_supplemental_proof(rec, stem, names, pinned_lists=True)
    check_integer_budget(pins, rec, parent)


def integer_profile(width: int, budget: int) -> dict:
    """Independent arithmetic for the two Euclidean methods and shared quota."""
    interval = interval_budget_profile(width, budget)
    w = interval["signedBits"]
    length = width // 8
    steps = 2 * width + 1

    def fee(linear, products, divisions):
        return linear * w + (products + 2 * divisions) * w**2

    gcd = (2 * width + 3) ** 3
    pair = steps * fee(2, 1, 2) + w + fee(1, 0, 1)
    loop = steps * (6 * steps**2 + 12) + 1 + 3 * steps**2 + 3 * (width + 1) + 20
    inverse = max(pair, loop)
    byte_cost = 2 * w + length * fee(6, 1, 2) + length * (length - 1) // 2 * w
    power = fee(1, 0, 1) + width * fee(2, 2, 5)
    scale = power + fee(3, 1, 2)
    finish = fee(6, 1, 1) + inverse + power + byte_cost
    alternate = fee(8, 1, 1) + inverse + 2 * power + byte_cost
    start = gcd + fee(12, 2, 2)
    prefix = w + 2 * budget * (gcd + 4 * w)
    scaled = (budget + 1) * scale
    route = prefix + scaled + int(interval["total"]) + finish
    charges = dict(
        gcd=gcd,
        pair=pair,
        loop=loop,
        bytes=byte_cost,
        power=power,
        scale=scale,
        exit=finish,
        alternate=alternate,
        start=start,
        prefix=prefix,
        scaled=scaled,
        interval=interval["total"],
        route=route,
        total=start + max(alternate, route),
    )
    fields = dict(
        intervalPayloadBits=interval["combinedPayloadBits"],
        quotientStackBits=1 + steps * width,
        signedFieldBits=1 + 15 * (width + 1),
        byteBufferBits=1 + 2 * width,
    )
    return dict(
        **{name: str(charge) for name, charge in charges.items()},
        **fields,
        combinedPayloadBits=sum(fields.values()),
    )


def check_integer_budget(pins: dict, parent: dict, phase: dict) -> None:
    """Bind the integer estimates to the checked interval proofs and source closure."""
    rec = checked_json(pins["integerBudget"], pins["integerBudgetSha256Lf"])
    runs = rec["parentRuns"]
    extra = rec["additionalInputsSha256Lf"]
    require(
        rec["parent"] == pins["intervalBudget"]
        and rec["parentSha256Lf"] == pins["intervalBudgetSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["freshExternalFingerprint"] is True
        and rec["externalInputs"] == parent["externalInputs"]
        and rec["restoredProjectModules"]
        == parent["restoredProjectModules"] + len(extra)
        == 106
        and rec["recheckedParentQueries"] == 118
        and runs.keys() == phase["proofs"].keys() | parent["proofs"].keys()
        and all(
            len(run) == 1
            and run[0]["leanCapMiB"] == 2048
            and run[0]["exitCode"] == run[0]["warnings"] == 0
            for run in runs.values()
        )
        and rec["additionalImports"]
        == ["EuclidInverseWork", "PaddingFactorRecovery48", "RSAEntry"]
        and proof_digest(extra)
        == "a03b977f03147f8231c3b5dd1976455fd005376cda2191f2b1f388e4ac4eb63c"
        and all(
            sha256((ROOT / path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            == digest
            for path, digest in extra.items()
        ),
        "Changed integer budget dependencies or parent replay",
    )
    budget = parent["budget"]
    require(
        rec["completeF07B1"]
        is rec["hostCorrespondence"]
        is rec["physicalMemoryClaim"]
        is rec["callbackInternalsPriced"]
        is rec["probabilityClaim"]
        is rec["completeWorkspace"]
        is False
        and rec["scope"]
        == (
            "Integer arithmetic for all modeled branches and a lossless code "
            "for the named data"
        )
        and rec["assumptions"]
        == [
            "n = p*q for primes p, q",
            "2^(width-1) <= n < 2^width",
            "quota <= 2000000",
            "e < 2^width",
            "x < n",
            "canonical comparison value and correction argument",
            "calls + remaining <= quota",
        ]
        and rec["budget"] == budget
        and rec["prefix"]
        == dict(
            first=2,
            exactInspections="u + floor(u/(p-1))",
            smallerPrime="p",
            maxInspections=2 * budget,
            maxOddInspections=budget + budget // 2,
        )
        and rec["profiles"] == {str(w): integer_profile(w, budget) for w in (256, 768)},
        "Invalid integer budget arithmetic, storage or scope",
    )
    lists = {
        path: record["axiomDependencies"] for path, record in rec["proofs"].items()
    }
    require(
        proof_digest(lists)
        == "b4e6a251b58d6a0710f26472b6eaed8b18f4c89a4f1e32976a3bb693ee059eaa",
        "Changed integer budget axiom lists",
    )
    for stem, count in (
        ("CoprimePrefix", 15),
        ("IntegerEuclid", 13),
        ("IntegerBoundary", 12),
        ("IntegerBudget", 7),
        ("IntegerWorkspace", 15),
    ):
        deps = lists[f"scripts/Check{stem}.lean"]
        names = [name.removeprefix(f"Cryptopals.{stem}.") for name in deps]
        require(len(names) == count, "Missing integer budget theorem")
        check_supplemental_proof(rec, stem, names, pinned_lists=True)
    check_live_space(pins, rec)


def live_profile(payload: int, width: int) -> dict:
    """Lengths include a sentinel for each row and one for the entire bank."""
    v = width - 16 + 2 + 21
    signed = 3 * v + 3
    row = 1 + 32 * signed
    rows = 1 + 12 * row
    return dict(
        combinedPayloadBits=payload,
        tagBits=8,
        slots=12,
        fieldsPerRow=32,
        signedBits=signed,
        rowBits=row,
        rowsBits=rows,
        totalBits=payload + 8 + rows,
    )


def check_live_space(pins: dict, parent: dict) -> None:
    """Check the register layout without inferring host or full transition coverage."""
    rec = checked_json(pins["liveSpace"], pins["liveSpaceSha256Lf"])
    runs = rec["parentRuns"]
    require(
        rec["parent"] == pins["integerBudget"]
        and rec["parentSha256Lf"] == pins["integerBudgetSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["freshExternalFingerprint"] is True
        and rec["externalInputs"] == parent["externalInputs"]
        and rec["restoredProjectModules"] == parent["restoredProjectModules"] == 106
        and rec["recheckedParentQueries"] == 180
        and runs.keys() == parent["parentRuns"].keys() | parent["proofs"].keys()
        and all(
            len(run) == 1
            and run[0]["leanCapMiB"] == 2048
            and run[0]["exitCode"] == run[0]["warnings"] == 0
            for run in runs.values()
        ),
        "Changed live storage dependencies or parent replay",
    )
    require(
        rec["completeF07B1"]
        is rec["hostCorrespondence"]
        is rec["physicalMemoryClaim"]
        is rec["callbackInternalsPriced"]
        is rec["probabilityClaim"]
        is rec["diagnosticHistory"]
        is rec["transitionCoverageComplete"]
        is False
        and rec["scope"]
        == (
            "Simultaneous storage for the fixed mathematical register layout "
            "at every controller prefix"
        )
        and rec["assumptions"] == parent["assumptions"]
        and rec["budget"] == parent["budget"]
        and rec["slots"]
        == (
            "context entry callback result bytes control candidates seed scan band "
            "split refinement"
        ).split()
        and rec["profiles"]
        == {
            w: live_profile(p["combinedPayloadBits"], int(w))
            for w, p in parent["profiles"].items()
        },
        "Invalid live storage layout or scope",
    )
    lists = {
        path: record["axiomDependencies"] for path, record in rec["proofs"].items()
    }
    require(
        proof_digest(lists)
        == "d18dcc4be8aae7ac8a5a56bb5778fdaf4b682a4e1206448ce8a5c9bc0ca6e2d8",
        "Changed live storage axiom lists",
    )
    for stem, count in (
        ("LiveBank", 13),
        ("LiveSearch", 8),
        ("LiveRefinement", 7),
        ("LiveBoundary", 7),
        ("LiveTrace", 14),
        ("LiveWhole", 12),
    ):
        deps = lists[f"scripts/Check{stem}.lean"]
        names = [name.removeprefix(f"Cryptopals.{stem}.") for name in deps]
        require(len(names) == count, "Missing live storage theorem")
        check_supplemental_proof(rec, stem, names, pinned_lists=True)
    check_return_space(pins, rec)
    check_public_widths(pins)


def check_return_space(pins: dict, parent: dict) -> None:
    """Check transition coverage in the fixed layout, including the two width joins."""
    rec = checked_json(pins["returnSpace"], pins["returnSpaceSha256Lf"])
    runs = rec["parentRuns"]
    require(
        rec["parent"] == pins["liveSpace"]
        and rec["parentSha256Lf"] == pins["liveSpaceSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["freshExternalFingerprint"] is True
        and rec["externalInputs"] == parent["externalInputs"]
        and rec["restoredProjectModules"] == parent["restoredProjectModules"] == 106
        and rec["recheckedParentQueries"] == 241
        and runs.keys() == parent["parentRuns"].keys() | parent["proofs"].keys()
        and all(
            len(run) == 1
            and run[0]["leanCapMiB"] == 2048
            and run[0]["exitCode"] == run[0]["warnings"] == 0
            for run in runs.values()
        ),
        "Changed return storage dependencies or parent replay",
    )
    require(
        rec["precomputedAnswersRequired"]
        is rec["hostCorrespondence"]
        is rec["physicalMemoryClaim"]
        is rec["callbackInternalsPriced"]
        is rec["probabilityClaim"]
        is rec["diagnosticHistory"]
        is rec["completeChallengeAcceptance"]
        is False
        and rec["scope"]
        == (
            "Arithmetic descent, return and partial list storage "
            "in the fixed mathematical layout"
        )
        and rec["gate"] == "F07-B1"
        and rec["model"] == "fixed-register-mathematical-evaluation"
        and all(
            rec[k] == parent[k] for k in ("assumptions", "budget", "profiles", "slots")
        )
        and rec["tag"] == {"callerBits": 7, "directionBits": 1}
        and rec["descentTransitions"] == ["floor", "power", "pair", "loop", "byte"]
        and rec["returnTransitions"] == ["floor", "power", "pair", "byte"]
        and rec["partialSnapshots"]
        == ["idle", "emit", "sort", "insert", "merge", "reverse", "commit"]
        and rec["entryPoints"]
        == ["Cryptopals.ReturnBridge.width256", "Cryptopals.ReturnBridge.width768"],
        "Invalid return storage scope, transition or width",
    )
    proofs = rec["proofs"]
    lists = {path: record["axiomDependencies"] for path, record in proofs.items()}
    require(
        proof_digest(lists)
        == "3d735c20c991cbe85cea07478db7748dee24f8d7d2c9e7b2e6119cad4fa6ab4e"
        and sum(map(len, lists.values())) == 82
        and all(
            name in lists["scripts/CheckReturnBridge.lean"]
            for name in rec["entryPoints"]
        ),
        "Changed return storage axiom lists",
    )
    for src, deps in lists.items():
        stem = Path(src).stem.removeprefix("Check")
        names = [name.removeprefix(f"Cryptopals.{stem}.") for name in deps]
        raw = (ROOT / src).read_text(encoding="utf-8")
        require(
            re.findall(r"^theorem (\S+)", raw, re.MULTILINE) == names
            and not re.search(r"\b(sorry|admit|native_decide|axiom)\b", raw),
            "Unchecked return storage declaration",
        )
        check_supplemental_proof(rec, stem, names, pinned_lists=True)


def check_public_widths(pins: dict) -> None:
    """Arithmetic prerequisites alone do not certify the language operations."""
    rec = checked_json(pins["publicWidths"], pins["publicWidthsSha256Lf"])
    parent = checked_json(pins["returnSpace"], pins["returnSpaceSha256Lf"])
    budget = parent["budget"]
    widths = [256, 768]
    require(
        rec["parent"] == pins["returnSpace"]
        and rec["parentSha256Lf"] == pins["returnSpaceSha256Lf"]
        and rec["compilerSha256"] == parent["compilerSha256"]
        and rec["scope"]
        == (
            "Unsigned byte lengths and signed 32-bit counter values "
            "in the mathematical model"
        )
        and rec["completeF07C1"]
        is rec["hostExecution"]
        is rec["allValuesFitInt32"]
        is False
        and rec["exactBits"] == widths
        and rec["byteLengths"] == [w // 8 for w in widths]
        and rec["quota"] == budget == rec["windowsMax"]
        and rec["inspectionCursorMax"] == 2 * budget + 2
        and rec["attemptsMax"] == budget + 1
        and rec["rangeCountMax"] == [budget * (w - 16 + 2 + 1) for w in widths]
        and max(rec["rangeCountMax"]) < 2**31,
        "Changed public width scope or counter limits",
    )
    lists = {
        path: record["axiomDependencies"] for path, record in rec["proofs"].items()
    }
    require(
        proof_digest(lists)
        == "c99a44ca13cb6230e0ed5133f7090a96a186e29896db56432be8659acac76519",
        "Changed public width proof statements or axiom lists",
    )
    names = [
        name.removeprefix("Cryptopals.PublicWidths.")
        for name in lists["scripts/CheckPublicWidths.lean"]
    ]
    check_supplemental_proof(rec, "PublicWidths", names, pinned_lists=True)


def check_failure_laws(entry: dict) -> None:
    """Keep the maximum over input laws distinct from a uniform failure rate."""
    law = checked_json(entry["lawCheck"], entry["lawCheckSha256Lf"])
    inputs = law["inputsSha256Lf"]
    for path, digest in inputs.items():
        raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(raw).hexdigest() == digest, f"Changed law check input {path}")
    script = "scripts/CheckCommonFailureLaws.lean"
    queries = re.findall(
        r"^#print axioms (\S+)",
        (ROOT / script).read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    deps = law["axiomDependencies"]
    require(
        script in inputs
        and inputs[entry["proof"]] == entry["proofSha256Lf"]
        and inputs[entry["replay"]] == entry["replaySha256Lf"]
        and law["passed"]
        and law["toolchain"] == "leanprover/lean4:v4.35.0-rc3"
        and "lean/PaddingFactorRecovery48.lean" in inputs
        and law["restoredProjectModules"]
        == sum(n.startswith("lean/") for n in inputs)
        == 84
        and law["priorQueries"] == 45
        and all(
            law[k][-1]["exitCode"] == law[k][-1]["warnings"] == 0
            for k in ("runs", "priorQueryRuns")
        )
        and len(queries) == len(deps) == 17
        and list(deps) == [f"Cryptopals.CommonFailureLaws.{n}" for n in queries]
        and all(
            set(v) <= {"propext", "Quot.sound", "Classical.choice"}
            for v in deps.values()
        ),
        "Incomplete whole-failure law evidence",
    )
    floors = law["uniformLowerBounds"]
    key_source = "lean/PaddingInitialRotation47.lean"
    fixtures = "data/rsa-set6-fixtures.json"
    transcripts = "docs/benchmarks/padding-public-transcript-current-hosts.json"
    recorded = checked_json(transcripts, inputs[transcripts])["runs"]
    fixed_key = checked_json(fixtures, inputs[fixtures])["keys"]["256"]
    factors = re.findall(
        r"^def [pq] : Nat := (\S+)",
        (ROOT / key_source).read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    require(
        key_source in inputs
        and len(factors) == 2
        and prod(int(n, 0) for n in factors)
        != prod(int(fixed_key[k], 16) for k in ("p_hex", "q_hex"))
        and all(
            recorded[k]["passed"] and len(recorded[k]["routesCompared"]) == 4
            for k in ("47", "48")
        ),
        "Different fixed-example evidence",
    )
    require(
        (floors["47"]["numerator"], floors["47"]["denominator"])
        == (8 * 255**17 - 134217728 - 178956971, 255**28)
        and floors["47"]["strict"] is False
        and (floors["48"]["numerator"], floors["48"]["denominator"])
        == (1, 294912049153)
        and floors["48"]["strict"] is True
        and law["largePrimeLower48"]
        == {
            "numerator": 1,
            "denominator": 196608032769,
            "strict": True,
            "minimumPrime": 2**40,
        }
        and law["uniformCeilings"]["47"]
        == {"minimumSuccesses": 163349757635100134273912116164, "population": 255**28}
        and law["uniformCeilings"]["48"]
        == {
            "all": "((p-1)*(q-1)+1)/(p*q)",
            "positive": "((p-1)*(q-1))/(p*q-1)",
            "units": "1",
        }
        and law["worstCaseOverUnrestrictedLaws"] == {"47": 1, "48": 1}
        and law["fixture47MatchesCounterexampleModulus"] is False
        and law["distinctSuccessfulFixturesPerChallenge"] == {"47": 1, "48": 1},
        "Changed failure bounds or fixture scope",
    )


def check_counterexamples(data: dict, plan: dict) -> None:
    """A successful replay of a lower bound cannot establish an upper bound."""
    entry = data["counterexamples47and48"]
    require(
        entry["open"] == data["openChallengeIds"] == [47, 48]
        and all(
            data["challengeResultWork"][str(n)]["status"] == "open"
            for n in entry["open"]
        )
        and not entry["positiveBoundEstablished"],
        "Counterexamples changed into a positive claim",
    )
    proof = checked_json(entry["proof"], entry["proofSha256Lf"])
    fresh = checked_json(entry["replay"], entry["replaySha256Lf"])
    expected = plan["focusedClosures"]["47-48-common"]
    summary, order = fresh["summary"], fresh["serialOrder"]
    runs = fresh["compilations"]
    batches = fresh["inventory"]["generatedBatches"]
    modules = json.dumps(sorted(order), separators=(",", ":")).encode()
    require(
        proof["passed"]
        and fresh["passed"]
        and fresh["scope"] == "47-48-common"
        and fresh["freshProjectSources"]
        and not fresh["allTrackedProjectModules"]
        and fresh["toolchain"] == plan["toolchain"]
        and len(set(order)) == len(order) == summary["modules"] == expected["modules"]
        and sha256(modules).hexdigest() == expected["moduleSetSha256"]
        and set(runs)
        == set(order) | {f"GeneratedClosureQuery{i:04d}" for i in range(batches)}
        and all(series and series[-1]["exitCode"] == 0 for series in runs.values()),
        "Incomplete counterexample replay",
    )
    pins = proof["sourceSha256LF"]
    require(
        {f"lean/{m}.lean" for m in proof["freshModules"]} == set(pins)
        and set(proof["freshCompile"]) == set(proof["freshModules"])
        and all(r["exitCode"] == 0 for r in proof["freshCompile"].values()),
        "Incomplete counterexample proof group",
    )
    for source, digest in pins.items():
        raw = (ROOT / source).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(raw).hexdigest() == digest, f"Changed proof input {source}")
    for module in order:
        source = f"lean/{module}.lean"
        raw = (ROOT / source).read_bytes().replace(b"\r\n", b"\n")
        require(
            sha256(raw).hexdigest() == fresh["sourcePins"][source]["sha256Lf"],
            f"Changed counterexample replay input {source}",
        )
    deps, actual = proof["axiomDependencies"], fresh["axioms"]
    allowed = {"propext", "Classical.choice", "Quot.sound"}
    require(
        set(proof["theorems"]) == set(deps)
        and proof["theoremCount"] == len(proof["theorems"]) == len(deps) == 45
        and len(actual)
        == summary["distinctNames"]
        == fresh["inventory"]["queryNamesRoundTripped"]
        == 244
        and set(fresh["allowedAxioms"]) == set(proof["allowedAxioms"]) == allowed
        and all(set(used) <= allowed for used in actual.values())
        and all(actual.get(name) == used for name, used in deps.items()),
        "Unmatched counterexample names or axioms",
    )


def check_source_checkpoint(data: dict, registry: dict) -> None:
    """Check the pinned partial result without requiring its local build cache."""
    entry = data["cleanSourceCheckpoint"]
    result = checked_json(entry["receipt"], entry["sha256Lf"])
    through = entry["throughSet"]
    rows = [
        n for n in data["acceptedChallengeIds"] if min(8, (n - 1) // 8 + 1) <= through
    ]
    compare, summary = result["scopedComparison"], result["summary"]
    require(
        result["passed"]
        and not result["allTrackedProjectModules"]
        and result["prebuiltProjectImports"] == 0
        and result["toolchain"] == registry["toolchain"]
        and result["throughSet"] == through
        and 1 <= through <= 8
        and result["registeredRows"] == rows
        and result["openChallenges"] == data["openChallengeIds"]
        and compare["inventorySha256Lf"] == data["scopedInventorySha256Lf"]
        and compare["distinctNames"] == entry["registeredNames"],
        "Source checkpoint challenge scope changed",
    )
    order, jobs = result["serialOrder"], result["jobs"]
    runs = [attempt for job in jobs.values() for attempt in job["runs"]]
    require(
        len(order) == len(set(order)) == summary["modules"] == summary["compilerJobs"]
        and set(order) == set(jobs)
        and all(
            job["runs"] and job["runs"][-1]["exitCode"] == 0 for job in jobs.values()
        )
        and len(runs) == len(jobs) + summary["retries"]
        and sum(run["warnings"] for run in runs) == summary["warnings"]
        and sum(job["checks"] for job in jobs.values()) == summary["queries"]
        and len(result["axioms"]) == summary["distinctNames"] <= summary["queries"],
        "Source checkpoint compilation totals differ",
    )
    registered = {n: g["axioms"] for g in registry["axiomGroups"] for n in g["names"]}
    names = result["axioms"]
    shared = {n: names[n] for n in names.keys() & registered.keys()}
    require(
        len(shared) == entry["registeredNames"]
        and proof_digest(shared) == compare["dependenciesSha256"]
        and all(used == registered[n] for n, used in shared.items())
        and all(
            set(used) <= {"propext", "Quot.sound", "Classical.choice"}
            for used in names.values()
        ),
        "Source checkpoint dependencies differ",
    )
    # A resumed prefix must retain the actual jobs and answers, including the
    # non-registered names. A matching module count alone cannot show reuse.
    while entry.get("previous"):
        old = entry["previous"]
        original = checked_json(old["receipt"], old["sha256Lf"])
        require(
            original["passed"]
            and not original["allTrackedProjectModules"]
            and original["prebuiltProjectImports"] == 0
            and 1 <= original["throughSet"] == old["throughSet"] < entry["throughSet"]
            and original["scopedComparison"]["distinctNames"] == old["registeredNames"]
            and original["scopedComparison"]["inventorySha256Lf"]
            == data["scopedInventorySha256Lf"]
            and original["toolchain"] == result["toolchain"]
            and original["externalInputs"] == result["externalInputs"]
            and original["compilerFormat"] == result["compilerFormat"]
            and original["openChallenges"] == result["openChallenges"]
            and original["registeredRows"]
            == result["registeredRows"][: len(original["registeredRows"])]
            and original["serialOrder"]
            == result["serialOrder"][: len(original["serialOrder"])]
            and all(
                result[section].get(key) == value
                for section in ("sourcePins", "jobs", "axioms")
                for key, value in original[section].items()
            ),
            "Earlier source checkpoint differs from the resumed prefix",
        )
        entry, result = old, original


def proof_digest(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(raw.encode()).hexdigest()


def curve_proof_lists(data: dict) -> dict:
    entry = data["curveDeclarationReplay"]
    report = checked_json(entry["receipt"], entry["sha256Lf"])
    context = report["context"]
    snapshot = checked_json(entry["snapshot"], context["curveSnapshotSha256Lf"])
    evidence = report["evidence"]
    compiled = evidence["compiled"]
    summary = report["summary"]
    require(
        report["passed"]
        and not report["completeF23"]
        and not report["allTrackedProjectModules"]
        and not report["nativeReleaseChecked"]
        and snapshot["passed"]
        and not snapshot["completeF23"]
        and len(evidence["queries"]) == 1
        and len(compiled) == summary["rebuiltModules"]
        and len(compiled) + summary["prebuiltModules"] == context["importModules"]
        and all(
            item["runs"] and item["runs"][-1]["exitCode"] == 0
            for item in [*compiled.values(), *evidence["queries"]]
        ),
        "Invalid curve proof rebuild",
    )
    answers = evidence["queries"][0]["axioms"]
    declarations = context["declarations"]
    require(
        answers.keys() == declarations.keys()
        and len(set(declarations.values())) == summary["directQueryImports"]
        and set(declarations.values()) <= compiled.keys()
        and len(answers)
        == report["distinctNames"]
        == snapshot["distinctRecordedProofNames"]
        and proof_digest(sorted(answers)) == snapshot["namesSha256"]
        and proof_digest(answers) == report["allListsSha256"],
        "Curve results differ from the pinned names or declaring modules",
    )
    previous = {}
    for stem, count in context["groupSizes"].items():
        path = f"docs/benchmarks/{stem}.json"
        proof = checked_json(path, snapshot["inputsSha256Lf"][path])
        names = proof.get("theoremNames", proof.get("theorems", []))
        require(
            len(set(names)) == len(names) == count and set(names) <= answers.keys(),
            "Invalid curve component names",
        )
        if "axiomDependencies" in proof:
            old = proof["axiomDependencies"]
            require(
                set(names) == old.keys()
                and all(answers[n] == sorted(v) for n, v in old.items()),
                "Changed individual curve dependencies",
            )
            previous.update({n: answers[n] for n in old})
    require(
        len(previous)
        == report["comparedToEarlierIndividualLists"]
        == context["previouslyIndividual"]
        and proof_digest(previous) == report["earlierListsSha256"]
        and sorted(answers.keys() - previous.keys()) == context["newIndividualResults"],
        "Curve baseline comparison differs",
    )
    return answers


def supporting_proofs(data: dict) -> dict:
    """Pin supporting results separately from the accepted challenge conclusions."""
    negative = data["counterexamples47and48"]
    validation = data["conditionalResult56"]
    scalar = data["conditionalResult66"]
    claim = json.loads((ROOT / scalar["receipt"]).read_bytes())
    inputs = {
        "counterexamples47and48": (negative["proof"], negative["proofSha256Lf"]),
        "validation56": (
            validation["validationReceipt"],
            validation["validationReceiptSha256Lf"],
        ),
        "scalar66": (
            claim["combinedScopedReplay"],
            scalar["combinedScopedReplaySha256Lf"],
        ),
    }
    groups = {"curveOrder59": curve_proof_lists(data)}
    for label, (path, digest) in inputs.items():
        proof = checked_json(path, digest)
        names = proof["theorems"] + proof.get("supplementaryQueries", [])
        require(
            proof["passed"]
            and len(names) == len(set(names))
            and set(names) == proof["axiomDependencies"].keys(),
            f"Incomplete supporting group {label}",
        )
        groups[label] = proof["axiomDependencies"]
    merged = {}
    for label, names in groups.items():
        for name, used in names.items():
            require(
                used == sorted(set(used))
                and set(used) <= {"propext", "Quot.sound", "Classical.choice"}
                and merged.setdefault(name, used) == used,
                f"Invalid or inconsistent supporting list in {label} for {name}",
            )
    return groups


def check_build_accounting(data: dict, front: str) -> None:
    """Keep the planning counts separate from accepted proof evidence."""
    plan = json.loads((ROOT / data["trackedBuildPlanningReceipt"]).read_bytes())
    registry = check_registration(data, plan)
    check_registered_replay(data, registry)
    check_counterexamples(data, plan)
    check_failure_laws(data["counterexamples47and48"])
    check_statistical_acceptance(data)
    check_supplemental_bounds(data)
    check_resource_acceptance(data)
    check_source_checkpoint(data, registry)
    supporting_proofs(data)
    graph, scanner = plan["graph"], plan["scanner"]
    total = graph["modules"]
    require(
        total == graph["registered"] == plan["allTracked"]["modules"]
        and not graph["missingRegistrations"],
        "Tracked registration counts differ",
    )
    require(
        total == plan["defaultClosure"]["modules"] + plan["outsideDefaults"]["modules"],
        "Default and additional module counts differ",
    )
    require(
        total
        == plan["defaultAndAllAuditClosures"]["modules"]
        + len(graph["outsideDefaultsAndAllAuditImports"]),
        "Audit closure counts differ",
    )
    require(
        total == plan["allTracked"]["timed"] + plan["allTracked"]["untimed"],
        "Build timing counts differ",
    )
    public = scanner["publicNamesAtProjectRoot"]
    require(
        public
        == scanner["distinctStaticQueries"]
        - scanner["staticQueriesOutsideScannedDeclarations"]
        + scanner["requiringGeneratedQueries"],
        "Theorem inventory counts differ",
    )
    require(
        scanner["queryNamesRoundTripped"]
        == public + scanner["staticQueriesOutsideScannedDeclarations"]
        and public - scanner["requiringGeneratedQueries"]
        <= scanner["staticReferencesVisibleByImport"]
        <= public
        - scanner["requiringGeneratedQueries"]
        + scanner["repeatedStaticQueries"],
        "Axiom query schedule does not reconcile",
    )
    coverage = (ROOT / "docs/PROOF_COVERAGE.md").read_text(encoding="utf-8")
    for count in (total, public):
        require(
            f"{count:,}" in front and f"{count:,}" in coverage,
            f"Stale planning count in live summary or coverage document: {count}",
        )


def check_scoped_result56(data: dict) -> None:
    """Distinguish the population premise, joint event and optional stopping rule."""
    result = data["conditionalResult56"]
    require(
        56 in data["acceptedChallengeIds"]
        and result["status"] == "accepted-under-H_RC4"
        and result["populationLawProved"] is False,
        "Challenge 56 needs the explicit population premise",
    )
    require(
        result["evidenceEvent"] == "validation_pass AND operational_failure"
        and result["conditionsOnPass"] is False
        and result["validationRejectionIncluded"] is False
        and result["operationalCalibrationRejectionIncluded"] is True,
        "Challenge 56 validation and operational events differ",
    )
    for statement in (
        result["empiricalEvidence"],
        data["acceptedWithNamedLimits"]["56"],
    ):
        require(
            "joint" in statement.lower()
            and not re.search(
                r"condition(?:s|al|ed|ing) on (?:test |validation )?pass",
                statement.lower(),
            ),
            "Challenge 56 empirical claim must describe the joint event",
        )
    proofs = ROOT / result["validationReceipt"]
    raw = proofs.read_bytes().replace(b"\r\n", b"\n")
    require(
        sha256(raw).hexdigest() == result["validationReceiptSha256Lf"],
        "Changed validation-probability receipt",
    )
    replay = json.loads(raw)
    require(
        replay["passed"]
        and replay["toolchain"] == "Lean 4.35.0-rc3"
        and replay["freshModules"]
        == ["ValidationProbability", "AuditValidationProbability"]
        and set(replay["measurements"]) == {*replay["freshModules"], "Supplement"}
        and all(
            m["warnings"] == 0 and m["leanCapMiB"] == 2048
            for m in replay["measurements"].values()
        ),
        "Invalid validation-probability replay",
    )
    for path, digest in (
        replay["sourceSha256LF"] | replay["prebuiltSourceSha256LF"]
    ).items():
        source = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(source).hexdigest() == digest, f"Changed proof source {path}")
    names = replay["theorems"]
    extra = replay["supplementaryQueries"]
    deps = replay["axiomDependencies"]
    required = {
        "Cryptopals.ValidationProbability." + name
        for name in (
            "joint_130_tripled",
            "failure_given_pass",
            "rare_pass_witness",
            "stopped_128",
            "stopped_128_requires_hypothesis",
            "rejection_threshold_iff",
        )
    }
    require(
        required <= set(names)
        and len(names) == replay["theoremCount"]
        and set(names + extra) == deps.keys()
        and len(names + extra) == len(deps)
        and all(
            set(used) <= {"propext", "Classical.choice", "Quot.sound"}
            for used in deps.values()
        ),
        "Missing validation result or unexpected axiom",
    )
    bench = ROOT / "docs/benchmarks"
    paper = bench / "paper-scope-p21-p24.json"
    archived = json.loads(paper.read_bytes())
    operational = "Cryptopals.RC4HostResult56.conditional_finish_failure_130_tripled"
    require(
        {
            operational,
            "Cryptopals.RC4EmpiricalGate.uniform_key_empirical_pass_and_failure_128",
            "Cryptopals.RC4EmpiricalInterior.uniform_key_integer_guard_false_interior_130",
            "Cryptopals.RC4ScoreMomentTotal.uniform_key_rejection_130",
        }
        <= set(extra)
        and all(archived["axiomDependencies"][q] == deps[q] for q in extra),
        "Historical and current Challenge 56 axiom lists differ",
    )

    def row(filename):
        rows = json.loads((bench / filename).read_bytes())["rows"]
        matches = [r for r in rows if r["challenge"] == 56]
        require(len(matches) == 1, "Expected one Challenge 56 row")
        return matches[0]

    math = row("challenge-mathematics-1-66.json")
    probability = row("mathematical-probability-ledger.json")
    pin = paper.read_bytes().replace(b"\r\n", b"\n")
    require(
        math["proofReceipt"]
        == probability["proofReceipt"]
        == paper.relative_to(ROOT).as_posix()
        and math["proofReceiptSha256"] == probability["proofReceiptSha256"]
        and math["proofReceiptSha256"]
        in {sha256(pin).hexdigest(), sha256(pin.replace(b"\n", b"\r\n")).hexdigest()}
        and operational in math["exactTheoremNames"]
        and "H_RC4" in probability["samplingLaw"]
        and probability["wholeFailureBound"] == {"numerator": 3, "denominator": 2**130}
        and probability["boundCoversWrongAndAbsentOutputs"] is True
        and probability["applicableEvents"]["calibration_rejection"].startswith(
            "included:"
        ),
        "Challenge 56 proof or operational event changed",
    )


def check_scoped_result66(path: Path) -> None:
    """Check the numeric endpoints and their supporting receipt chain."""
    claim = json.loads(path.read_bytes())
    require(
        claim["accepted"]
        and claim["challenge"] == 66
        and not claim["completeProjectRelease"],
        "Expected scoped Challenge 66 acceptance",
    )
    replay = json.loads((ROOT / claim["combinedScopedReplay"]).read_bytes())
    proofs = claim["proofReceipts"]
    inputs = replay["sourceReceiptSha256Lf"]
    require(
        replay["passed"]
        and len(proofs) == len(set(proofs)) == 7
        and set(inputs) == {*proofs, claim["nativeCheckReceipt"]},
        "Incomplete Challenge 66 receipt chain",
    )
    names = set()
    for file, digest in inputs.items():
        raw = (ROOT / file).read_bytes().replace(b"\r\n", b"\n")
        receipt = json.loads(raw)
        require(
            sha256(raw).hexdigest() == digest and receipt["passed"],
            f"Changed Challenge 66 evidence {file}",
        )
        if file in proofs:
            names.update(receipt.get("theorems", receipt.get("theoremNames", ())))
    for group in ("sourceSha256LF", "recordedHostInputsSha256Lf"):
        for file, digest in replay[group].items():
            raw = (ROOT / file).read_bytes().replace(b"\r\n", b"\n")
            require(
                sha256(raw).hexdigest() == digest, f"Changed Challenge 66 source {file}"
            )
    require(
        set(replay["sourceSha256LF"])
        == {f"lean/{module}.lean" for module in replay["freshModules"]}
        and list(replay["freshCompile"]) == replay["freshModules"]
        and all(row["exitCode"] == 0 for row in replay["freshCompile"].values()),
        "Missing Challenge 66 compile evidence",
    )
    prefix = "Cryptopals.Fault66ScalarDomain.scalar_"
    require(
        claim["wholeResultTheorem"] == prefix + "wrong_or_missing_at_most_target"
        and claim["hostContractTheorem"]
        == prefix + "host_wrong_or_missing_at_most_target"
        and {claim["wholeResultTheorem"], claim["hostContractTheorem"]} <= names,
        "Expected numeric Challenge 66 conclusions",
    )
    require(
        set(replay["theorems"]) == names == set(replay["axiomDependencies"])
        and len(replay["theorems"]) == replay["theoremCount"] == len(names)
        and set(replay["allowedAxioms"])
        == set(claim["axioms"])
        == {"propext", "Classical.choice", "Quot.sound"}
        and all(
            set(used) <= set(claim["axioms"])
            for used in replay["axiomDependencies"].values()
        ),
        "Unmatched Challenge 66 names or axioms",
    )
    check_fresh_dependencies66(claim, replay)


def check_fresh_dependencies66(claim: dict, replay: dict) -> None:
    """Tie the seven support groups to their isolated project-source replay."""
    raw = (ROOT / claim["freshDependencyReplay"]).read_bytes().replace(b"\r\n", b"\n")
    require(
        sha256(raw).hexdigest() == claim["freshDependencyReplaySha256Lf"],
        "Changed Challenge 66 dependency receipt",
    )
    fresh = json.loads(raw)
    order, pins = fresh["serialOrder"], fresh["sourcePins"]
    summary, runs = fresh["summary"], fresh["compilations"]
    require(
        fresh["passed"]
        and fresh["scope"] == "66-supported"
        and fresh["toolchain"] == "leanprover/lean4:v4.35.0-rc3"
        and fresh["freshProjectSources"]
        and not fresh["allTrackedProjectModules"]
        and len(order) == len(set(order)) == summary["modules"] == 325
        and set(replay["freshModules"]) <= set(order) <= runs.keys()
        and all(series and series[-1]["exitCode"] == 0 for series in runs.values()),
        "Incomplete Challenge 66 dependency replay",
    )
    require(
        {f"lean/{module}.lean" for module in order}
        == {path for path in pins if path.endswith(".lean")},
        "Missing Challenge 66 dependency pins",
    )
    for module in order:
        path = f"lean/{module}.lean"
        source = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        require(
            sha256(source).hexdigest() == pins[path]["sha256Lf"],
            f"Changed Challenge 66 dependency {path}",
        )
    axioms = fresh["axioms"]
    allowed = set(claim["axioms"])
    require(
        len(axioms)
        == summary["distinctNames"]
        == fresh["inventory"]["queryNamesRoundTripped"]
        and len(axioms) <= summary["queries"]
        and set(fresh["allowedAxioms"]) == allowed
        and all(set(used) <= allowed for used in axioms.values())
        and all(
            axioms.get(name) == used
            for name, used in replay["axiomDependencies"].items()
        ),
        "Unmatched Challenge 66 dependency names or axioms",
    )


def main() -> None:
    data = json.loads(LEDGER.read_text(encoding="utf-8"))
    accepted = data["acceptedChallengeIds"]
    opened = data["openChallengeIds"]
    deferred = data["deferredChallengeIds"]
    all_ids = accepted + opened + deferred
    require(len(all_ids) == len(set(all_ids)), "Challenge dispositions overlap")
    require(
        set(all_ids) == set(range(1, 67)), "Challenge dispositions do not cover 1–66"
    )
    require(len(accepted) == data["acceptedCount"], "Accepted count differs from IDs")
    require(len(opened) == data["openCount"], "Open count differs from IDs")
    require(not deferred, "The live ledger unexpectedly has deferred challenges")
    require(
        set(map(int, data["challengeResultWork"])) == set(opened),
        "Open challenge detail differs from open challenge IDs",
    )

    gates = data["openAcceptanceGates"]
    gate_ids = [entry["id"] for entry in gates]
    require(len(gate_ids) == len(set(gate_ids)), "Duplicate open gate")
    require(
        len(gate_ids) == data["openGateCount"], "Open gate count differs from entries"
    )
    require(
        data["openChallengeAcceptanceGateCount"]
        + data["openCrossChallengeReleaseGateCount"]
        == len(gate_ids),
        "Challenge and cross-challenge gate counts do not add up",
    )
    require(
        set(data["substantiveOpenGateIds"] + data["registrationAndPublicationGateIds"])
        == set(gate_ids),
        "Substantive and publication gate lists do not cover the open gates",
    )
    units = data["exactRemainingWorkUnits"]
    unit_ids = [entry["id"] for entry in units]
    require(len(unit_ids) == len(set(unit_ids)), "Duplicate work unit")
    require(
        len(unit_ids) == data["exactRemainingWorkUnitCount"],
        "Work-unit count differs from entries",
    )
    require(
        {entry["gate"] for entry in units} == set(gate_ids),
        "Work units do not cover exactly the open gates",
    )
    for entry in units:
        require(entry["status"] == "open", f"{entry['id']} is not open")
        require(
            set(entry["dependsOn"]) <= set(unit_ids),
            f"Unknown unit dependency in {entry['id']}",
        )

    plan = data["gateExecutionPlan"]
    require(
        [entry["step"] for entry in plan] == list(range(1, len(plan) + 1)),
        "Gate execution steps are not consecutive",
    )
    require(
        {entry["gate"] for entry in plan} == set(gate_ids)
        and len(plan) == len(gate_ids),
        "Gate execution plan does not cover every open gate exactly once",
    )
    scheduled = set()
    for entry in plan:
        require(
            entry["status"] == "open", f"Scheduled gate {entry['gate']} is not open"
        )
        require(
            set(entry["dependsOn"]) <= scheduled,
            f"Gate {entry['gate']} is scheduled before a prerequisite",
        )
        scheduled.add(entry["gate"])

    layers = data["remainingByLayer"]
    layer_names = (
        "challengeResults",
        "substantiveCrossChallenge",
        "inventoryBuildHandoff",
    )
    layer_gates = [gate for name in layer_names for gate in layers[name]["gateIds"]]
    require(
        len(layer_gates) == len(set(layer_gates)) and set(layer_gates) == set(gate_ids),
        "Remaining layers do not partition the open gates",
    )
    for name in layer_names:
        count = sum(unit["gate"] in layers[name]["gateIds"] for unit in units)
        require(
            count == layers[name]["workUnitCount"],
            f"{name} work-unit count differs from detailed entries",
        )
    require(
        layers["challengeResults"]["challengeIds"] == opened,
        "Challenge-result layer differs from open IDs",
    )
    require(
        len(layers["challengeResults"]["gateIds"])
        == data["openChallengeAcceptanceGateCount"],
        "Challenge-result gate count differs from layer",
    )
    require(
        len(gate_ids) - len(layers["challengeResults"]["gateIds"])
        == data["openCrossChallengeReleaseGateCount"],
        "Cross-challenge gate count differs from layer",
    )
    require(
        layers["optionalStrongerRC4"]["challengeId"] in accepted,
        "RC4 optional upgrade is not an accepted conditional result",
    )
    require(
        layers["optionalStrongerRC4"]["gateCount"] == 0,
        "Optional RC4 upgrade was accidentally made a release gate",
    )
    check_scoped_result56(data)
    result66 = data["conditionalResult66"]
    require(
        66 in accepted and result66["status"].startswith("accepted-under-"),
        "Challenge 66 conditional disposition is inconsistent",
    )
    require(
        (ROOT / result66["receipt"]).is_file(),
        "Missing Challenge 66 scoped acceptance receipt",
    )
    check_scoped_result66(ROOT / result66["receipt"])
    require(
        data["finalReleaseStatus"].startswith("open"),
        "Final release was marked closed without the release gates",
    )
    require(
        re.fullmatch(r"[0-9a-f]{40}", data["proofEvidenceCutoffCommit"]) is not None,
        "Proof evidence cutoff is not a full commit ID",
    )
    require(
        "Uncommitted" in data["proofEvidenceCutoffMeaning"],
        "Machine ledger does not exclude uncommitted drafts",
    )

    classes = data["ledgerDocumentClasses"]
    for name in (
        classes["liveAuthorities"]
        + classes["topicLedgersWithLivePointerAndHistoricalBody"]
        + classes["historicalSnapshots"]
    ):
        path = ROOT / name
        require(path.is_file(), f"Missing status document: {name}")
        if name != "docs/LIVE_CLOSURE_LEDGER.json":
            content = path.read_text(encoding="utf-8")
            require(
                "CURRENT_STATUS.md" in content or name == "docs/CURRENT_STATUS.md",
                f"Status document lacks canonical pointer: {name}",
            )
            if name in classes["topicLedgersWithLivePointerAndHistoricalBody"]:
                check_live_summaries(name, content, data)
                opening = "\n".join(content.splitlines()[:8])
                require(
                    "CURRENT_STATUS.md" in opening
                    and "LIVE_CLOSURE_LEDGER.json" in opening,
                    f"Topic ledger lacks both live pointers near top: {name}",
                )
                for token in (
                    data["asOf"],
                    data["proofEvidenceCutoffCommit"][:8],
                    f"{data['acceptedCount']}/66",
                    "47",
                    "48",
                    "66",
                    str(data["exactRemainingWorkUnitCount"]),
                    str(data["openGateCount"]),
                    "H_RC4",
                    "F07-B2 accepted",
                    "95% simultaneous confidence",
                    "F22/F23/F27",
                    "OPEN",
                ):
                    require(
                        token in opening, f"Topic ledger opening lacks {token}: {name}"
                    )
                require(
                    "**Live closure index" not in opening,
                    f"Topic ledger retains a duplicate generic banner: {name}",
                )

    status = (ROOT / data["authority"]).read_text(encoding="utf-8")
    require(
        "## Snapshot: what remains" in status,
        "Canonical status has no short live snapshot",
    )
    front = status.split("## Evidence and gate detail", 1)[0]
    check_build_accounting(data, front)
    for token in (
        str(data["acceptedCount"]),
        "47",
        "48",
        "66",
        str(data["exactRemainingWorkUnitCount"]),
        str(data["openGateCount"]),
        "H_RC4",
        data["proofEvidenceCutoffCommit"],
        "unassessed",
    ):
        require(token in front, f"Canonical status front lacks {token}")
    for unit_id in unit_ids:
        require(f"**{unit_id}**" in front, f"Canonical status lacks unit {unit_id}")

    receipts = data["checkedComponentsWithoutChallengeAcceptance"]
    require(
        len({entry["id"] for entry in receipts}) == len(receipts),
        "Duplicate checked-component ID",
    )
    require(
        len({entry["receipt"] for entry in receipts}) == len(receipts),
        "Duplicate checked-component receipt",
    )
    require(
        f"The {len(receipts)} checked component receipts"
        in data["workUnitCountingRule"],
        "Published component-receipt count differs from entries",
    )
    require(
        f"The {len(receipts)} component receipts" in front,
        "Canonical status has a stale component-receipt count",
    )
    for entry in receipts:
        require(
            (ROOT / entry["receipt"]).is_file(),
            f"Missing checked-component receipt: {entry['receipt']}",
        )

    print(
        f"Live ledger consistent: {len(accepted)} scoped accepted, "
        f"{len(opened)} open, F07-B1 accepted for the mathematical layout, "
        "F07-B2 accepted for fixed Python experiments, "
        f"{len(gates)} gates, {len(units)} work units; "
        f"{len(receipts)} component receipts present."
    )


if __name__ == "__main__":
    main()

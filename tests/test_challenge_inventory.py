"""Failure cases for the ordered proof inventory and its admission boundaries."""

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_challenge_inventory as inventory  # noqa: E402
import check_ordered_results as ordered  # noqa: E402


@pytest.mark.parametrize(
    "numerator,denominator",
    [(1, 2**128 - 1), (-1, 1), (0, 0), (False, 1), (0.0, 1), (0, -1)],
)
def test_failure_limit_uses_exact_integers(numerator, denominator):
    with pytest.raises(ValueError, match="Invalid bound"):
        inventory.check_budget(
            {
                "challenge": 1,
                "wholeFailureBound": {
                    "numerator": numerator,
                    "denominator": denominator,
                },
            }
        )


def test_historical_rows_need_matching_domains_and_failure_events():
    math = ordered.load(inventory.MATH)
    probability = ordered.load(inventory.PROB)
    rows = inventory.historical_rows(math, probability)
    assert len(rows) == 57
    assert len(rows[42]["names"]) == 11
    assert len(rows[42]["evidence"]) == 2
    for field in ("domain", "wholeBadEvent", "proofReceipt", "emptyEventTheorem"):
        altered = copy.deepcopy(probability)
        altered["rows"][0][field] = "changed"
        with pytest.raises(ValueError, match="Claim and event"):
            inventory.historical_rows(math, altered)
    probability["rows"][0]["boundCoversWrongAndAbsentOutputs"] = False
    with pytest.raises(ValueError, match="Wrong event"):
        inventory.historical_rows(math, probability)


def test_wrong_supplemental_proof_rejected(monkeypatch):
    math = ordered.load(inventory.MATH)
    probability = ordered.load(inventory.PROB)
    monkeypatch.setattr(inventory, "EXTRA42", math["rows"][0]["proofReceipt"])
    with pytest.raises(ValueError, match="Missing or ambiguous"):
        inventory.historical_rows(math, probability)


def test_additive_proof_cannot_hide_a_changed_earlier_definition():
    historical = b"def f := 2\n\ndef goodValues (x : Nat) := x\n"
    revised = historical.replace(
        b"def goodValues",
        b"theorem outputEvent_selects (x : Nat) : x=x := rfl\n\ndef goodValues",
    )
    assert inventory.check_addition(historical, revised)
    with pytest.raises(ValueError, match="earlier declaration"):
        inventory.check_addition(historical, revised.replace(b":= 2", b":= 3"))


def test_missing_result_cannot_be_substituted_by_same_count():
    for number, names in ordered.endpoints().items():
        endpoint, _, _ = inventory.conclusion(number, names)
        changed = ["Another.theorem" if name == endpoint else name for name in names]
        with pytest.raises(ValueError, match="Missing reviewed endpoint"):
            inventory.conclusion(number, changed)


def test_replay_needs_real_imports_and_a_scheduled_name():
    plan = {
        "queries": {"static": {"AuditAlpha": ["Alpha.ok"]}},
        "projectImports": {"AuditAlpha": ["Alpha"], "Alpha": []},
        "serialOrder": ["Alpha", "AuditAlpha"],
        "sourcePins": {"lean/Alpha.lean": {}, "lean/AuditAlpha.lean": {}},
    }
    entry, query, closure = ordered.group(plan, 60, ["Alpha.ok"])
    assert entry["recompiledModules"] == ["Alpha"]
    assert closure == {"AuditAlpha", "Alpha"}
    assert query == "import Alpha\n\n#print axioms Alpha.ok\n"
    with pytest.raises(ValueError, match="Missing static query"):
        ordered.group(plan, 60, ["Alpha.some_other_name"])
    plan["projectImports"]["AuditAlpha"] = []
    with pytest.raises(ValueError, match="Invalid imports"):
        ordered.group(plan, 60, ["Alpha.ok"])


def test_ordered_replay_catches_modified_audits():
    receipt = json.loads(ordered.RECEIPT.read_bytes())
    assert [r["round"] for r in receipt["results"]] == [f"F{i}" for i in range(15, 21)]
    for entry in receipt["results"]:
        run = entry["execution"]
        ordered.check_execution(entry, run)
        changed = copy.deepcopy(run)
        changed["axioms"].pop(entry["orderedNames"][0])
        with pytest.raises(ValueError, match="Missing or reordered"):
            ordered.check_execution(entry, changed)
        changed = copy.deepcopy(run)
        changed["axioms"][entry["orderedNames"][0]].append("extra")
        with pytest.raises(ValueError, match="Unexpected axiom"):
            ordered.check_execution(entry, changed)


def test_scoped_report_keeps_the_two_open_results():
    report = json.loads(inventory.TARGET.read_bytes())
    assert report["open"] == [47, 48]
    assert report["scoped"] == 64
    assert [r["challenge"] for r in report["orderedRows"]] == list(range(1, 67))
    assert [r["challenge"] for r in report["orderedRows"] if r["status"] == "open"] == [
        47,
        48,
    ]
    assert not report["completeF24"]
    assert not report["freshCombinedBuild"]


def test_claims_require_the_recorded_declaration_map(monkeypatch):
    declarations = {"N.foo": "Foo"}
    plan = {
        "declarations": declarations,
        "sourcePins": {"lean/Foo.lean": {"sha256Lf": "0" * 64}},
    }
    forecast = {
        "scanner": {"declarationsSha256": inventory.build.fingerprint(declarations)}
    }
    rows = {1: {"names": ["N.foo"]}}
    monkeypatch.setattr(inventory.replay, "check_pins", lambda paths, pins: None)
    assert inventory.bind_declarations(rows, plan, forecast) == 1
    assert rows[1]["declarations"]["N.foo"]["file"] == "lean/Foo.lean"
    rows[1]["names"].append("N.nonexistent")
    with pytest.raises(ValueError, match="Unresolved theorem"):
        inventory.bind_declarations(rows, plan, forecast)
    declarations["N.foo"] = "Unrelated"
    with pytest.raises(ValueError, match="stale declaration map"):
        inventory.bind_declarations(rows, plan, forecast)


def test_open_results_cannot_be_filled_with_one_sided_claims():
    live = {"openChallengeIds": [47, 48], "acceptedChallengeIds": [1]}
    with pytest.raises(ValueError, match="dispositions differ"):
        inventory.bind({1: {}, 47: {}}, {}, live)


def test_missing_job_and_unapproved_axiom_reject_a_row():
    accepted = sorted(set(range(1, 67)) - {47, 48})
    live = {"openChallengeIds": [47, 48], "acceptedChallengeIds": accepted}
    row = {
        "names": ["N.foo"],
        "axioms": {"N.foo": ["propext"]},
        "bound": {"numerator": 0, "denominator": 1},
        "evidence": ["receipt"],
    }
    rows = {k: copy.deepcopy(row) for k in accepted}
    jobs = {"N.foo": ["AuditFoo"]}
    _, unique = inventory.bind(rows, jobs, live)
    assert unique == 1
    with pytest.raises(ValueError, match="No scheduled query"):
        inventory.bind(rows, {}, live)
    for invalid in (["new_axiom"], ["Quot.sound"]):
        rows[60]["axioms"]["N.foo"] = invalid
        with pytest.raises(ValueError, match="inconsistent axioms"):
            inventory.bind(rows, jobs, live)


def test_live_registration_catches_drift():
    data = json.loads(inventory.ledger.LEDGER.read_bytes())
    plan = json.loads(inventory.build.TARGET.read_bytes())
    inventory.ledger.check_registration(data, plan)
    data["scopedInventorySha256Lf"] = "0" * 64
    with pytest.raises(ValueError, match="Changed challenge inventory"):
        inventory.ledger.check_registration(data, plan)
    data = json.loads(inventory.ledger.LEDGER.read_bytes())
    next(unit for unit in data["exactRemainingWorkUnits"] if unit["id"] == "F24")[
        "exit"
    ] = "outdated"
    with pytest.raises(ValueError, match="Stale F24"):
        inventory.ledger.check_registration(data, plan)


@pytest.mark.parametrize("number", [42, 47, 48, 56, 66])
def test_lookup_identifies_scope_and_number(monkeypatch, capsys, number):
    rows = {k: {"names": ["N.sample"]} for k in (42, 56, 66)}
    monkeypatch.setattr(
        inventory,
        "check_all",
        lambda: (json.loads(inventory.TARGET.read_bytes()), rows),
    )
    monkeypatch.setattr(sys, "argv", ["inventory", "show", str(number)])
    inventory.main()
    printed = json.loads(capsys.readouterr().out)
    assert printed["challenge"] == number
    assert printed["status"] == ("scoped" if number in rows else "open")


def test_scoped_axioms_match_both_query_kinds_and_empty_sets():
    replay = inventory.replay
    rows = {
        1: {"axioms": {"N.x": [], "N.y": ["propext", "Quot.sound"]}},
        2: {"axioms": {"N.y": ["Quot.sound", "propext"]}},
    }
    registry = {"axiomGroups": inventory.axiom_groups(rows), "distinctNames": 2}
    jobs = {"static": {"A": ["N.x"]}, "generated": [{"names": ["N.y"]}]}
    wanted = replay.registered_results(registry, jobs)
    assert wanted == {"N.x": [], "N.y": ["Quot.sound", "propext"]}
    actual = {**wanted, "N.z": ["Classical.choice"]}
    assert replay.compare_registered(("pin", wanted), actual) == {
        "inventorySha256Lf": "pin",
        "distinctNames": 2,
        "dependenciesSha256": inventory.build.fingerprint(wanted),
    }
    for changed in (
        {"N.y": wanted["N.y"]},
        {**actual, "N.y": ["propext"]},
        {**actual, "N.x": ["Classical.choice"]},
    ):
        with pytest.raises(ValueError, match="Missing or changed scoped"):
            replay.compare_registered(("pin", wanted), changed)


def test_scoped_dependencies_may_not_disagree_or_repeat():
    with pytest.raises(ValueError, match="Duplicate dependency"):
        inventory.axiom_groups({1: {"axioms": {"N.x": ["propext", "propext"]}}})
    with pytest.raises(ValueError, match="Conflicting dependencies"):
        inventory.axiom_groups(
            {1: {"axioms": {"N.x": []}}, 2: {"axioms": {"N.x": ["propext"]}}}
        )


@pytest.mark.parametrize(
    "names,axioms,count,message",
    [
        (["N.x", "N.x"], [], 2, "Repeated scoped"),
        (["N.y"], [], 1, "Unscheduled scoped"),
        (["N.x"], [], 2, "Scoped declaration count"),
        (["N.x"], ["other"], 1, "Invalid dependency"),
        (["N.x"], ["propext", "propext"], 1, "Invalid dependency"),
        ([], [], 0, "Invalid dependency"),
    ],
)
def test_replay_rejects_bad_registration(names, axioms, count, message):
    registry = {
        "axiomGroups": [{"names": names, "axioms": axioms}],
        "distinctNames": count,
    }
    with pytest.raises(ValueError, match=message):
        inventory.replay.registered_results(
            registry, {"static": {"Audit": ["N.x"]}, "generated": []}
        )


def test_registered_results_match_clean_66_and_ordered_60_through_65():
    registry = json.loads(inventory.TARGET.read_bytes())
    all_names = [n for group in registry["axiomGroups"] for n in group["names"]]
    expected = inventory.replay.registered_results(
        registry, {"static": {"Audit": all_names}, "generated": []}
    )
    assert len(expected) == 567
    assert sum(not a for a in expected.values()) == 4
    supported = ordered.load("fault66-supported-fresh-closure")["axioms"]
    shared = {n: expected[n] for n in supported.keys() & expected.keys()}
    assert len(shared) >= 2
    assert sum(".Fault66ScalarDomain." in n for n in shared) == 2
    inventory.replay.compare_registered(("test", shared), supported)
    for result in ordered.load("ordered-results-60-65")["results"]:
        names = {n: expected[n] for n in result["orderedNames"]}
        inventory.replay.compare_registered(
            ("test", names), result["execution"]["axioms"]
        )


@pytest.mark.parametrize("path", inventory.ARITHMETIC_LIMITS)
def test_arithmetic_limits_are_the_only_changes_to_the_42_proofs(path):
    raw = inventory.lf(inventory.ROOT / path)
    digest = ordered.load(inventory.MATH)["sourceSha256"][path]
    previous = inventory.original_arithmetic_source(path, raw)
    assert inventory.identity(previous, digest)
    assert not inventory.identity(previous + b"\n", digest)
    with pytest.raises(ValueError, match="Changed arithmetic options"):
        inventory.original_arithmetic_source(path, raw.replace(b"1024", b"1025"))


@pytest.mark.parametrize(
    "original, changed",
    [
        ("| 1 | `0` |", "| 2 | `0` |"),
        ("| 24 | `2001/2^256` |", "| 24 | `2^-128` |"),
        ("| 47 | Open |", "| 47 | `0` |"),
        ("| 56 | `3/2^130` |", "| 56 | `0` |"),
        ("| 66 | `2^-128` |", "| 66 | Open |"),
        ("| Zero | 53 |", "| Zero | 54 |"),
    ],
)
def test_premise_table_is_numbered_and_exact(original, changed):
    text = (inventory.ROOT / "docs/CHALLENGE_PREMISES.md").read_text(encoding="utf-8")
    rows = json.loads(inventory.TARGET.read_bytes())["orderedRows"]
    assert text.count(original) == 1
    inventory.ledger.check_premises(rows, text)
    with pytest.raises(ValueError):
        inventory.ledger.check_premises(rows, text.replace(original, changed))


def test_replay_is_pinned_to_the_reviewed_claims():
    data = json.loads(inventory.ledger.LEDGER.read_bytes())
    registry = json.loads(inventory.TARGET.read_bytes())
    inventory.ledger.check_registered_replay(data, registry)
    different = {**data, "scopedReplaySha256Lf": "0" * 64}
    with pytest.raises(ValueError, match="Changed scoped replay"):
        inventory.ledger.check_registered_replay(different, registry)
    changed = copy.deepcopy(registry)
    changed["axiomGroups"][0]["axioms"] = ["propext"]
    with pytest.raises(ValueError, match="Scoped replay names"):
        inventory.ledger.check_registered_replay(data, changed)

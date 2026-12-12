"""An allowed axiom is still a changed dependency if a result gained it."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_lean_components as components  # noqa: E402


@pytest.mark.parametrize(
    ("observed", "reason"),
    [
        ([], "missing or unexpected"),
        ([("Other", "propext")], "missing or unexpected"),
        ([("A", "propext, custom")], "unexpected axioms"),
        ([("A", "propext, Classical.choice")], "dependencies differ"),
        ([("A", "")], "dependencies differ"),
    ],
)
def test_axiom_report_must_match_the_recorded_set(tmp_path, observed, reason):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps({"axiomDependencies": {"A": ["propext"]}}))
    with pytest.raises(ValueError, match=reason):
        components.check_axiom_reports(path, ["A"], observed)


def test_dependency_order_and_empty_lists(tmp_path):
    path = tmp_path / "receipt.json"
    info = {"axiomDependencies": {"A": ["Quot.sound", "propext"], "B": []}}
    path.write_text(json.dumps(info))
    reports = [("A", "propext,\n Quot.sound"), ("B", "")]
    components.check_axiom_reports(path, ["A", "B"], reports)
    del info["axiomDependencies"]["B"]
    path.write_text(json.dumps(info))
    with pytest.raises(ValueError, match="incomplete dependency map"):
        components.check_axiom_reports(path, ["A", "B"], reports)


def test_legacy_receipts_still_check_the_allowed_set(tmp_path):
    path = tmp_path / "receipt.json"
    path.write_text("{}")
    components.check_axiom_reports(path, ["A"], [("A", "propext")])
    with pytest.raises(ValueError, match="unexpected axioms"):
        components.check_axiom_reports(path, ["A"], [("A", "extra")])
    path.write_text(json.dumps({"allowedAxioms": ["extra"]}))
    with pytest.raises(ValueError, match="changed axiom policy"):
        components.check_axiom_reports(path, ["A"], [("A", "propext")])


@pytest.mark.parametrize("query", ["Same.name", "A.b\n#print axioms C.d", "foo..bar"])
def test_supplementary_queries_are_new_exact_names(tmp_path, query):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps({"supplementaryQueries": [query]}))
    with pytest.raises(ValueError, match="invalid supplementary"):
        components.supplementary_audit(path, ["Model"], ["Same.name"])


def test_archived_errata_supplement_is_pinned(tmp_path):
    path = components.ROOT / "docs/benchmarks/errata-domain-proofs.json"
    receipt = json.loads(path.read_bytes())
    modules, names = components.inspect_receipt(path, set(receipt["freshModules"]))
    extra, query = components.supplementary_audit(path, modules, names)
    assert len(names) == 8 and len(extra) == 5
    assert components.PRINT.findall(query) == extra
    assert set(receipt["axiomDependencies"]) == set(names + extra)
    pins = receipt["prebuiltSourceSha256LF"]
    pins[next(iter(pins))] = "0" * 64
    edited = tmp_path / "receipt.json"
    edited.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="Changed input"):
        components.supplementary_audit(edited, modules, names)

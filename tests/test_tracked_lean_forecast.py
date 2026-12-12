"""Regression tests for the all-source build estimate."""

import sys
from graphlib import CycleError
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import forecast_tracked_lean as forecast  # noqa: E402


def small_graph(tmp_path, monkeypatch, *, cycle=False):
    imports = {"Base": [], "Left": ["Base"], "Right": ["Base"], "Join": ["Left"]}
    if cycle:
        imports["Base"] = ["Join"]

    def inspect(_exe, paths):
        return [
            {"imports": [{"module": name} for name in imports[Path(p).stem]]}
            for p in paths
        ]

    monkeypatch.setattr(forecast, "inspect_headers", inspect)
    monkeypatch.setattr(forecast, "LEAN", tmp_path)
    config = {
        "defaultTargets": ["Join"],
        "lean_lib": [
            {"name": name, "needs": ["Right"] if name == "Join" else []}
            for name in imports
        ],
    }
    return forecast.dependency_graph(
        tmp_path / "lean",
        {name: name + ".lean" for name in imports},
        config,
        {"packagesDir": ".", "packages": []},
    )


def test_shared_import_and_extra_lake_dependency_are_charged_once(
    tmp_path, monkeypatch
):
    graph, order, summary = small_graph(tmp_path, monkeypatch)
    assert order == ["Base", "Left", "Right", "Join"]
    assert summary["lakeNeedsEdgesBeyondImports"] == 1
    assert summary["missingRegistrations"] == []
    assert forecast.closure(graph, ["Join"]) == set(order)
    assert forecast.closure(graph, ["Right", "Left"]) == {"Left", "Right", "Base"}
    observations = {"Base": (3, 2048), "Right": (7, 3072)}
    data = forecast.estimates(set(order), observations)
    assert data["measuredTargetSeconds"] == 10
    assert data["illustrativeSerialHours"] == round((10 + 2 * 7) / 3600, 3)
    assert data["timedWithLeanCapOver2048MiB"] == 1
    assert data["timed"] == data["untimed"] == 2


def test_cycles_block_estimates(tmp_path, monkeypatch):
    with pytest.raises(CycleError):
        small_graph(tmp_path, monkeypatch, cycle=True)


def test_source_pins_allow_checkout_line_endings_only():
    lf = b"import Example\n"
    pin = forecast.git_blob_id(lf, "sha1")
    assert forecast.pin_bytes("Proof", lf, pin, "sha1") == forecast.pin_bytes(
        "Proof", lf.replace(b"\n", b"\r\n"), pin, "sha1"
    )
    with pytest.raises(ValueError, match="Content differs from Git"):
        forecast.pin_bytes("Proof", b"import Different\n", pin, "sha1")


def test_static_queries_need_imports_not_lake_order(tmp_path, monkeypatch):
    imported = {}
    original = forecast.dependency_graph

    def capture(*args):
        return original(*args, imports_only=imported)

    monkeypatch.setattr(forecast, "dependency_graph", capture)
    graph, _, _ = small_graph(tmp_path, monkeypatch)
    assert "Right" in graph["Join"] and "Right" not in imported["Join"]
    imported.update(Audit=["Join"])
    with pytest.raises(ValueError, match="cannot see"):
        forecast.query_schedule(imported, {"A.x": "Right"}, {"Audit": ["A.x"]}, [])


def test_query_schedule_tracks_manual_and_generated_names():
    imports = {"Base": [], "Child": ["Base"], "Audit": ["Child"]}
    declarations = {"N.proof": "Base", "N.proof'": "Child"}
    static = {"Audit": ["N.proof", "N.definition", "N.proof"]}
    generated = [[forecast.Declaration("Child", "N.proof'")]]
    jobs = forecast.query_schedule(imports, declarations, static, generated)
    assert jobs["static"] == static
    assert jobs["generated"] == [{"imports": ["Child"], "names": ["N.proof'"]}]
    assert jobs["outsideRootDeclarations"] == {"N.definition": ["Audit"]}
    with pytest.raises(ValueError, match="missing generated"):
        forecast.query_schedule(imports, declarations, static, [])
    with pytest.raises(ValueError, match="missing generated"):
        forecast.query_schedule(imports, declarations, static, generated * 2)
    with pytest.raises(ValueError, match="Mismatched generated"):
        forecast.query_schedule(
            imports, declarations, static, [[forecast.Declaration("Base", "N.proof'")]]
        )


def test_schedule_rejects_unparsable_identifier():
    with pytest.raises(ValueError, match="Cannot parse"):
        forecast.query_schedule({"Audit": []}, {}, {"Audit": ["Name with spaces"]}, [])

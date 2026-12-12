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

"""The mathematical audit must preserve exact library ownership and caps."""

import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_mathematical_proofs import (  # noqa: E402
    mathematics_batches,
    mathematics_configuration,
)

SOURCE = """name = "mathematics"
defaultTargets = ["Other"]

[[lean_lib]]
name = "Root"
moreLeanArgs = ["-M", "4096"]
needs = ["Tau.Exact"]

[[lean_lib]]
name = "Tau.Exact"
roots = []
globs = ["Tau.Exact"]
weakLeanArgs = ["-M", "2048"]

[[lean_lib]]
name = "Other"
"""


def test_exact_nested_owner_preserves_original_caps_and_dependencies():
    original = tomllib.loads(SOURCE)
    selected = tomllib.loads(
        mathematics_configuration(SOURCE, ["Tau.Exact", "Root"], ["Root"])
    )
    assert selected["lean_lib"] == original["lean_lib"][:2]
    assert selected["defaultTargets"] == ["Root"]
    assert selected["name"] == original["name"]


def test_broad_namespace_glob_cannot_replace_the_pinned_module_owner():
    broad = SOURCE.replace('globs = ["Tau.Exact"]', 'globs = ["Tau.+"]')
    with pytest.raises(AssertionError, match="exact nested-module ownership"):
        mathematics_configuration(broad, ["Tau.Exact", "Root"], ["Root"])


def test_omitted_explicit_dependency_prevents_a_focused_configuration():
    with pytest.raises(AssertionError):
        mathematics_configuration(SOURCE, ["Root"], ["Root"])


def test_dependency_batches_keep_every_endpoint_and_isolate_polynomial_work():
    dependencies = {
        "Base": [],
        "IntegerCoefficientMass": ["Base"],
        "Cost": ["IntegerCoefficientMass"],
        "SchoofPointExceptionValues": ["Base"],
        "PointControl": ["SchoofPointExceptionValues", "Cost"],
        "GF128Polynomial": ["Base"],
        "Binary": ["GF128Polynomial"],
        "ConcreteLll62TableBlock000": ["Base"],
        "Numerical": ["ConcreteLll62TableBlock000"],
        "CurveCardinalityHasseBound": ["Base"],
        "CurveAndCost": ["CurveCardinalityHasseBound", "Cost"],
    }
    modules = [
        "Base",
        "IntegerCoefficientMass",
        "Cost",
        "SchoofPointExceptionValues",
        "PointControl",
        "Binary",
        "Numerical",
        "CurveAndCost",
    ]
    batches = dict(mathematics_batches(list(dependencies), dependencies, modules))
    assert batches == {
        "SymbolicMathematics": ["Base"],
        "IntegerPolynomialWork": [
            "IntegerCoefficientMass",
            "Cost",
            "SchoofPointExceptionValues",
            "PointControl",
        ],
        "NumericalLll": ["Numerical"],
        "BinaryField": ["Binary"],
        "CurveCardinality": ["CurveAndCost"],
    }
    assert sorted(module for batch in batches.values() for module in batch) == sorted(
        modules
    )


def test_repeated_query_module_is_rejected_before_partitioning():
    with pytest.raises(AssertionError):
        mathematics_batches(["Base"], {"Base": []}, ["Base", "Base"])

"""The mathematical audit must preserve exact library ownership and caps."""

import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_mathematical_proofs import (  # noqa: E402
    CHECKED_WRAPPER_QUERY_CAPS,
    CHECKED_WRAPPER_QUERY_GROUPS,
    MODULES,
    bounded_symbolic_batches,
    mathematics_batches,
    mathematics_configuration,
    mathematics_query_cap,
    mathematics_query_parts,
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


def test_explicit_root_owner_keeps_exact_glob_weak_caps_and_needs():
    source = SOURCE.replace("Tau.Exact", "ExactRoot")
    selected = tomllib.loads(
        mathematics_configuration(source, ["ExactRoot", "Root"], ["Root"])
    )
    assert selected["lean_lib"] == tomllib.loads(source)["lean_lib"][:2]
    assert selected["defaultTargets"] == ["Root"]


def test_explicit_root_cannot_expand_into_a_namespace_glob():
    source = SOURCE.replace("Tau.Exact", "ExactRoot").replace(
        'globs = ["ExactRoot"]', 'globs = ["ExactRoot.+"]'
    )
    with pytest.raises(AssertionError, match="exact explicit root-module ownership"):
        mathematics_configuration(source, ["ExactRoot", "Root"], ["Root"])


def test_explicit_root_glob_requires_disabling_default_root_ownership():
    source = SOURCE.replace("Tau.Exact", "ExactRoot").replace("roots = []\n", "")
    with pytest.raises(AssertionError, match="exact explicit root-module ownership"):
        mathematics_configuration(source, ["ExactRoot", "Root"], ["Root"])


def test_explicit_owner_cannot_claim_an_independently_registered_peer():
    source = SOURCE.replace("Tau.Exact", "ExactRoot").replace(
        'globs = ["ExactRoot"]', 'globs = ["ExactRoot", "Other"]'
    )
    with pytest.raises(AssertionError, match="exact explicit root-module ownership"):
        mathematics_configuration(source, ["ExactRoot", "Root", "Other"], ["Root"])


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
        "SeriesCoefficientWork": [],
    }
    assert sorted(module for batch in batches.values() for module in batch) == sorted(
        modules
    )


def test_repeated_query_module_is_rejected_before_partitioning():
    with pytest.raises(AssertionError):
        mathematics_batches(["Base"], {"Base": []}, ["Base", "Base"])


def test_target_program_union_is_isolated_without_moving_existing_modules():
    dependencies = {
        "Base": [],
        "SEASeriesDotWork": ["Base"],
        "SEAGenericTargetProgram": ["Base"],
        "SEAQuotientTargetWork": ["SEASeriesDotWork", "SEAGenericTargetProgram"],
        "SEATargetInputs": ["SEAQuotientTargetWork"],
    }
    batches = dict(
        mathematics_batches(list(dependencies), dependencies, list(dependencies))
    )
    assert batches["SymbolicMathematics"] == ["Base"]
    assert batches["SeriesCoefficientWork"] == ["SEASeriesDotWork"]
    assert batches["TargetPrograms"] == [
        "SEAGenericTargetProgram",
        "SEAQuotientTargetWork",
        "SEATargetInputs",
    ]
    assert sorted(module for group in batches.values() for module in group) == sorted(
        dependencies
    )


def test_measured_query_memory_exceptions_are_explicit_and_bounded():
    assert mathematics_query_cap("TargetPrograms") == 3072
    assert mathematics_query_cap("CurveCardinality") == 4096
    assert mathematics_query_cap("SeriesCoefficientWork03") == 2048
    assert mathematics_query_cap("SymbolicMathematics01") == 2048


def test_fresh_residue_cardinality_and_cost_union_keeps_its_memory_family():
    dependencies = {
        "Base": [],
        "IntegerCoefficientMass": ["Base"],
        "SchoofFreshOddResidueWork": ["IntegerCoefficientMass"],
        "SchoofFreshResidueCollection": ["SchoofFreshOddResidueWork"],
        "PythonSquareRootPolicyWork": ["IntegerCoefficientMass"],
        "SchoofCounterRootPolicyWork": ["PythonSquareRootPolicyWork"],
        "SchoofCounterResidueWork": ["SchoofFreshResidueCollection"],
        "SchoofCounterBoundaryWork": [
            "SchoofCounterResidueWork",
            "SchoofCounterRootPolicyWork",
        ],
        "SchoofCheckedCounterWork": ["SchoofCounterBoundaryWork"],
    }
    modules = list(dependencies)
    batches = dict(mathematics_batches(modules, dependencies, modules))
    assert batches == {
        "SymbolicMathematics": ["Base"],
        "IntegerPolynomialWork": [
            "IntegerCoefficientMass",
            "PythonSquareRootPolicyWork",
            "SchoofCounterRootPolicyWork",
        ],
        "NumericalLll": [],
        "BinaryField": [],
        "CurveCardinality": [
            "SchoofFreshOddResidueWork",
            "SchoofFreshResidueCollection",
            "SchoofCounterResidueWork",
            "SchoofCounterBoundaryWork",
            "SchoofCheckedCounterWork",
        ],
        "SeriesCoefficientWork": [],
    }


def test_series_arithmetic_keeps_its_own_family_and_curve_union_priority():
    dependencies = {
        "Base": [],
        "IntegerCoefficientMass": ["Base"],
        "SEASeriesDotWork": ["IntegerCoefficientMass"],
        "SEASeriesReductionWork": ["Base"],
        "SEASeriesMultiplyWork": ["SEASeriesDotWork", "SEASeriesReductionWork"],
        "SEASeriesInverseBounds": ["SEASeriesDotWork"],
        "CurveCardinalityHasseBound": ["Base"],
        "SeriesCurveUnion": ["CurveCardinalityHasseBound", "SEASeriesMultiplyWork"],
    }
    modules = list(dependencies)
    batches = dict(mathematics_batches(modules, dependencies, modules))
    assert batches == {
        "SymbolicMathematics": ["Base"],
        "IntegerPolynomialWork": ["IntegerCoefficientMass"],
        "NumericalLll": [],
        "BinaryField": [],
        "CurveCardinality": ["CurveCardinalityHasseBound", "SeriesCurveUnion"],
        "SeriesCoefficientWork": [
            "SEASeriesDotWork",
            "SEASeriesReductionWork",
            "SEASeriesMultiplyWork",
            "SEASeriesInverseBounds",
        ],
    }


def test_large_symbolic_query_keeps_every_name_with_bounded_retention():
    batches = [
        ("SymbolicMathematics", ["A", "B", "C"]),
        ("IntegerPolynomialWork", ["P"]),
    ]
    names = {
        "A": list(range(900)),
        "B": list(range(200)),
        "C": list(range(100)),
        "P": list(range(1200)),
    }
    split = bounded_symbolic_batches(batches, names)
    assert split == [
        ("SymbolicMathematics01", ["A"]),
        ("SymbolicMathematics02", ["B", "C"]),
        ("IntegerPolynomialWork", ["P"]),
    ]
    assert [module for _, group in split for module in group] == ["A", "B", "C", "P"]
    assert all(
        sum(len(names[module]) for module in group) <= 1000
        for label, group in split
        if label.startswith("Symbolic")
    )


def test_regular_target_query_is_separate_from_generic_quotient_union():
    dependencies = {
        "Base": [],
        "SEAGenericTargetProgram": ["Base"],
        "SEARegularScalarInstance": ["SEAGenericTargetProgram"],
        "SEARegularJetInstance": ["SEARegularScalarInstance"],
        "RegularResult": ["SEARegularJetInstance"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["TargetPrograms"] == ["SEAGenericTargetProgram"]
    assert groups["RegularTargetPrograms"] == modules[2:]
    assert groups["SymbolicMathematics"] == ["Base"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("RegularTargetPrograms") == 3072
    assert mathematics_query_cap("SymbolicMathematics") == 2048


def test_classic_scalar_query_keeps_its_complete_height_and_cost_closure():
    dependencies = {
        "Base": [],
        "SEAGenericTargetProgram": ["Base"],
        "SEARegularTargetProgram": ["SEAGenericTargetProgram"],
        "SEARawIntegerPowerWork": ["Base"],
        "SEAHeightProgram": ["Base"],
        "SEAClassicRawSyntax": ["SEAHeightProgram"],
        "ClassicResult": [
            "SEARawIntegerPowerWork",
            "SEAClassicRawSyntax",
            "SEARegularTargetProgram",
        ],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["ClassicScalarPrograms"] == modules[3:]
    assert groups["TargetPrograms"] == ["SEAGenericTargetProgram"]
    assert groups["RegularTargetPrograms"] == ["SEARegularTargetProgram"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("ClassicScalarPrograms") == 2048


def test_oversized_symbolic_module_cannot_silently_bypass_query_limit():
    with pytest.raises(AssertionError, match="Symbolic module exceeds"):
        bounded_symbolic_batches(
            [("SymbolicMathematics", ["Large"])], {"Large": list(range(1001))}
        )


def test_series_query_partition_keeps_exact_names_order_and_other_families():
    batches = [
        ("SymbolicMathematics", ["S"]),
        ("IntegerPolynomialWork", ["P"]),
        ("SeriesCoefficientWork", ["A", "B", "C"]),
    ]
    names = {"S": ["s"], "P": ["p"] * 1200}
    names.update(
        {
            m: [f"{m}{i}" for i in range(n)]
            for m, n in (("A", 300), ("B", 250), ("C", 200))
        }
    )
    result = bounded_symbolic_batches(batches, names)
    assert result == [
        ("SymbolicMathematics", ["S"]),
        ("IntegerPolynomialWork", ["P"]),
        ("SeriesCoefficientWork01", ["A"]),
        ("SeriesCoefficientWork02", ["B", "C"]),
    ]
    assert [n for _, ms in result for m in ms for n in names[m]] == [
        n for _, ms in batches for m in ms for n in names[m]
    ]
    assert all(
        sum(len(names[m]) for m in ms) <= 500
        for label, ms in result
        if label.startswith("Series")
    )
    with pytest.raises(AssertionError, match="Series module exceeds"):
        bounded_symbolic_batches(
            [("SeriesCoefficientWork", ["Large"])],
            {"Large": list(range(501))},
        )


def test_modular_root_query_keeps_the_manual_cost_and_correctness_closure():
    dependencies = {
        "Base": [],
        "SEASeriesReductionWork": ["Base"],
        "SEAModularRootPowerWork": ["SEASeriesReductionWork"],
        "SEATonelliHalvingWork": ["Base"],
        "SEATonelliOuterWork": ["SEAModularRootPowerWork", "SEATonelliHalvingWork"],
        "RootEntry": ["SEATonelliOuterWork"],
        "SEAHeightProgram": ["Base"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["ModularRootPrograms"] == modules[2:6]
    assert groups["ClassicScalarPrograms"] == ["SEAHeightProgram"]
    assert groups["SeriesCoefficientWork"] == ["SEASeriesReductionWork"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("ModularRootPrograms") == 2048


def test_classic_control_and_paper_queries_follow_their_import_closures():
    dependencies = {
        "Base": [],
        "SEATonelliHalvingWork": ["Base"],
        "SEAClassicBranchLayout": ["Base"],
        "Control": ["SEATonelliHalvingWork", "SEAClassicBranchLayout"],
        "SEAClassicExceptionalAlgebra": ["Base"],
        "PaperControl": ["Control", "SEAClassicExceptionalAlgebra"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["ModularRootPrograms"] == ["SEATonelliHalvingWork"]
    assert groups["ClassicControlPrograms"] == ["SEAClassicBranchLayout", "Control"]
    assert groups["ClassicPaperPrograms"] == [
        "SEAClassicExceptionalAlgebra",
        "PaperControl",
    ]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("ClassicControlPrograms") == 2048
    assert mathematics_query_cap("ClassicPaperPrograms") == 3072


def test_coefficient_query_owns_its_sources_without_moving_existing_names():
    dependencies = {
        "Base": [],
        "SEAHeightProgram": ["Base"],
        "SEAHeightProgramCertificate": ["SEAHeightProgram"],
        "OldPaper": ["SEAHeightProgramCertificate"],
        "SEAUnreducedTripleWork": ["Base"],
        "SEACoefficientRowPrograms": ["SEAHeightProgram"],
        "Rows": ["SEAUnreducedTripleWork", "SEACoefficientRowPrograms"],
        "FieldRows": ["Rows", "SEAHeightProgramCertificate"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["CoefficientPrograms"] == modules[4:]
    assert groups["ClassicScalarPrograms"] == ["SEAHeightProgram"]
    assert groups["ClassicControlPrograms"] == [
        "SEAHeightProgramCertificate",
        "OldPaper",
    ]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("CoefficientPrograms") == 2048


def test_reached_program_lemmas_stay_in_coefficient_query():
    dependencies = {
        "Base": [],
        "SEAHeightProgram": ["Base"],
        "OldScalar": ["SEAHeightProgram"],
        "SEAHeightProgramReachedMeaning": ["SEAHeightProgram"],
        "SEAHeightProgramUnitValues": ["SEAHeightProgram"],
        "NewRows": ["SEAHeightProgramReachedMeaning", "SEAHeightProgramUnitValues"],
        "SEACoefficientCompareWork": ["Base"],
        "SEACoefficientBufferWork": ["Base"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["CoefficientPrograms"] == modules[3:]
    assert groups["ClassicScalarPrograms"] == modules[1:3]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("CoefficientPrograms") == 2048


def test_kernel_geometry_import_union_has_priority_without_moving_old_names():
    dependencies = {
        "Base": [],
        "SEACoefficientRowPrograms": ["Base"],
        "KernelArithmetic": ["SEACoefficientRowPrograms"],
        "OldGeometry": ["Base"],
        "SEAKernelConstructionHost": ["KernelArithmetic", "OldGeometry"],
        "SEAKernelSeriesNaturality": ["OldGeometry"],
        "KernelGeometry": ["SEAKernelConstructionHost", "SEAKernelSeriesNaturality"],
        "KernelAgreement": ["SEAKernelConstructionHost"],
        "KernelIndices": ["KernelArithmetic"],
    }
    modules = list(dependencies)
    groups = dict(mathematics_batches(modules, dependencies, modules))
    assert groups["KernelGeometryPrograms"] == modules[4:8]
    assert groups["CoefficientPrograms"] == modules[1:3] + ["KernelIndices"]
    assert groups["SymbolicMathematics"] == ["Base", "OldGeometry"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("KernelGeometryPrograms") == 3072
    assert mathematics_query_cap("CoefficientPrograms") == 2048


def test_kernel_validation_family_preserves_prior_queries_and_serial_dependencies():
    dependencies = {
        "Base": [],
        "SEACoefficientRowPrograms": ["Base"],
        "OldCoefficient": ["SEACoefficientRowPrograms"],
        "SEAKernelConstructionHost": ["OldCoefficient"],
        "OldGeometry": ["SEAKernelConstructionHost"],
        "SEAKernelDerivativeWork": ["OldCoefficient"],
        "AuditDerivative": ["SEAKernelDerivativeWork"],
        "SEAKernelCubicWork": ["AuditDerivative"],
        "SEAKernelGcdLoopWork": ["Base"],
        "ValidationMeaning": [
            "SEAKernelCubicWork",
            "SEAKernelGcdLoopWork",
            "OldGeometry",
        ],
    }
    modules = [m for m in dependencies if m != "AuditDerivative"]
    groups = dict(mathematics_batches(list(dependencies), dependencies, modules))
    assert groups["KernelValidationPrograms"] == [
        "SEAKernelDerivativeWork",
        "SEAKernelCubicWork",
        "SEAKernelGcdLoopWork",
        "ValidationMeaning",
    ]
    assert groups["CoefficientPrograms"] == [
        "SEACoefficientRowPrograms",
        "OldCoefficient",
    ]
    assert groups["KernelGeometryPrograms"] == [
        "SEAKernelConstructionHost",
        "OldGeometry",
    ]
    assert groups["SymbolicMathematics"] == ["Base"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("KernelValidationPrograms") == 2048
    assert mathematics_query_cap("KernelGeometryPrograms") == 3072


def test_bezout_family_preserves_old_groups_and_inherits_serial_dependencies():
    dependencies = {
        "Base": [],
        "SEACoefficientRowPrograms": ["Base"],
        "SEAKernelConstructionHost": ["SEACoefficientRowPrograms"],
        "SEAKernelDerivativeWork": ["SEAKernelConstructionHost"],
        "OldValidation": ["SEAKernelDerivativeWork"],
        "SEABezoutRawRowWork": ["OldValidation"],
        "AuditRawRow": ["SEABezoutRawRowWork"],
        "SEABezoutRawDivisionWork": ["AuditRawRow"],
        "SEABezoutRawEuclidWork": ["Base"],
        "BothChecks": ["SEABezoutRawDivisionWork", "SEABezoutRawEuclidWork"],
    }
    modules = [module for module in dependencies if module != "AuditRawRow"]
    groups = dict(mathematics_batches(list(dependencies), dependencies, modules))
    assert groups["BezoutValidationPrograms"] == [
        "SEABezoutRawRowWork",
        "SEABezoutRawDivisionWork",
        "SEABezoutRawEuclidWork",
        "BothChecks",
    ]
    assert groups["KernelValidationPrograms"] == [
        "SEAKernelDerivativeWork",
        "OldValidation",
    ]
    assert groups["KernelGeometryPrograms"] == ["SEAKernelConstructionHost"]
    assert groups["CoefficientPrograms"] == ["SEACoefficientRowPrograms"]
    assert groups["SymbolicMathematics"] == ["Base"]
    assert sum(map(len, groups.values())) == len(modules)
    assert mathematics_query_cap("BezoutValidationPrograms") == 2048
    assert mathematics_query_cap("KernelValidationPrograms") == 2048
    assert mathematics_query_cap("KernelGeometryPrograms") == 3072


def test_series_physical_parts_preserve_logical_coverage_and_order():
    modules = ["A", "B", "C", "D"]
    names = {
        module: [f"{module}.theorem{index}" for index in range(count)]
        for module, count in zip(modules, [120, 126, 140, 110], strict=True)
    }
    parts = mathematics_query_parts("SeriesCoefficientWork03", modules, names)
    assert parts == [
        ("SeriesCoefficientWork03Part01", ["A", "B"]),
        ("SeriesCoefficientWork03Part02", ["C", "D"]),
    ]
    assert [module for _, group in parts for module in group] == modules
    flattened = [
        name for _, group in parts for module in group for name in names[module]
    ]
    assert len(flattened) == len(set(flattened)) == 496
    assert flattened == [name for module in modules for name in names[module]]
    assert all(sum(len(names[module]) for module in group) <= 250 for _, group in parts)
    assert all(mathematics_query_cap(label) == 2048 for label, _ in parts)


def test_physical_parts_leave_other_groups_and_small_series_unchanged():
    modules, names = ["A"], {"A": ["A.result"]}
    for label in (
        "SymbolicMathematics01",
        "BezoutValidationPrograms",
        "SeriesCoefficientWork04",
    ):
        assert mathematics_query_parts(label, modules, names) == [(label, modules)]
    with pytest.raises(AssertionError):
        mathematics_query_parts(
            "SeriesCoefficientWork03", modules, names, series_limit=0
        )
    with pytest.raises(AssertionError, match="Series module exceeds"):
        mathematics_query_parts(
            "SeriesCoefficientWork03", modules, {"A": list(range(251))}
        )


def test_checked_wrapper_families_cover_source_receipts_exactly():
    import json

    root = Path(__file__).resolve().parents[1]
    receipts = [
        "sea-fresh-membership-source-checkpoint.json",
        "sea-elkies-preparation-source-checkpoint.json",
        "sea-elkies-homogeneous-source-checkpoint.json",
        "sea-elkies-signed-row-source-checkpoint.json",
        "sea-elkies-half-scan-source-checkpoint.json",
        "sea-elkies-eager-retry-source-checkpoint.json",
        "sea-elkies-checked-wrapper-cost-source-checkpoint.json",
        "sea-elkies-checked-trace-source-checkpoint.json",
    ]
    records = [
        json.loads((root / "docs/benchmarks" / name).read_text(encoding="utf-8"))
        for name in receipts
    ]
    selected = [
        module for group in CHECKED_WRAPPER_QUERY_GROUPS.values() for module in group
    ]
    expected = [module for record in records for module in record["modules"]]
    assert len(selected) == len(set(selected)) == 62
    assert selected == expected
    assert list(MODULES[-62:]) == selected
    assert not set(selected) & set(MODULES[:-62])
    assert sum(record["theorems"] for record in records) == 371


def test_checked_wrapper_groups_override_shared_import_flags_without_moving_peers():
    dependencies = {
        "Base": [],
        "SEABezoutRawRowWork": ["Base"],
        "CurveCardinalityHasseBound": ["Base"],
        "Peer": ["SEABezoutRawRowWork"],
        "SEAFreshMembershipMeaning": ["CurveCardinalityHasseBound"],
        "SEAElkiesCheckedTail": ["SEABezoutRawRowWork"],
        "SEAElkiesCheckedTraceMeaning": ["CurveCardinalityHasseBound"],
    }
    batches = dict(
        mathematics_batches(list(dependencies), dependencies, list(dependencies))
    )
    assert batches["BezoutValidationPrograms"] == ["SEABezoutRawRowWork", "Peer"]
    assert batches["CurveCardinality"] == ["CurveCardinalityHasseBound"]
    assert batches["MembershipPrograms"] == ["SEAFreshMembershipMeaning"]
    assert batches["ElkiesWrapperPrograms"] == ["SEAElkiesCheckedTail"]
    assert batches["ElkiesTracePrograms"] == ["SEAElkiesCheckedTraceMeaning"]
    assert len([module for group in batches.values() for module in group]) == len(
        dependencies
    )


def test_checked_wrapper_memory_exceptions_are_limited_to_recorded_compositions():
    assert set(CHECKED_WRAPPER_QUERY_CAPS) == set(CHECKED_WRAPPER_QUERY_GROUPS)
    assert {
        label for label, cap in CHECKED_WRAPPER_QUERY_CAPS.items() if cap == 3072
    } == {
        "ElkiesScanGeometryPrograms",
        "ElkiesWrapperPrograms",
        "ElkiesTracePrograms",
    }
    assert set(CHECKED_WRAPPER_QUERY_CAPS.values()) == {2048, 3072}
    for label, cap in CHECKED_WRAPPER_QUERY_CAPS.items():
        assert mathematics_query_cap(label) == cap
    assert mathematics_query_cap("CurveCardinality") == 4096
    assert mathematics_query_cap("BezoutValidationPrograms") == 2048


def test_checked_wrapper_registry_and_individual_audits_preserve_checked_caps():
    root = Path(__file__).resolve().parents[1]
    entries = {
        entry["name"]: entry
        for entry in tomllib.loads(
            (root / "lean/lakefile.toml").read_text(encoding="utf-8")
        )["lean_lib"]
    }
    for label, modules in CHECKED_WRAPPER_QUERY_GROUPS.items():
        cap = str(CHECKED_WRAPPER_QUERY_CAPS[label])
        for module in modules:
            for name in (module, "Audit" + module):
                entry = entries[name]
                assert entry.get("moreLeanArgs", entry.get("weakLeanArgs")) == [
                    "-M",
                    cap,
                ]
                assert (root / "lean" / (name + ".lean")).is_file()
            source = (root / "lean" / ("Audit" + module + ".lean")).read_text(
                encoding="utf-8"
            )
            assert source.splitlines()[0] == "import " + module

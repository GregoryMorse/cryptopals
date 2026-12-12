"""Regression cases for the Lean theorem inventory used by the axiom gate."""

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_proof_coverage as coverage  # noqa: E402
from check_proof_coverage import THEOREM, without_comments  # noqa: E402


def test_lean_axioms_keep_the_apostrophe_in_primed_names() -> None:
    # Lean 4.35.0-rc3 wraps these lists at newlines and puts the closing
    # delimiter immediately after the declaration's own trailing apostrophe.
    name = "Cryptopals.SEAVeluSourceArrayHead.source_array_target_eq_polynomial_target"
    deps = "propext,\n Classical.choice,\n Quot.sound"
    output = (
        f"'{name}' depends on axioms: [{deps}]\n"
        f"'{name}'' depends on axioms: [{deps}]\n"
        "'Demo.left'right''' does not depend on any axioms\n"
    )
    assert coverage.DEPENDENCIES.findall(output) == [
        (name, deps),
        (name + "'", deps),
        ("Demo.left'right''", ""),
    ]


def test_sea_primed_declaration_is_in_the_generated_inventory() -> None:
    module = "SEAVeluSourceArrayHead"
    code = without_comments((ROOT / "lean" / f"{module}.lean").read_text("utf-8"))
    names = THEOREM.findall(code)
    assert names[-2:] == [
        "source_array_target_eq_polynomial_target",
        "source_array_target_eq_polynomial_target'",
    ]


def test_inventory_accepts_reopened_model_namespace() -> None:
    source = (ROOT / "lean/GCM64SparsePacketPolynomial64.lean").read_text(
        encoding="utf-8"
    )
    assert coverage.model_namespace(without_comments(source), "Example.lean") == (
        "Cryptopals.GCM64SparsePacketPolynomial64"
    )


@pytest.mark.parametrize(
    "block",
    [
        "namespace Other\ntheorem t : True := trivial\nend Other",
        "theorem outside : True := trivial\nnamespace A\nend A",
        "namespace A\nnamespace A\nend A\nend A",
        "namespace A\ntheorem unfinished : True := trivial",
    ],
)
def test_reopening_rejects_ambiguous_namespaces(block) -> None:
    source = "namespace A\ntheorem first : True := trivial\nend A\n" + block
    with pytest.raises(RuntimeError, match="Expected one model namespace"):
        coverage.model_namespace(source, "Example.lean")


def test_lean_comment_does_not_create_a_fake_theorem() -> None:
    source = (ROOT / "lean/RC4EmpiricalGate.lean").read_text(encoding="utf-8")
    assert "controls" not in THEOREM.findall(without_comments(source))


def test_prime_suffixed_names_remain_distinct() -> None:
    source = (ROOT / "lean/SEAVeluSourceArrayHead.lean").read_text(encoding="utf-8")
    names = THEOREM.findall(without_comments(source))
    assert "source_array_target_eq_polynomial_target" in names
    assert "source_array_target_eq_polynomial_target'" in names


def test_decorated_public_theorems_and_lemmas_are_inventoried() -> None:
    source = """namespace Example
@[simp] theorem decorated : True := trivial
@[simp] @[aesop safe] lemma twice_decorated : True := trivial
@[simp]
theorem separate_line : True := trivial
protected theorem protected_result : True := trivial
public lemma exported_result : True := trivial
private theorem helper : True := trivial
@[simp] private lemma private_helper : True := trivial
/- @[simp] theorem commented : False := by sorry -/
end Example
"""
    assert THEOREM.findall(without_comments(source)) == [
        "decorated",
        "twice_decorated",
        "separate_line",
        "protected_result",
        "exported_result",
    ]


def test_rational_kernel_simp_theorems_are_not_omitted() -> None:
    source = (ROOT / "lean/SEAElkiesRationalKernel59.lean").read_text(encoding="utf-8")
    names = THEOREM.findall(without_comments(source))
    assert "value_add" in names
    assert "value_ite" in names
    assert "value_kernel_cell" in names


def test_private_proof_placeholders_are_rejected() -> None:
    commented = "/- private theorem scratch : True := by sorry -/\n"
    coverage.reject_unproved_markers("Comment.lean", without_comments(commented))
    with pytest.raises(RuntimeError, match="Unproved Lean marker sorry"):
        source = without_comments("private theorem scratch : True := by sorry\n")
        coverage.reject_unproved_markers("Scratch.lean", source)


def test_comment_mask_can_keep_interpolation_text() -> None:
    source = 'def message := s!"{by sorry}" -- admit\n/- axiom hidden : True -/\n'
    masked = without_comments(source, mask_strings=False)
    assert "by sorry" in masked
    assert "admit" not in masked and "axiom" not in masked
    assert masked.count("\n") == source.count("\n")


def test_missing_and_stale_lean_objects_are_rebuilt(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(coverage, "ROOT", tmp_path)
    coverage.module_needs_build.cache_clear()
    source = tmp_path / "lean/Example.lean"
    object_file = tmp_path / "lean/.lake/build/lib/lean/Example.olean"
    source.parent.mkdir(parents=True)
    source.write_text("theorem example : True := trivial\n", encoding="utf-8")
    assert coverage.module_needs_build("Example")

    object_file.parent.mkdir(parents=True)
    object_file.write_bytes(b"compiled")
    os.utime(source, ns=(1_000_000_000, 1_000_000_000))
    os.utime(object_file, ns=(2_000_000_000, 2_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert not coverage.module_needs_build("Example")

    os.utime(source, ns=(3_000_000_000, 3_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert coverage.module_needs_build("Example")


@pytest.mark.parametrize(
    "header",
    ["import", "public import", "import all", "meta import", "public meta import"],
)
def test_changed_dependency_invalidates_importer(tmp_path, monkeypatch, header) -> None:
    monkeypatch.setattr(coverage, "ROOT", tmp_path)
    coverage.module_needs_build.cache_clear()
    root = tmp_path / "lean"
    objects = root / ".lake/build/lib/lean"
    objects.mkdir(parents=True)
    source = root / "Example.lean"
    dependency = root / "Dependency.lean"
    source.write_text(
        f"module\n/-\nimport Example\n-/\n{header} Dependency\n", encoding="utf-8"
    )
    dependency.write_text("theorem value : True := trivial\n", encoding="utf-8")
    compiled = objects / "Example.olean"
    dependency_compiled = objects / "Dependency.olean"
    compiled.write_bytes(b"example")
    dependency_compiled.write_bytes(b"dependency")
    for path in (source, dependency):
        os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    os.utime(dependency_compiled, ns=(2_000_000_000, 2_000_000_000))
    os.utime(compiled, ns=(3_000_000_000, 3_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert not coverage.module_needs_build("Example")

    os.utime(dependency, ns=(4_000_000_000, 4_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert coverage.module_needs_build("Example")

    os.utime(dependency_compiled, ns=(5_000_000_000, 5_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert coverage.module_needs_build("Example")

    os.utime(compiled, ns=(6_000_000_000, 6_000_000_000))
    coverage.module_needs_build.cache_clear()
    assert not coverage.module_needs_build("Example")

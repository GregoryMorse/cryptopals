import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas
import Mathlib.FieldTheory.Finiteness
import Mathlib.Algebra.Field.ZMod

set_option autoImplicit false
set_option Elab.async false

/-! The affine fiber and exact rank change from one supplied linear row. -/
namespace Cryptopals.AffineRowRefinement

variable {K V : Type*} [Field K] [AddCommGroup V] [Module K V]

def translate (directions : Submodule K V) (base : V) : Set V :=
  {point | point - base ∈ directions}

def constrain (directions : Submodule K V) (base : V) (row : V →ₗ[K] K) (rhs : K) : Set V :=
  {point | point - base ∈ directions ∧ row point = rhs}

abbrev Informative (directions : Submodule K V) (row : V →ₗ[K] K) : Prop :=
  ¬ directions ≤ row.ker

theorem informative_iff_unit_direction (directions : Submodule K V) (row : V →ₗ[K] K) :
    Informative directions row ↔ ∃ direction : directions, row direction.val = 1 := by
  constructor
  · intro informative
    classical
    have existsNonzero : ∃ vector ∈ directions, row vector ≠ 0 := by
      by_contra none
      apply informative
      intro vector member
      apply LinearMap.mem_ker.mpr
      by_contra nonzero
      exact none ⟨vector, member, nonzero⟩
    obtain ⟨vector, member, nonzero⟩ := existsNonzero
    refine ⟨⟨(row vector)⁻¹ • vector, directions.smul_mem _ member⟩, ?_⟩
    exact (row.map_smul _ _).trans (inv_mul_cancel₀ nonzero)
  · rintro ⟨direction, unit⟩ dependent
    exact one_ne_zero (unit.symm.trans (LinearMap.mem_ker.mp (dependent direction.property)))

theorem informative_nonempty (directions : Submodule K V) (base : V) (row : V →ₗ[K] K)
    (rhs : K) (informative : Informative directions row) : (constrain directions base row rhs).Nonempty := by
  obtain ⟨unit, one⟩ := (informative_iff_unit_direction directions row).mp informative
  refine ⟨(rhs - row base) • unit.val + base, ?_, ?_⟩
  · rw [add_sub_cancel_right]
    exact directions.smul_mem _ unit.property
  · rw [map_add, map_smul, one, smul_eq_mul, mul_one, sub_add_cancel]

theorem constrain_translate (directions : Submodule K V) (base : V) (row : V →ₗ[K] K)
    (rhs : K) {anchor : V} (solution : anchor ∈ constrain directions base row rhs) :
    constrain directions base row rhs = translate (directions ⊓ row.ker) anchor := by
  obtain ⟨anchorMember, anchorValue⟩ := solution
  ext point
  change (point - base ∈ directions ∧ row point = rhs) ↔ point - anchor ∈ directions ⊓ row.ker
  rw [Submodule.mem_inf, LinearMap.mem_ker, map_sub, sub_eq_zero, anchorValue]
  refine and_congr ⟨fun current => ?_, fun shifted => ?_⟩ Iff.rfl
  · have difference := directions.sub_mem current anchorMember
    rwa [sub_sub_sub_cancel_right] at difference
  · have total := directions.add_mem shifted anchorMember
    rwa [sub_add_sub_cancel] at total

open scoped Classical in
theorem dependent_constrain (directions : Submodule K V) (base : V) (row : V →ₗ[K] K)
    (rhs : K) (dependent : directions ≤ row.ker) :
    constrain directions base row rhs = if row base = rhs then translate directions base else ∅ := by
  classical
  ext point
  have constant (member : point - base ∈ directions) : row point = row base := by
    have zero := LinearMap.mem_ker.mp (dependent member)
    rwa [map_sub, sub_eq_zero] at zero
  by_cases agrees : row base = rhs
  · rw [ite_eq_left agrees]
    exact ⟨And.left, fun member => ⟨member, (constant member).trans agrees⟩⟩
  · rw [ite_eq_right agrees, Set.mem_empty_iff_false]
    exact iff_false_intro fun current => agrees ((constant current.1).symm.trans current.2)

theorem constrain_old_system {W : Type*} [AddCommGroup W] [Module K W] (old : V →ₗ[K] W)
    (base : V) (row : V →ₗ[K] K) (rhs : K) :
    constrain old.ker base row rhs = {point | old point = old base ∧ row point = rhs} := by
  ext point
  simp [constrain, LinearMap.mem_ker, map_sub, sub_eq_zero]

private def restrictedKernelEquiv (directions : Submodule K V) (row : V →ₗ[K] K) :
    (row.domRestrict directions).ker ≃ₗ[K] ↥(directions ⊓ row.ker) where
  toFun point := ⟨point.val.val, point.val.property, point.property⟩
  invFun point := ⟨⟨point.val, point.property.1⟩, point.property.2⟩
  left_inv _ := rfl
  right_inv _ := rfl
  map_add' _ _ := rfl
  map_smul' _ _ := rfl

theorem informative_finrank [FiniteDimensional K V] (directions : Submodule K V) (row : V →ₗ[K] K)
    (informative : Informative directions row) :
    Module.finrank K ↥(directions ⊓ row.ker) + 1 = Module.finrank K directions := by
  obtain ⟨unit, one⟩ := (informative_iff_unit_direction directions row).mp informative
  have surjective : Function.Surjective (row.domRestrict directions) := by
    intro value
    refine ⟨value • unit, ?_⟩
    change row (value • unit.val) = value
    rw [map_smul, one, smul_eq_mul, mul_one]
  have dimension := (row.domRestrict directions).finrank_range_add_finrank_ker
  rw [LinearMap.range_eq_top.mpr surjective, finrank_top, Module.finrank_self,
    (restrictedKernelEquiv directions row).finrank_eq, Nat.add_comm] at dimension
  exact dimension

theorem strict_drop_iff [FiniteDimensional K V] (directions : Submodule K V) (row : V →ₗ[K] K) :
    Module.finrank K ↥(directions ⊓ row.ker) < Module.finrank K directions ↔ Informative directions row := by
  constructor
  · intro smaller dependent
    rw [inf_eq_left.mpr dependent] at smaller
    exact (Nat.lt_irrefl _ smaller)
  · intro informative
    have exactDrop := informative_finrank directions row informative
    omega

theorem informative_rank_increase [FiniteDimensional K V] {W : Type*} [AddCommGroup W] [Module K W]
    (old : V →ₗ[K] W) (row : V →ₗ[K] K) (informative : Informative old.ker row) :
    Module.finrank K (old.prod row).range = Module.finrank K old.range + 1 := by
  have prior := old.finrank_range_add_finrank_ker
  have next := (old.prod row).finrank_range_add_finrank_ker
  have exactDrop := informative_finrank old.ker row informative
  rw [LinearMap.ker_prod] at next
  omega

private def translateEquiv (directions : Submodule K V) (base : V) :
    directions ≃ ↑(translate directions base) where
  toFun point := ⟨point.val + base, by simp [translate]⟩
  invFun point := ⟨point.val - base, point.property⟩
  left_inv point := Subtype.ext (add_sub_cancel_right point.val base)
  right_inv point := Subtype.ext (sub_add_cancel point.val base)

theorem informative_fiber_card [FiniteDimensional K V] (directions : Submodule K V) (base : V)
    (row : V →ₗ[K] K) (rhs : K) (informative : Informative directions row) :
    Nat.card (translate directions base) = Nat.card K * Nat.card (constrain directions base row rhs) := by
  obtain ⟨anchor, solution⟩ := informative_nonempty directions base row rhs informative
  rw [constrain_translate directions base row rhs solution,
    Nat.card_congr (translateEquiv directions base).symm,
    Nat.card_congr (translateEquiv (directions ⊓ row.ker) anchor).symm,
    Module.natCard_eq_pow_finrank (K := K) (V := directions),
    Module.natCard_eq_pow_finrank (K := K) (V := ↥(directions ⊓ row.ker)),
    ← informative_finrank directions row informative, pow_succ, Nat.mul_comm]

section Binary

local instance : Fact (Nat.Prime 2) := ⟨Nat.prime_two⟩

variable {W : Type*} [AddCommGroup W] [Module (ZMod 2) W] [FiniteDimensional (ZMod 2) W]

theorem binary_fiber_halves (directions : Submodule (ZMod 2) W) (base : W) (row : W →ₗ[ZMod 2] ZMod 2)
    (rhs : ZMod 2) (informative : Informative directions row) :
    Nat.card (translate directions base) = 2 * Nat.card (constrain directions base row rhs) := by
  simpa only [Nat.card_zmod] using informative_fiber_card directions base row rhs informative

end Binary

end Cryptopals.AffineRowRefinement

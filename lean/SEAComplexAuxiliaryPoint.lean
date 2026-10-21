import SEAComplexGenericTorusAddition

import Mathlib.Analysis.Real.Cardinality
import Mathlib.Tactic

set_option autoImplicit false

/-! One auxiliary complex number can simultaneously avoid the finite
list of lattice translates and critical points needed to reduce arbitrary
addition to three generic secant additions. -/
namespace Cryptopals.SEAComplexAuxiliaryPoint

open SEAComplexPeriodPair
open SEAComplexCriticalPoints

private theorem countable_add_left_preimage
    (S : Set ℂ) (hS : S.Countable) (c : ℂ) :
    {t : ℂ | c + t ∈ S}.Countable := by
  change ((fun t : ℂ => c + t) ⁻¹' S).Countable
  exact hS.preimage (by intro x y h; exact add_left_cancel h)

private theorem countable_sub_left_preimage
    (S : Set ℂ) (hS : S.Countable) (c : ℂ) :
    {t : ℂ | c - t ∈ S}.Countable := by
  change ((fun t : ℂ => c - t) ⁻¹' S).Countable
  exact hS.preimage (by intro x y h; exact sub_right_inj.mp h)

theorem exists_generic_auxiliary
    (α : UpperHalfPlane) (a b : ℂ) :
    ∃ t : ℂ,
      t ∉ badCritical α ∧
      b + t ∉ badCritical α ∧
      b - t ∉ (basePeriodPair α).lattice ∧
      (a + b) - t ∉ (basePeriodPair α).lattice ∧
      (a + b) + t ∉ (basePeriodPair α).lattice ∧
      (a - b) - t ∉ (basePeriodPair α).lattice := by
  let L := basePeriodPair α
  let E₁ : Set ℂ := badCritical α
  let E₂ : Set ℂ := {t | b + t ∈ badCritical α}
  let E₃ : Set ℂ := {t | b - t ∈ L.lattice}
  let E₄ : Set ℂ := {t | (a + b) - t ∈ L.lattice}
  let E₅ : Set ℂ := {t | (a + b) + t ∈ L.lattice}
  let E₆ : Set ℂ := {t | (a - b) - t ∈ L.lattice}
  let E := E₁ ∪ E₂ ∪ E₃ ∪ E₄ ∪ E₅ ∪ E₆
  have latticeCountable : (L.lattice : Set ℂ).Countable :=
    Set.countable_coe_iff.mp (countable_of_Lindelof_of_discrete (X := L.lattice))
  have h₁ : E₁.Countable := badCritical_countable α
  have h₂ : E₂.Countable :=
    countable_add_left_preimage _ (badCritical_countable α) b
  have h₃ : E₃.Countable :=
    countable_sub_left_preimage _ latticeCountable b
  have h₄ : E₄.Countable :=
    countable_sub_left_preimage _ latticeCountable (a + b)
  have h₅ : E₅.Countable :=
    countable_add_left_preimage _ latticeCountable (a + b)
  have h₆ : E₆.Countable :=
    countable_sub_left_preimage _ latticeCountable (a - b)
  have hE : E.Countable :=
    (((((h₁.union h₂).union h₃).union h₄).union h₅).union h₆)
  have hExists : ∃ t : ℂ, t ∉ E := by
    by_contra h
    push Not at h
    have hAll : E = Set.univ := Set.eq_univ_iff_forall.mpr h
    rw [hAll] at hE
    have hReal : (Set.univ : Set ℝ).Countable := by
      simpa using hE.preimage Complex.ofReal_injective
    exact Set.not_countable_univ hReal
  obtain ⟨t, ht⟩ := hExists
  simp only [E, Set.mem_union, not_or] at ht
  rcases ht with ⟨⟨⟨⟨⟨h₁', h₂'⟩, h₃'⟩, h₄'⟩, h₅'⟩, h₆'⟩
  exact ⟨t, h₁', h₂', h₃', h₄', h₅', h₆'⟩

end Cryptopals.SEAComplexAuxiliaryPoint

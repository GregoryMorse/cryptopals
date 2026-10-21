import GCM65MooreInjective
import GF128Rabin
import Mathlib.Data.Nat.Bitwise
import Mathlib.LinearAlgebra.Dual.Basis

/-! The seventeen coefficient coordinates used in the GCM matrix have
independent trace-dual representatives. The resulting Moore matrix is
invertible over the verified `GF(2^128)` field. Linking the literal host
row order to these power-basis coordinates is a separate refinement step. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin
open Module

set_option maxRecDepth 10000

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

theorem binarySubsetSum_injective_of_linearIndependent
    {K : Type*} [Field K] [CharP K 2] [Algebra (ZMod 2) K]
    (basis : Fin 17 → K)
    (independent : LinearIndependent (ZMod 2) basis) :
    Function.Injective (binarySubsetSum basis) := by
  classical
  intro left right equal
  let coefficients (mask : Fin (2 ^ 17)) (i : Fin 17) : ZMod 2 :=
    if mask.val.testBit i.val then 1 else 0
  have representation (mask : Fin (2 ^ 17)) :
      binarySubsetSum basis mask =
        ∑ i : Fin 17, coefficients mask i • basis i := by
    unfold binarySubsetSum
    apply Finset.sum_congr rfl
    intro i _
    dsimp [coefficients]
    split_ifs <;> simp
  have sumsEqual :
      (∑ i : Fin 17, coefficients left i • basis i) =
        ∑ i : Fin 17, coefficients right i • basis i := by
    rw [← representation, ← representation]
    exact equal
  have zeroSum :
      (∑ i : Fin 17,
        (coefficients left i - coefficients right i) • basis i) = 0 := by
    simp only [sub_smul, Finset.sum_sub_distrib]
    exact sub_eq_zero.mpr sumsEqual
  have sameCoefficients (i : Fin 17) :
      coefficients left i = coefficients right i := by
    have zero := (Fintype.linearIndependent_iff.mp independent)
      (fun i => coefficients left i - coefficients right i) zeroSum i
    exact sub_eq_zero.mp zero
  apply Fin.ext
  apply Nat.eq_of_testBit_eq
  intro index
  by_cases within : index < 17
  · have same := sameCoefficients ⟨index, within⟩
    dsimp [coefficients] at same
    cases leftBit : left.val.testBit index <;>
      cases rightBit : right.val.testBit index <;>
      simp_all
  · have above : 17 ≤ index := by omega
    have leftSmall : left.val < 2 ^ index :=
      lt_of_lt_of_le left.isLt
        (Nat.pow_le_pow_right (by omega : 0 < 2) above)
    have rightSmall : right.val < 2 ^ index :=
      lt_of_lt_of_le right.isLt
        (Nat.pow_le_pow_right (by omega : 0 < 2) above)
    rw [Nat.testBit_eq_false_of_lt leftSmall,
      Nat.testBit_eq_false_of_lt rightSmall]

private abbrev PowerIndex := Fin GF128Polynomial.modulus.natDegree

private noncomputable def powerBasis :
    Basis PowerIndex (ZMod 2) GCMField :=
  (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis

private noncomputable def traceDualPowerBasis :
    Basis PowerIndex (ZMod 2) GCMField := by
  letI : FiniteDimensional (ZMod 2) GCMField :=
    powerBasis.finiteDimensional_of_finite
  exact powerBasis.traceDual

private def selectedIndex (i : Fin 17) : PowerIndex :=
  ⟨i.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩

private theorem selectedIndex_injective : Function.Injective selectedIndex := by
  intro left right equal
  have values : left.val = right.val :=
    congrArg (fun value : PowerIndex => value.val) equal
  exact Fin.ext values

noncomputable def selectedTraceDual (i : Fin 17) : GCMField :=
  traceDualPowerBasis (selectedIndex i)

set_option linter.style.haveILetI false in
theorem selectedTraceDual_coordinate (i j : Fin 17) :
    Algebra.trace (ZMod 2) GCMField
      (selectedTraceDual i * powerBasis (selectedIndex j)) =
        if i = j then 1 else 0 := by
  haveI : FiniteDimensional (ZMod 2) GCMField :=
    powerBasis.finiteDimensional_of_finite
  change Algebra.trace (ZMod 2) GCMField
      ((powerBasis.traceDual (selectedIndex i)) *
        powerBasis (selectedIndex j)) = if i = j then 1 else 0
  rw [powerBasis.trace_traceDual_mul]
  by_cases same : i = j
  · subst j
    simp
  · have different : selectedIndex j ≠ selectedIndex i := by
      intro equal
      exact same (selectedIndex_injective equal.symm)
    simp [same, different]

theorem selectedTraceDual_independent :
    LinearIndependent (ZMod 2) selectedTraceDual := by
  exact traceDualPowerBasis.linearIndependent.comp
    selectedIndex selectedIndex_injective

theorem selectedTraceDual_subsetSums_injective :
    Function.Injective (binarySubsetSum selectedTraceDual) :=
  binarySubsetSum_injective_of_linearIndependent
    selectedTraceDual selectedTraceDual_independent

theorem selectedTraceDual_moore_injective
    (coefficients : Fin 17 → GCMField)
    (roots : ∀ i, (moorePolynomial coefficients).eval
      (selectedTraceDual i) = 0) :
    ∀ i, coefficients i = 0 :=
  mooreCoordinates_injective_on_basis coefficients selectedTraceDual
    roots selectedTraceDual_subsetSums_injective

end Cryptopals.GCMLengthExtension

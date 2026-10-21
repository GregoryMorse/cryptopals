import SEAEtaHostFiberBridge

set_option autoImplicit false

/-! Degree and leading coefficient of the source's low-first eta fiber.
Only the top row (index zero) can contribute to degree `degree`; its
single constant cell is one. -/
namespace Cryptopals.SEAEtaAssembledMonic

open Polynomial SEAEtaRelationSpecialization SEAEtaHostFiberBridge

theorem assembled_natDegree_le
    {R : Type*} [CommSemiring R]
    (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → R) (j : R) :
    (assembledFiber degree width row j).natDegree ≤ degree := by
  unfold assembledFiber
  apply natDegree_sum_le_of_forall_le
  intro i _
  exact (natDegree_monomial_le _).trans (Nat.sub_le degree i)

theorem assembled_coeff_top
    {R : Type*} [CommSemiring R]
    (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → R) (j : R) :
    (assembledFiber degree width row j).coeff degree =
      ∑ n ∈ Finset.range (width 0), row 0 n * j ^ n := by
  unfold assembledFiber
  rw [finsetSum_coeff]
  calc
    _ = (monomial degree
        (∑ n ∈ Finset.range (width 0), row 0 n * j ^ n)).coeff degree := by
      apply Finset.sum_eq_single 0
      · intro i member nonzero
        rw [coeff_monomial]
        have positive : 0 < i := Nat.pos_of_ne_zero nonzero
        have under : i ≤ degree := by
          have := Finset.mem_range.mp member
          omega
        have different : degree - i ≠ degree := by omega
        simp [different]
      · intro missing
        exact (missing (by simp)).elim
    _ = _ := by simp

theorem assembled_monic
    {R : Type*} [CommSemiring R]
    (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → R) (j : R)
    (topWidth : width 0 = 1) (topCell : row 0 0 = 1) :
    (assembledFiber degree width row j).Monic := by
  apply monic_of_natDegree_le_of_coeff_eq_one degree
    (assembled_natDegree_le degree width row j)
  rw [assembled_coeff_top, topWidth]
  simp [topCell]

theorem assembled_natDegree_eq
    {R : Type*} [CommSemiring R] [Nontrivial R]
    (degree : Nat) (width : Nat → Nat)
    (row : Nat → Nat → R) (j : R)
    (topWidth : width 0 = 1) (topCell : row 0 0 = 1) :
    (assembledFiber degree width row j).natDegree = degree := by
  apply natDegree_eq_of_le_of_coeff_ne_zero
    (assembled_natDegree_le degree width row j)
  rw [assembled_coeff_top, topWidth]
  simp [topCell]

theorem fieldRow_top_cell
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)] :
    fieldRow p ell verificationTerms 0 0 = 1 := by
  simp [fieldRow, width, SEAEtaJExtraction.extractedPrefix,
    SEAEtaWeightedNewtonSpecialization.recover,
    SEAEtaJTriangular.normalizedPolynomialCell]

theorem source_field_fiber_monic
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) :
    (assembledFiber (ell + 1) (width ell)
      (fieldRow p ell verificationTerms) j).Monic := by
  apply assembled_monic
  · simp [width]
  · exact fieldRow_top_cell p ell verificationTerms

theorem source_field_fiber_natDegree
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) :
    (assembledFiber (ell + 1) (width ell)
      (fieldRow p ell verificationTerms) j).natDegree = ell + 1 := by
  apply assembled_natDegree_eq
  · simp [width]
  · exact fieldRow_top_cell p ell verificationTerms

/-- The actual host-compatible finite-field fiber supplies both algebraic
degree premises of the root-saturation criterion after base change. -/
theorem source_field_fiber_map_monic_and_degree
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) (K : Type*) [Field K] [Algebra (ZMod p) K] :
    let fiber := assembledFiber (ell + 1) (sourceWidth ell)
      (fieldRow p ell verificationTerms) j
    (fiber.map (algebraMap (ZMod p) K)).Monic ∧
      (fiber.map (algebraMap (ZMod p) K)).natDegree ≤ ell + 1 := by
  have widths : sourceWidth ell = width ell := by
    funext i
    rfl
  dsimp only
  rw [widths]
  constructor
  · exact (source_field_fiber_monic p ell verificationTerms j).map _
  · exact natDegree_map_le.trans
      (assembled_natDegree_le (ell + 1) (width ell)
        (fieldRow p ell verificationTerms) j)

theorem source_field_fiber_map_natDegree
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) (K : Type*) [Field K] [Algebra (ZMod p) K] :
    let fiber := assembledFiber (ell + 1) (sourceWidth ell)
      (fieldRow p ell verificationTerms) j
    (fiber.map (algebraMap (ZMod p) K)).natDegree = ell + 1 := by
  have widths : sourceWidth ell = width ell := by funext i; rfl
  dsimp only
  rw [widths]
  exact (natDegree_map_eq_of_injective
    (FaithfulSMul.algebraMap_injective (ZMod p) K) _).trans
    (source_field_fiber_natDegree p ell verificationTerms j)

theorem host_array_monic_and_degree_of_denotation
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) (cells : List Int)
    (denotation :
      SchoofTorsionRing.fromCoefficients
        (SchoofIntBridge.castCoefficients p cells) =
      assembledFiber (ell + 1) (sourceWidth ell)
        (fieldRow p ell verificationTerms) j) :
    (SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p cells)).Monic ∧
    (SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p cells)).natDegree ≤ ell + 1 := by
  rw [denotation]
  have widths : sourceWidth ell = width ell := by funext i; rfl
  rw [widths]
  exact ⟨source_field_fiber_monic p ell verificationTerms j,
    assembled_natDegree_le (ell + 1) (width ell)
      (fieldRow p ell verificationTerms) j⟩

theorem host_array_natDegree_of_denotation
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (j : ZMod p) (cells : List Int)
    (denotation :
      SchoofTorsionRing.fromCoefficients
        (SchoofIntBridge.castCoefficients p cells) =
      assembledFiber (ell + 1) (sourceWidth ell)
        (fieldRow p ell verificationTerms) j) :
    (SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p cells)).natDegree = ell + 1 := by
  rw [denotation]
  have widths : sourceWidth ell = width ell := by funext i; rfl
  rw [widths]
  exact source_field_fiber_natDegree p ell verificationTerms j

end Cryptopals.SEAEtaAssembledMonic

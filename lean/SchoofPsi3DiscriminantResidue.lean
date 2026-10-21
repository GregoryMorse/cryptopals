import SchoofPsi3ActualDiscriminant
import SchoofPsi3Reciprocity

/-! The square class of the *actual* three-division polynomial
    discriminant as a function of the prime characteristic. -/
namespace Cryptopals.SchoofPsi3DiscriminantResidue

open ZMod
open Cryptopals.SchoofPsi3ActualDiscriminant
open Cryptopals.SchoofPsi3Reciprocity
open Cryptopals.SchoofTorsionRing

theorem isSquare_mul_nonzero_square_iff
    {K : Type*} [Field K] (u witness : K) (nonzero : witness ≠ 0) :
    IsSquare (u * witness ^ 2) ↔ IsSquare u := by
  constructor
  · rintro ⟨root, rootSquare⟩
    refine ⟨root / witness, ?_⟩
    calc
      u = (u * witness ^ 2) / witness ^ 2 := by
        field_simp [nonzero]
      _ = (root * root) / witness ^ 2 := by rw [rootSquare]
      _ = (root / witness) * (root / witness) := by
        field_simp [nonzero]
  · rintro ⟨root, rootSquare⟩
    refine ⟨root * witness, ?_⟩
    rw [rootSquare]
    ring

theorem shortCurve_psi3_discr_square_iff_mod_three_one
    (p : Nat) [Fact p.Prime] (large : 3 < p)
    (a b : ZMod p)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    IsSquare (((shortCurve a b).preΨ (3 : Int)).discr) ↔
      p % 3 = 1 := by
  have two : (2 : ZMod p) ≠ 0 :=
    prime_ne_zero p 2 (by omega)
  have three : (3 : ZMod p) ≠ 0 :=
    prime_ne_zero p 3 (by omega)
  obtain ⟨witness, nonzero, formula⟩ :=
    shortCurve_psi3_discr_minus_three_square_class
      a b two three nonsingular
  rw [formula, isSquare_mul_nonzero_square_iff (-3 : ZMod p) witness nonzero]
  exact neg_three_square_iff_mod_three_one p large

end Cryptopals.SchoofPsi3DiscriminantResidue

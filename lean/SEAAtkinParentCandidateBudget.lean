import SEAAtkinCandidatePublicWork

set_option autoImplicit false
set_option Elab.async false

/-! Remove the computed projective order from the parent's final price.
The reached degree return derives order<=ell+1, so the complete candidate
routine has an original-auxiliary bound even for rejected rows and copies. -/
namespace Cryptopals.SEAAtkinParentCandidateBudget

theorem scalar_bits_mono (p inputBits small large : Nat) (within : small≤large) :
    SEAAtkinScalarPowerWork.budget p inputBits small≤SEAAtkinScalarPowerWork.budget p inputBits large := by
  unfold SEAAtkinScalarPowerWork.budget SEAAtkinMatrixPowerWork.budget SEAShortBinaryPowerWork.budget
    SEAShortBinaryPowerWork.bitBudget SchoofBinaryPowerWork.bitBudget
  gcongr

theorem proper_unit_mono (ell small large : Nat) (within : small≤large) :
    SEAAtkinCandidateProperWork.unitBudget ell small≤SEAAtkinCandidateProperWork.unitBudget ell large := by
  have bits := Nat.size_le_size within
  have counter := Nat.size_le_size bits
  have power := scalar_bits_mono ell ell.size small.size large.size bits
  have control : SEAAtkinCandidateProperWork.controlBudget small≤SEAAtkinCandidateProperWork.controlBudget large := by
    unfold SEAAtkinCandidateProperWork.controlBudget SEAAtkinCandidateProperWork.controlHeight
    gcongr
  exact Nat.add_le_add_right (Nat.add_le_add power control) 2

theorem row_mono (ell small large : Nat) (within : small≤large) :
    SEAAtkinCandidateRowWork.budget ell small≤SEAAtkinCandidateRowWork.budget ell large := by
  have bits := Nat.size_le_size within
  have power := scalar_bits_mono ell ell.size small.size large.size bits
  have proper := Nat.mul_le_mul bits (proper_unit_mono ell small large within)
  unfold SEAAtkinCandidateRowWork.budget
  omega

theorem traversal_unit_mono (ell small large : Nat) (within : small≤large) :
    SEAAtkinCandidateTraversalWork.unitBudget ell small≤SEAAtkinCandidateTraversalWork.unitBudget ell large := by
  unfold SEAAtkinCandidateTraversalWork.unitBudget
  exact Nat.add_le_add_right (Nat.add_le_add_right (row_mono ell small large within) _) 3

theorem divisor_mono (small large : Nat) (within : small≤large) :
    SEAAtkinDivisorWork.budget small≤SEAAtkinDivisorWork.budget large := by
  have bits := Nat.size_le_size within
  have squareRoot := Nat.sqrt_le_sqrt within
  unfold SEAAtkinDivisorWork.budget SEAAtkinDivisorBounds.height SEAAtkinDivisorPrices.outerUnit
    SEAAtkinDivisorPrices.stripUnit SEAAtkinDivisorPrices.guardBudget SEAAtkinDivisorPrices.checkBudget
    SEAAtkinDivisorPrices.incrementBudget SEAAtkinDivisorPrices.finishBudget SEAAtkinDivisorPrices.appendBudget
    SEAAtkinDivisorPrices.divideBudget SEAAtkinDivisorPrices.unit
  gcongr

theorem header_mono (ell small large : Nat) (determinant : Int) (within : small≤large) :
    SEAAtkinCandidateHeaderWork.budget ell small determinant≤SEAAtkinCandidateHeaderWork.budget ell large determinant := by
  have bits := Nat.size_le_size within
  unfold SEAAtkinCandidateHeaderWork.budget SEAAtkinCandidateHeaderWork.height
  gcongr

theorem candidate_mono (ell small large : Nat) (determinant : Int) (within : small≤large) :
    SEAAtkinCandidatePublicWork.budget ell determinant small≤SEAAtkinCandidatePublicWork.budget ell determinant large := by
  have header := header_mono ell small large determinant within
  have divisors := divisor_mono small large within
  have traversed := Nat.mul_le_mul_left ell (traversal_unit_mono ell small large within)
  unfold SEAAtkinCandidatePublicWork.budget SEAAtkinCandidatePublicWork.readyBudget
  omega

theorem original_auxiliary_cost (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (within : order≤ell+1) :
    (SEAAtkinCandidatePublicWork.compute host ell determinant order).work≤SEAAtkinCandidatePublicWork.budget ell determinant (ell+1) :=
  (SEAAtkinCandidatePublicWork.complete_cost host ell determinant order).trans
    (candidate_mono ell order (ell+1) determinant within)

end Cryptopals.SEAAtkinParentCandidateBudget

import SEAAtkinParentProgram
import SEAAtkinWholeWork
import SEAAtkinCandidatePublicMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete parent price from original curve/field/auxiliary inputs.
The actual prelude establishes auxiliary primality; the actual returned
degree bounds the final candidate scan. No accepted restriction or
successful transcript is a cost premise. Every deferral retains its
complete previously paid prefix, including work before a late boundary. -/
namespace Cryptopals.SEAAtkinParentWork

open SEAEtaNewtonLayout SEAAtkinParentProgram

attribute [local irreducible] SEAAtkinParentPreludeWork.compute SEAAtkinParentPreludeWork.budget
  SEAElkiesGeneratedSpecializationWork.compute SEAElkiesGeneratedSpecializationWork.budget
  SEAAtkinDegreeWork.compute SEAAtkinDegreeWork.budget SEAAtkinWholeProgram.compute SEAAtkinWholeProgram.budget
  SEAAtkinCandidatePublicWork.compute SEAAtkinCandidatePublicWork.budget

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute host p ell a b integerRelation verification route).work≤budget host p ell a b integerRelation verification route := by
  have beforeCost := SEAAtkinParentPreludeWork.complete_cost host p ell a b
  unfold compute
  dsimp only
  split
  · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+1≤_
    unfold budget
    omega
  · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+2≤_
    unfold budget
    omega
  · rename_i j ready
    have domain := SEAAtkinParentPreludeMeaning.returned_domain host p ell a b j ready
    let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
    have three : 3≤ell := domain.1.2.1
    have jBits := SEAAtkinParentPreludeMeaning.returned_bits host p ell a b j ready
    have generatedCost := SEAAtkinParentGeneratedWork.complete_cost host p ell three integerRelation verification route j p.size jBits
    split
    · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+
        (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).work+3≤_
      unfold budget
      omega
    · rename_i value made
      let fiber := SEAAtkinParentGeneratedWork.degreeInput host p ell integerRelation verification route j value made
      have count : fiber.cells.length=ell+2 :=
        SEAAtkinParentGeneratedWork.returned_length host p ell three integerRelation verification route j value made
      have degreeCost := SEAAtkinDegreeWork.complete_cost host p ell fiber (by omega)
      conv_rhs at degreeCost => rw [count]
      split
      · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+
          (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).work+
          (SEAAtkinDegreeWork.compute host p ell fiber (by omega)).cost+4≤_
        unfold budget
        omega
      · rename_i order found
        have checked := SEAAtkinDegreeMeaning.accepted_conditions host p ell fiber (by omega) order found
        have orderBound : order≤ell+1 := Nat.le_of_dvd (by omega) (Nat.dvd_of_mod_eq_zero checked.2.2.2.1)
        let input := SEAAtkinWholeInput.fromGenerated host p ell three integerRelation verification route j value made
        have wholeCost := SEAAtkinWholeWork.complete_cost host p ell three integerRelation verification route input j domain.2.1
        split
        · have candidateCost := SEAAtkinParentCandidateBudget.original_auxiliary_cost host ell (p : Int) order orderBound
          split
          · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+
              (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).work+
              (SEAAtkinDegreeWork.compute host p ell fiber (by omega)).cost+
              (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j).work+
              (SEAAtkinCandidatePublicWork.compute host ell (p : Int) order).work+6≤_
            unfold budget
            omega
          · rename_i values candidates
            have length := (SEAAtkinCandidatePublicMeaning.returned_ordered host ell (p : Int) order values candidates).2.2
            have returnedCost := finish_cost ell order values orderBound length
            change (SEAAtkinParentPreludeWork.compute host p ell a b).work+
              (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).work+
              (SEAAtkinDegreeWork.compute host p ell fiber (by omega)).cost+
              (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j).work+
              (SEAAtkinCandidatePublicWork.compute host ell (p : Int) order).work+finishCost ell order values+8≤_
            unfold budget
            omega
        · change (SEAAtkinParentPreludeWork.compute host p ell a b).work+
            (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).work+
            (SEAAtkinDegreeWork.compute host p ell fiber (by omega)).cost+
            (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j).work+5≤_
          unfold budget
          omega

end Cryptopals.SEAAtkinParentWork

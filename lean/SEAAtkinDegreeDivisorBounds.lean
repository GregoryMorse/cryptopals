import SEAAtkinDivisorWork
import SEAAtkinDivisorMeaning
import SEAAtkinDegreeProperWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-degree bounds for the one reached divisor enumeration.
These retain the actual shrinking-factor algorithm and its complete
price; no factor list or successful factorization is supplied. -/
namespace Cryptopals.SEAAtkinDegreeDivisorBounds

open SEAAtkinDivisorPrices

theorem size_le_value (value : Nat) : value.size≤value := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      by_cases zero : value=0
      · subst value; simp only [Nat.size_zero,le_refl]
      · have smaller := ih (value/2) (by omega)
        have size := SchoofBinaryPowerWork.size_half value zero
        omega

theorem unit_mono (left right : Nat) (le : left≤right) : unit left≤unit right := by
  unfold unit
  gcongr

theorem strip_mono (left right : Nat) (le : left≤right) : stripUnit left≤stripUnit right := by
  unfold stripUnit checkBudget divideBudget unit
  gcongr

theorem outer_mono (left right : Nat) (le : left≤right) : outerUnit left≤outerUnit right := by
  simp only [outerUnit,guardBudget,checkBudget,incrementBudget,appendBudget,stripUnit,divideBudget,finishBudget,unit]
  gcongr

theorem budget_mono (left right : Nat) (le : left≤right) : SEAAtkinDivisorWork.budget left≤SEAAtkinDivisorWork.budget right := by
  have bits := Nat.size_le_size le
  have height : SEAAtkinDivisorBounds.height left≤SEAAtkinDivisorBounds.height right := Nat.add_le_add_right bits 2
  have outer := outer_mono _ _ height
  have strip := strip_mono _ _ height
  have units := unit_mono _ _ bits
  have root := Nat.sqrt_le_sqrt le
  have lengths := Nat.sub_le_sub_right bits 1
  unfold SEAAtkinDivisorWork.budget
  gcongr

theorem factor_bound (host : Bool) (ell order q : Nat) (within : order≤ell+1)
    (member : q∈(SEAAtkinDivisorPrograms.compute host order).factors) : q≤ell+1 :=
  (SEAAtkinDivisorCounts.factor_bound host order q member).trans within

theorem factor_count (host : Bool) (ell order : Nat) (within : order≤ell+1) :
    (SEAAtkinDivisorPrograms.compute host order).factors.length≤SEAAtkinDegreeCacheWork.cap ell-1 :=
  (SEAAtkinDivisorCounts.output_bound host order).trans (Nat.sub_le_sub_right (Nat.size_le_size within) 1)

theorem complete_cost (host : Bool) (ell order : Nat) (within : order≤ell+1) :
    (SEAAtkinDivisorPrograms.compute host order).work≤SEAAtkinDivisorWork.budget (ell+1) :=
  (SEAAtkinDivisorWork.complete_cost host order).trans (budget_mono order (ell+1) within)

end Cryptopals.SEAAtkinDegreeDivisorBounds

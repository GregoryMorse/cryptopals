import SchoofPolynomialInverseWork

set_option autoImplicit false

/-! The plain source gcd projects only division work from the common
generated remainder chain, then charges its actual terminal monic
normalization. Extended-coefficient operations are not charged as
executed by the plain native gcd. -/
namespace Cryptopals.SchoofPolynomialGcdWork

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialArithmeticWork SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork

noncomputable def normalize (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : normalizeFieldArray p values=values) : List Int × Nat :=
  if empty : values=[] then ([],1)
  else
    let lead := values.getLast empty
    have nonzero : (lead : ZMod p) ≠ 0 := by
      have h := normalizeFieldArray_lead_nonzero p values (by rw [canonical]; exact empty)
      simpa only [canonical] using h
    let witness := manualInverseInt_correct p lead nonzero
    (multiplyIntegerLoops p values [witness.choose],
      EuclidInverseWork.wrapperCost lead.toNat p+SchoofKaratsubaBitBudget.normalizedCost skip p values [witness.choose]+4)

theorem normalization_cost_bound (skip : Bool) (p bits limit : Nat) [Fact (Nat.Prime p)]
    (within : p<2^bits) (positiveLimit : 0<limit) (values : List Int)
    (canonical : normalizeFieldArray p values=values) (size : values.length ≤ limit) :
    (normalize skip p values canonical).2 ≤ EuclidInverseWork.inverseBudget bits+multiplicationBudget bits limit+5 := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  unfold normalize
  dsimp only
  split
  · omega
  · rename_i nonempty
    let lead := values.getLast nonempty
    have leadCell : Cell p lead := canonical_cells p positive values canonical lead (List.getLast_mem nonempty)
    have leadBound : lead.toNat ≤ p := by have bound := cell_nat_abs p lead leadCell; omega
    have scalar := EuclidInverseWork.wrapper_cost_bound lead.toNat p bits positive leadBound within
    have nonzero : (lead : ZMod p) ≠ 0 := by
      have h := normalizeFieldArray_lead_nonzero p values (by rw [canonical]; exact nonempty)
      simpa only [canonical] using h
    let witness := manualInverseInt_correct p lead nonzero
    have inverseCell := SchoofDivisionWrapperWork.manual_inverse_canonical p positive lead witness.choose witness.choose_spec.1
    have inverseValid : Canonical p [witness.choose] := by intro value member; simpa only [List.mem_singleton.mp member] using inverseCell
    have product := multiplication_cost_bound skip p bits limit within values [witness.choose] size
      (by simp only [List.length_singleton]; omega) (canonical_cells p positive values canonical) inverseValid
    change EuclidInverseWork.wrapperCost lead.toNat p+SchoofKaratsubaBitBudget.normalizedCost skip p values [witness.choose]+4 ≤ _
    omega

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right)

noncomputable def result : List Int :=
  let core := run skip p left right [] [1] rightCanonical
  (normalize skip p core.finalR (final_canonical skip p left right [] [1] rightCanonical leftCanonical)).1

noncomputable def cost : Nat :=
  let core := run skip p left right [] [1] rightCanonical
  core.gcdCost+(normalize skip p core.finalR (final_canonical skip p left right [] [1] rightCanonical leftCanonical)).2+2

include leftCanonical in
theorem core_exact :
    normalizeFieldArray p (sourceGcdNormalized p left right) = (run skip p left right [] [1] rightCanonical).finalR := by
  have polynomial := (sourceGcdNormalized_correct p left right).symm.trans
    (gcd_correct skip p left right [] [1] rightCanonical)
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rw [final_canonical skip p left right [] [1] rightCanonical leftCanonical] at arrays
  exact arrays

theorem result_exact : result skip p left right leftCanonical rightCanonical = sourceMonicGcd p left right := by
  unfold result sourceMonicGcd normalize
  dsimp only
  simp only [core_exact skip p left right leftCanonical rightCanonical]
  split <;> rfl

theorem cost_bound (bits : Nat) (within : p<2^bits) :
    cost skip p left right leftCanonical rightCanonical ≤
      right.length*(divisionBudget bits (initialLimit left right)+2)+
        EuclidInverseWork.inverseBudget bits+multiplicationBudget bits (initialLimit left right)+8 := by
  have coreCost := gcd_cost_bound skip p bits (initialLimit left right) within left right [] [1] rightCanonical
    (initial_potential left right) leftCanonical rfl (one_canonical p)
  have finalSize := final_potential skip p (initialLimit left right) left right [] [1] rightCanonical (initial_potential left right)
  obtain ⟨oldBound,coefficientBound⟩ := finalSize
  have coreRSize : (run skip p left right [] [1] rightCanonical).finalR.length ≤ initialLimit left right := by
    obtain ⟨oldSize,rightSize,oldCoefficientSize,coefficientSize⟩ := potential_sizes _ _ _ _ _ ⟨oldBound,coefficientBound⟩
    exact oldSize
  have normalization := normalization_cost_bound skip p bits (initialLimit left right) within (by unfold initialLimit; omega)
    (run skip p left right [] [1] rightCanonical).finalR (final_canonical skip p left right [] [1] rightCanonical leftCanonical) coreRSize
  unfold cost
  dsimp only
  omega

end Cryptopals.SchoofPolynomialGcdWork

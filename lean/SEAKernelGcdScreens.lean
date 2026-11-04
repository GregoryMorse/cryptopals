import SEAKernelGcdBudgets
import SEAKernelValidationInputs

set_option autoImplicit false
set_option Elab.async false

/-! Both prepared arrays are computed before the first gcd. The second
gcd is executed only if the derivative gcd's length is exactly one.
The budget uses the original kernel length and fixed cubic width four. -/
namespace Cryptopals.SEAKernelGcdScreens

open SchoofIntBridge SchoofCrtStepWork SEAKernelGcdRawFinish

structure Report where
  accepted : Bool
  gcds : Nat
  work : Nat

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) : Report :=
  let inputs := SEAKernelValidationInputs.compute csharp p a b (kernel low)
  have canonical := SEAKernelValidationInputs.prepared_canonical csharp p (Fact.out : Nat.Prime p).one_lt a b (kernel low)
  let first := SEAKernelGcdWork.compute (!csharp) p low inputs.derivative canonical.1
  if first.values.length=1 then
    let second := SEAKernelGcdWork.compute (!csharp) p low inputs.cubic canonical.2
    ⟨decide (second.values.length=1),2,
      inputs.work+first.work+charge first.values.length 1+second.work+charge second.values.length 1+8⟩
  else ⟨false,1,inputs.work+first.work+charge first.values.length 1+4⟩

def comparisonBudget (length : Nat) : Nat := (2*((length+4).size+2)+1)^2

def budget (p parameterBits coefficientBits length : Nat) : Nat :=
  SEAKernelValidationInputs.budget p parameterBits coefficientBits length+
    SEAKernelGcdWork.budget p coefficientBits length (length-1)+SEAKernelGcdWork.budget p coefficientBits length 4+
    2*comparisonBudget length+8

theorem length_comparison_cost (length : Nat) (values : List Int) (within : values.length ≤ length+4) :
    charge values.length 1 ≤ comparisonBudget length := by
  exact charge_bound values.length 1 ((length+4).size+2)
    (by simp only [Int.natAbs_natCast]; exact (Nat.size_le_size within).trans (by omega))
    (by change 1 ≤ (length+4).size+2; omega)

theorem complete_cost (csharp : Bool) (p parameterBits coefficientBits : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute csharp p a b low).work ≤ budget p parameterBits coefficientBits (kernel low).length := by
  let inputs := SEAKernelValidationInputs.compute csharp p a b (kernel low)
  have canonical := SEAKernelValidationInputs.prepared_canonical csharp p (Fact.out : Nat.Prime p).one_lt a b (kernel low)
  let first := SEAKernelGcdWork.compute (!csharp) p low inputs.derivative canonical.1
  let second := SEAKernelGcdWork.compute (!csharp) p low inputs.cubic canonical.2
  have preparation := SEAKernelValidationInputs.complete_cost csharp p parameterBits coefficientBits
    (Fact.out : Nat.Prime p).pos a b ha hb (kernel low) bounded
  have derivativeLength := SEAKernelValidationInputs.derivative_width csharp p a b (kernel low)
  have cubicLength := SEAKernelValidationInputs.cubic_width csharp p a b (kernel low)
  have firstCost := SEAKernelGcdBudgets.complete_uniform_cost (!csharp) p coefficientBits ((kernel low).length-1)
    low inputs.derivative canonical.1 bounded derivativeLength
  have secondCost := SEAKernelGcdBudgets.complete_uniform_cost (!csharp) p coefficientBits 4
    low inputs.cubic canonical.2 bounded (Nat.le_of_eq cubicLength)
  have firstWidth := SEAKernelGcdWork.result_width (!csharp) p low inputs.derivative canonical.1
  have secondWidth := SEAKernelGcdWork.result_width (!csharp) p low inputs.cubic canonical.2
  change inputs.derivative.length ≤ (kernel low).length-1 at derivativeLength
  change inputs.cubic.length=4 at cubicLength
  change first.work ≤ _ at firstCost
  change second.work ≤ _ at secondCost
  change first.values.length ≤ max (kernel low).length inputs.derivative.length at firstWidth
  change second.values.length ≤ max (kernel low).length inputs.cubic.length at secondWidth
  have firstCompare := length_comparison_cost (kernel low).length first.values (by omega)
  have secondCompare := length_comparison_cost (kernel low).length second.values (by omega)
  change inputs.work ≤ _ at preparation
  dsimp only [compute]
  split_ifs
  · change inputs.work+first.work+charge first.values.length 1+second.work+charge second.values.length 1+8 ≤ _
    unfold budget
    omega
  · change inputs.work+first.work+charge first.values.length 1+4 ≤ _
    unfold budget
    omega

theorem accepted_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) :
    (compute csharp p a b low).accepted=true ↔
      (sourceMonicGcd p (kernel low) (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative).length=1 ∧
      (sourceMonicGcd p (kernel low) (SEAKernelValidationInputs.compute csharp p a b (kernel low)).cubic).length=1 := by
  dsimp only [compute]
  simp only [SEAKernelGcdWork.result_exact]
  split_ifs with passed
  · simp only [decide_eq_true_eq]
    exact ⟨fun last => ⟨passed,last⟩,fun both => both.2⟩
  · simp only [false_iff]
    exact fun both => passed both.1

theorem gcd_count (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) :
    (compute csharp p a b low).gcds=1 ∨ (compute csharp p a b low).gcds=2 := by
  dsimp only [compute]
  split_ifs <;> simp

theorem accepted_uses_both (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (accepted : (compute csharp p a b low).accepted=true) : (compute csharp p a b low).gcds=2 := by
  dsimp only [compute] at accepted ⊢
  split_ifs at accepted ⊢
  rfl

end Cryptopals.SEAKernelGcdScreens

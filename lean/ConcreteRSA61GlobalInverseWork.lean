import ConcreteRSA61TopPowerWork
import ConcreteDuplicateRSA61Inputs
import EuclidInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! Two original-RSA private-inverse calls and two replacement-key private-
inverse calls in the two pinned Challenge 61 solves. ECDSA, BSGS and CRT
inverse calls are charged in their own source components. -/
namespace Cryptopals.ConcreteRSA61GlobalInverseWork

open ConcreteRSA61TopPowerWork
open EuclidInverseWork

def replacementPeriod : Nat :=
  (ConcreteDuplicateRSA61Inputs.p - 1).lcm
    (ConcreteDuplicateRSA61Inputs.q - 1)

theorem global_inverse_inputs :
    0 < originalPhi ∧ 3 ≤ originalPhi ∧ originalPhi < 2 ^ 256 ∧
    0 < replacementPeriod ∧
    ConcreteDuplicateRSA61Inputs.exponent ≤ replacementPeriod ∧
    replacementPeriod < 2 ^ 256 := by
  decide +kernel

theorem original_inverse_cost_le :
    wrapperCost 3 originalPhi ≤ 810830637 := by
  have admitted := global_inverse_inputs
  have price := wrapper_cost_bound 3 originalPhi 256
    admitted.1 admitted.2.1 admitted.2.2.1
  have numeric : inverseBudget 256 = 810830637 := by
    norm_num [inverseBudget, budget, roundBudget]
  exact price.trans_eq numeric

theorem replacement_inverse_cost_le :
    wrapperCost ConcreteDuplicateRSA61Inputs.exponent replacementPeriod ≤
      810830637 := by
  have admitted := global_inverse_inputs
  have price := wrapper_cost_bound
    ConcreteDuplicateRSA61Inputs.exponent replacementPeriod 256
    admitted.2.2.2.1 admitted.2.2.2.2.1 admitted.2.2.2.2.2
  have numeric : inverseBudget 256 = 810830637 := by
    norm_num [inverseBudget, budget, roundBudget]
  exact price.trans_eq numeric

theorem both_solve_global_inverse_cost_le :
    2 * wrapperCost 3 originalPhi +
      2 * wrapperCost ConcreteDuplicateRSA61Inputs.exponent replacementPeriod ≤
      3243322548 := by
  have original := original_inverse_cost_le
  have replacement := replacement_inverse_cost_le
  omega

end Cryptopals.ConcreteRSA61GlobalInverseWork

import LllPolynomialWork62

set_option autoImplicit false

/-! Explicit degree-eleven polynomial. Coefficients are generated using
integer polynomial arithmetic; ring checks the identity in Lean. -/
namespace Cryptopals.LllExpandedWorkPolynomial62

open LllPolynomialWork62 LllReductionState62

def coefficientSum : Nat := 847515827363384485

theorem expanded_polynomial (size : Nat) : polynomialBound size =
      140737488355328000 * size ^ 11 +
      281474976710656000 * size ^ 10 +
      422687847078690816 * size ^ 9 +
      1051546775191552 * size ^ 8 +
      1560481623965696 * size ^ 7 +
      1421272416256 * size ^ 6 +
      2063580358656 * size ^ 5 +
      831542272 * size ^ 4 +
      1133191854 * size ^ 3 +
      1817588 * size ^ 2 +
      205990 * size ^ 1 +
      19805 * size ^ 0 := by
  unfold polynomialBound capacity LllFreshCheckerWork62.budget
    LllInitializationCharges62.budget LllInitializationFoldWork62.budget LllInitializationFoldWork62.pushBudget
    LllProjectionWork62.stepBudget LllDotWork62.stepBudget LllProjectionWork62.residualBudget
    LllInitializationCharges62.rowBudget LllInitializationCharges62.setupSlots LllInitializationCharges62.administrativeUnit
    LllConstructionCharges62.bookkeepingUnit LllConstructionCharges62.constructorBudget LllConstructionCharges62.guardBudget
    LllOuterWork62.iterationBudget LllDescendingWork62.singleBudget LllUniformWorkUnits62.unit
    LllFreshCheckerWork62.scanSlots LllScalarWork62.scalarBudget LllScalarWork62.operationBudget
    LllInitializationCharges62.administrativeUnit LllConstructionCharges62.bookkeepingUnit
  ring

theorem degree_eleven_upper_bound (size : Nat) (positive : 1 ≤ size) :
    polynomialBound size ≤ coefficientSum * size ^ 11 := by
  have power0 : size ^ 0 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power1 : size ^ 1 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power2 : size ^ 2 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power3 : size ^ 3 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power4 : size ^ 4 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power5 : size ^ 5 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power6 : size ^ 6 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power7 : size ^ 7 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power8 : size ^ 8 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power9 : size ^ 9 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  have power10 : size ^ 10 ≤ size ^ 11 := pow_le_pow_right₀ positive (by omega)
  rw [expanded_polynomial]
  unfold coefficientSum
  omega

theorem source_program_degree_eleven {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost basis independent height ≤ coefficientSum * inputSize m n height ^ 11 := by
  exact le_trans (polynomial_cost_bound basis independent height entries)
    (degree_eleven_upper_bound _ (by unfold inputSize; omega))

end Cryptopals.LllExpandedWorkPolynomial62

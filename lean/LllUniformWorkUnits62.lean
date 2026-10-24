import LllInitializationCharges62

set_option autoImplicit false

/-! One polynomial work allowance dominates the separately proved
scalar, constructor, rounding and integer-row charges at every source
frontier. Its argument covers all derived scalar expression nodes. -/
namespace Cryptopals.LllUniformWorkUnits62

open LllScalarWork62 LllConstructionCharges62 LllProjectionWork62

def unit (bits : Nat) : Nat := scalarBudget (20 * bits + 7)

theorem scalar_le_unit (bits exponent : Nat) (order : exponent ≤ 20 * bits + 7) : scalarBudget exponent ≤ unit bits :=
  scalar_budget_mono exponent _ order

theorem constructor_le_unit (bits : Nat) : constructorBudget bits ≤ unit bits := by
  have first : constructorBudget bits ≤ operationBudget bits := by
    exact Nat.pow_le_pow_left (by omega) 3
  have second := operation_budget_mono bits (20 * bits + 7) (by omega)
  unfold unit scalarBudget
  omega

theorem integer_row_le_unit (bits : Nat) : integerRowBudget bits ≤ unit bits := by
  have identity : unit bits = integerRowBudget bits +
      (256000 * bits ^ 3 + 441568 * bits ^ 2 + 253872 * bits + 48649) := by
    unfold integerRowBudget unit scalarBudget operationBudget
    ring
  rw [identity]
  omega

theorem integer_charge_le_unit (bits : Nat) : (2 * bits + 3) ^ 2 ≤ unit bits := by
  have smaller : (2 * bits + 3) ^ 2 ≤ integerRowBudget bits := by
    have identity : integerRowBudget bits = (2 * bits + 3) ^ 2 + (28 * bits ^ 2 + 36 * bits + 10) := by
      unfold integerRowBudget
      ring
    rw [identity]
    omega
  exact le_trans smaller (integer_row_le_unit bits)

theorem rounding_le_unit (bits : Nat) : scalarBudget (2 * bits + 1) ≤ unit bits :=
  scalar_le_unit bits _ (by omega)

theorem size_cell_le_unit (bits : Nat) : 2 * scalarBudget (2 * (3 * bits + 1) + 1) ≤ 2 * unit bits :=
  Nat.mul_le_mul_left 2 (scalar_le_unit bits _ (by omega))

theorem lovasz_le_unit (bits : Nat) : 4 * scalarBudget (2 * (4 * bits + 1) + 1) ≤ 4 * unit bits :=
  Nat.mul_le_mul_left 4 (scalar_le_unit bits _ (by omega))

theorem unit_positive (bits : Nat) : 1 ≤ unit bits := by
  have positive : 0 < unit bits := by unfold unit scalarBudget operationBudget; positivity
  omega

end Cryptopals.LllUniformWorkUnits62

import AffineFormulaFootprint

set_option autoImplicit false

/-! A conservative arithmetic cost projection for the explicit affine
formulas: both slope branches are counted, so any selected branch is
covered. Operands are the actual unreduced source expressions. Manual
Euclid and normalized denominator/output handling are charged separately.
This is elementary bit work, not native wall time or compiler verification. -/
namespace Cryptopals.AffineArithmeticWork

open Cryptopals.AffineFormulaFootprint
open Cryptopals.EuclidInverseWork

def operations (p : Nat) (a : Int) (v : Coordinates) : List (Int × Int) :=
  [(3, v.x₁), (3 * v.x₁, v.x₁), (3 * v.x₁ * v.x₁, a), (2, v.y₁),
    (v.y₂, v.y₁), (v.x₂, v.x₁), (2 * v.y₁, p), ((v.x₂ : Int) - v.x₁, p),
    (3 * v.x₁ * v.x₁ + a, v.inverse), ((v.y₂ : Int) - v.y₁, v.inverse),
    ((3 * v.x₁ * v.x₁ + a) * v.inverse, p), (((v.y₂ : Int) - v.y₁) * v.inverse, p),
    (v.y₁, v.y₂), ((v.y₁ : Int) + v.y₂, p), (v.slope, v.slope), ((v.slope : Int) * v.slope, v.x₁),
    ((v.slope : Int) * v.slope - v.x₁, v.x₂), ((v.slope : Int) * v.slope - v.x₁ - v.x₂, p),
    (v.x₁, v.x₃), (v.slope, (v.x₁ : Int) - v.x₃),
    ((v.slope : Int) * ((v.x₁ : Int) - v.x₃), v.y₁),
    ((v.slope : Int) * ((v.x₁ : Int) - v.x₃) - v.y₁, p)]

def charge (left right : Int) : Nat := (left.natAbs.size + right.natAbs.size + 1) ^ 2

def formulaCost (p : Nat) (a : Int) (v : Coordinates) : Nat :=
  ((operations p a v).map (fun operands => charge operands.1 operands.2)).sum

theorem operation_count (p : Nat) (a : Int) (v : Coordinates) : (operations p a v).length = 22 := rfl

theorem operation_inputs (p : Nat) (a : Int) (v : Coordinates) :
    ∀ operands ∈ operations p a v, operands.1 ∈ footprint p a v ∧ operands.2 ∈ footprint p a v := by
  simp [operations, footprint]

theorem charge_bound (left right : Int) (bits : Nat)
    (hl : left.natAbs.size ≤ 3 * bits + 4) (hr : right.natAbs.size ≤ 3 * bits + 4) :
    charge left right ≤ (6 * bits + 9) ^ 2 := by
  unfold charge
  exact Nat.pow_le_pow_left (by omega) 2

theorem sum_charge_bound (pairs : List (Int × Int)) (limit : Nat)
    (bounded : ∀ operands ∈ pairs, charge operands.1 operands.2 ≤ limit) :
    (pairs.map (fun operands => charge operands.1 operands.2)).sum ≤ pairs.length * limit := by
  induction pairs with
  | nil => simp
  | cons operands remaining ih =>
      have current := bounded operands (by simp)
      have later := ih (by intro item member; exact bounded item (by simp [member]))
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
      omega

theorem formula_cost_bound (p bits : Nat) (a : Int) (v : Coordinates)
    (bounded : Bounded p v) (ha : |a| ≤ p) (within : p < 2 ^ bits) :
    formulaCost p a v ≤ 22 * (6 * bits + 9) ^ 2 := by
  have each : ∀ operands ∈ operations p a v, charge operands.1 operands.2 ≤ (6 * bits + 9) ^ 2 := by
    intro operands member
    obtain ⟨left, right⟩ := operation_inputs p a v operands member
    exact charge_bound _ _ bits (footprint_binary_size p bits a v bounded ha within _ left)
      (footprint_binary_size p bits a v bounded ha within _ right)
  have total := sum_charge_bound (operations p a v) ((6 * bits + 9) ^ 2) each
  simpa only [formulaCost, operation_count] using total

def additionCost (p : Nat) (a : Int) (v : Coordinates) (denominator : Nat) : Nat :=
  formulaCost p a v + wrapperCost denominator p + 8 * (p.size + 1) + 20

def additionBudget (bits : Nat) : Nat := inverseBudget bits + 22 * (6 * bits + 9) ^ 2 + 8 * (bits + 1) + 20

theorem addition_cost_bound (p bits : Nat) (a : Int) (v : Coordinates) (denominator : Nat)
    (positive : 0 < p) (bounded : Bounded p v) (ha : |a| ≤ p) (within : p < 2 ^ bits) (hd : denominator ≤ p) :
    additionCost p a v denominator ≤ additionBudget bits := by
  have formula := formula_cost_bound p bits a v bounded ha within
  have inverse := wrapper_cost_bound denominator p bits positive hd within
  have pSize := Nat.size_le.2 within
  unfold additionCost additionBudget
  omega

theorem addition_budget_polynomial (bits : Nat) :
    additionBudget bits = 48 * bits ^ 3 + 876 * bits ^ 2 + 2459 * bits + 1855 := by
  unfold additionBudget inverseBudget budget roundBudget
  ring

end Cryptopals.AffineArithmeticWork

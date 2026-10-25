import AffineArithmeticWork

set_option autoImplicit false

/-! Apply the explicit bit-work projection to actual represented curve
points. Slope/inverse/output coordinates are computed from the same
manual inverse program and formulas as the proved arithmetic route. -/
namespace Cryptopals.AffinePointWork

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineArithmeticWork
open Cryptopals.AffineFormulaFootprint

variable (p : Nat) [Fact (Nat.Prime p)]

def administration : Nat := 8 * (p.size + 1) + 20

def addition (a : Int) (b : ZMod p) : (curve (a : ZMod p) b).Point → (curve (a : ZMod p) b).Point → Nat
  | .zero, _ => administration p
  | _, .zero => administration p
  | .some x₁ y₁ _, .some x₂ y₂ _ =>
      if x₁ = x₂ ∧ y₁ + y₂ = 0 then
        administration p + charge (y₁.val : Int) (y₂.val : Int) +
          charge ((y₁.val : Int) + y₂.val) (p : Int) else
        let doubled := (x₁, y₁) = (x₂, y₂)
        let denominator := if doubled then 2 * y₁ else x₂ - x₁
        let factor := (Cryptopals.AffineManualInverse.inverse p denominator).getD 0
        let numerator := if doubled then 3 * x₁ * x₁ + (a : ZMod p) else y₂ - y₁
        let m := numerator * factor
        let x₃ := m * m - x₁ - x₂
        additionCost p a ⟨x₁.val, y₁.val, x₂.val, y₂.val, factor.val, m.val, x₃.val⟩ denominator.val

omit [Fact (Nat.Prime p)] in
theorem administration_bound (bits : Nat) (within : p < 2 ^ bits) : administration p ≤ additionBudget bits := by
  have size := Nat.size_le.2 within
  unfold administration additionBudget
  omega

theorem vertical_guard_bound (bits : Nat) (within : p < 2 ^ bits) (left right : ZMod p) :
    administration p + charge (left.val : Int) (right.val : Int) +
      charge ((left.val : Int) + right.val) (p : Int) ≤ additionBudget bits := by
  have leftBound := ZMod.val_lt left
  have rightBound := ZMod.val_lt right
  have sumBound : left.val + right.val < 2 ^ (bits + 1) := by rw [pow_succ]; omega
  have sumSize := Nat.size_le.2 sumBound
  have pSize := Nat.size_le.2 within
  have leftSize := Nat.size_le.2 (leftBound.trans within)
  have rightSize := Nat.size_le.2 (rightBound.trans within)
  have sumCharged : charge (left.val : Int) (right.val : Int) ≤ (6 * bits + 9) ^ 2 := by
    unfold charge
    simp only [Int.natAbs_natCast]
    exact Nat.pow_le_pow_left (by omega) 2
  have charged : charge ((left.val : Int) + right.val) (p : Int) ≤ (6 * bits + 9) ^ 2 := by
    unfold charge
    rw [← Nat.cast_add, Int.natAbs_natCast, Int.natAbs_natCast]
    exact Nat.pow_le_pow_left (by omega) 2
  unfold administration additionBudget
  omega

theorem addition_bound (a : Int) (b : ZMod p) (bits : Nat) (within : p < 2 ^ bits) (ha : |a| ≤ p)
    (left right : (curve (a : ZMod p) b).Point) : addition p a b left right ≤ additionBudget bits := by
  cases left with
  | zero => exact administration_bound p bits within
  | some x₁ y₁ onLeft =>
      cases right with
      | zero => exact administration_bound p bits within
      | some x₂ y₂ onRight =>
          dsimp only [addition]
          split
          · exact vertical_guard_bound p bits within y₁ y₂
          · apply addition_cost_bound p bits a _ _ (Fact.out : Nat.Prime p).pos
            · exact ⟨(ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le,
                (ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le, (ZMod.val_lt _).le⟩
            · exact ha
            · exact within
            · exact (ZMod.val_lt _).le

def negation (a b : ZMod p) : (curve a b).Point → Nat
  | .zero => 1
  | .some _ y _ => y.val.size + 1 + charge (-(y.val : Int)) (p : Int) + 2

def negationBudget (bits : Nat) : Nat := (2 * bits + 1) ^ 2 + bits + 3

theorem negation_bound (a b : ZMod p) (bits : Nat) (within : p < 2 ^ bits) (point : (curve a b).Point) :
    negation p a b point ≤ negationBudget bits := by
  cases point with
  | zero =>
      change 1 ≤ negationBudget bits
      unfold negationBudget
      omega
  | some x y onCurve =>
      have ySize := Nat.size_le.2 ((ZMod.val_lt y).trans within)
      have pSize := Nat.size_le.2 within
      have chargeBound : charge (-(y.val : Int)) (p : Int) ≤ (2 * bits + 1) ^ 2 := by
        unfold charge
        simp only [Int.natAbs_neg, Int.natAbs_natCast]
        exact Nat.pow_le_pow_left (by omega) 2
      change y.val.size + 1 + charge (-(y.val : Int)) (p : Int) + 2 ≤ negationBudget bits
      unfold negationBudget
      omega

end Cryptopals.AffinePointWork

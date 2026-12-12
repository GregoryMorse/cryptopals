module

public import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
public import Mathlib.FieldTheory.Finite.Basic
public import Mathlib.GroupTheory.OrderOfElement
import CurveCardinalityHasseBound
import Mathlib.Tactic.Linarith

public section

set_option autoImplicit false
set_option Elab.async false

/-! A point-order certificate for a curve count. Only the two multiples
adjacent to the proposed answer have to miss the Hasse interval. This can
use a much smaller subgroup than a full generator. -/
namespace Cryptopals.CurveOrderIsolation

/-- Two distinct multiples of a common step differ by at least that step. -/
theorem separated {step a b : Nat} (ha : step ∣ a) (hb : step ∣ b) (lt : a < b) :
    a + step ≤ b := by
  have := Nat.le_of_dvd (Nat.sub_pos_of_lt lt) (Nat.dvd_sub hb ha)
  omega

/-- The order bounds can be certified with integer inequalities only. -/
theorem isolated {p value proposed step radius : Nat}
    (square : ((value : Int) - ((p : Int) + 1)) ^ 2 ≤ 4 * (p : Int))
    (rounding : 4 * p < (radius + 1) ^ 2)
    (divides : step ∣ value) (candidate : step ∣ proposed)
    (left : proposed + radius < p + 1 + step)
    (right : p + 1 + radius < proposed + step) :
    value = proposed := by
  have bound : 4 * (p : Int) < ((radius : Int) + 1) ^ 2 := by exact_mod_cast rounding
  have low : p + 1 ≤ value + radius := by
    by_contra! h
    have nonneg : 0 ≤ (p : Int) + 1 - value - (radius + 1) := by omega
    nlinarith
  have high : value ≤ p + 1 + radius := by
    by_contra! h
    have nonneg : 0 ≤ (value : Int) - (p + 1) - (radius + 1) := by omega
    nlinarith
  rcases lt_trichotomy value proposed with h | h | h
  · have := separated divides candidate h
    omega
  · exact h
  · have := separated candidate divides h
    omega

/-- An exact point period and two separation tests determine the cardinality.
The actual count is bounded by Hasse and is a multiple by Lagrange. -/
theorem of_period {p : Nat} [Fact p.Prime] {W : WeierstrassCurve.Affine (ZMod p)}
    [W.IsElliptic] [Finite W.Point] (P : W.Point) (step proposed radius : Nat)
    (pos : 0 < step) (period : step • P = 0)
    (primitive : ∀ q : Nat, q.Prime → q ∣ step → (step / q) • P ≠ 0)
    (rounding : 4 * p < (radius + 1) ^ 2)
    (candidate : step ∣ proposed)
    (left : proposed + radius < p + 1 + step)
    (right : p + 1 + radius < proposed + step) :
    Nat.card W.Point = proposed := by
  have actual : step ∣ Nat.card W.Point := by
    have order := addOrderOf_eq_of_nsmul_and_div_prime_nsmul pos period primitive
    exact order ▸ addOrderOf_dvd_natCard P
  apply isolated _ rounding actual candidate left right
  have h := CurveCardinalityHasseBound.hasse (W : WeierstrassCurve (ZMod p))
  simpa only [Nat.card_eq_fintype_card, ZMod.card] using h

end Cryptopals.CurveOrderIsolation

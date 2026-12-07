import ConcreteChallenge60OrderElementary
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option linter.style.haveILetI false

/-! A point-order screen for the challenge-66 curve. The already certified
curve cardinality is `8*r`, where `r` is the published prime base order.
Projecting a candidate by eight and rejecting zero therefore leaves a
point of exact order `r`. This is a mathematical route to avoiding
low-order point collisions; the current host candidate loop has not yet
adopted the projection. -/
namespace Cryptopals.Fault66CofactorProjection

open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point
private abbrev r : Nat := challenge60Order

theorem curve_card_eight_times_prime :
    Nat.card Point = 8 * r := by
  rw [Cryptopals.ConcreteChallenge60OrderElementary.base_order_unconditional]
  decide

theorem wrong_branch_coefficients_fit_prime_order : 2 ^ 124 < r := by
  decide

theorem projected_period (point : Point) :
    r • (8 • point) = 0 := by
  have hcard : (Nat.card Point) • point = 0 := card_nsmul_eq_zero'
  calc
    r • (8 • point) = (8 * r) • point := by rw [← mul_nsmul]
    _ = (Nat.card Point) • point := by
      have count : 8 * r = Nat.card Point := by
        rw [curve_card_eight_times_prime]
      rw [count]
    _ = 0 := hcard

theorem nonzero_projection_has_prime_order (point : Point)
    (nonzero : 8 • point ≠ 0) :
    addOrderOf (8 • point) = r := by
  letI : Fact r.Prime :=
    ⟨by simpa [r, challenge60Order] using
      PrattOrder.prime_29246302889428143187362802287225875743⟩
  exact addOrderOf_eq_prime (projected_period point) nonzero

theorem projected_coefficients_distinct (point : Point)
    (nonzero : 8 • point ≠ 0)
    (first second : Nat) (hf : first < r) (hs : second < r)
    (same : first • (8 • point) = second • (8 • point)) :
    first = second := by
  have congruent := (nsmul_eq_nsmul_iff_modEq).mp same
  rw [nonzero_projection_has_prime_order point nonzero] at congruent
  simpa only [Nat.ModEq, Nat.mod_eq_of_lt hf,
    Nat.mod_eq_of_lt hs] using congruent

theorem projected_small_coefficients_distinct (point : Point)
    (nonzero : 8 • point ≠ 0)
    (first second : Nat) (hf : first < 2 ^ 124)
    (hs : second < 2 ^ 124)
    (same : first • (8 • point) = second • (8 • point)) :
    first = second := by
  exact projected_coefficients_distinct point nonzero first second
    (hf.trans wrong_branch_coefficients_fit_prime_order)
    (hs.trans wrong_branch_coefficients_fit_prime_order) same

end Cryptopals.Fault66CofactorProjection

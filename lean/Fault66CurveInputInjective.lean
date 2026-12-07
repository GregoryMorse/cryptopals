import Fault66AdaptiveFreshnessMath
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A nonzero curve coefficient makes the corresponding fault-input pair
injective in a uniformly sampled nonzero scalar of the certified prime-order
base point. This supplies the curve-specific premise of the finite collision
count; the source has not yet adopted random scalar candidate selection. -/
namespace Cryptopals.Fault66CurveInputInjective

open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point
private abbrev order : Nat := challenge60Order

def scalarPoint (key : Fin (order - 1)) : Point :=
  (key.val + 1) • challenge60BasePoint

private theorem scalar_below_order (key : Fin (order - 1)) :
    key.val + 1 < order := by
  have size := key.isLt
  have positive : 0 < order := by decide
  omega

theorem pair_input_injective (left right : Nat)
    (leftPositive : 0 < left) (leftBelow : left < order) :
    Function.Injective
      (fun key : Fin (order - 1) =>
        (left • scalarPoint key, right • scalarPoint key)) := by
  intro first second same
  have firstComponent :
      left • scalarPoint first = left • scalarPoint second :=
    congrArg Prod.fst same
  have scaled :
      ((first.val + 1) * left) • challenge60BasePoint =
        ((second.val + 1) * left) • challenge60BasePoint := by
    simpa [scalarPoint, mul_nsmul] using firstComponent
  have congruent := (nsmul_eq_nsmul_iff_modEq).mp scaled
  rw [challenge60_base_exact_order] at congruent
  have prime : order.Prime := by
    simpa [order, challenge60Order] using
      PrattOrder.prime_29246302889428143187362802287225875743
  have coprime : Nat.gcd order left = 1 :=
    Nat.coprime_of_lt_prime (by omega) leftBelow prime
  have unscaled := Nat.ModEq.cancel_right_of_coprime coprime congruent
  have values : first.val + 1 = second.val + 1 := by
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt (scalar_below_order first),
      Nat.mod_eq_of_lt (scalar_below_order second)] using unscaled
  exact Fin.ext (by omega)

end Cryptopals.Fault66CurveInputInjective

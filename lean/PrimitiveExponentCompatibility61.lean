import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Data.Nat.GCD.Basic

set_option autoImplicit false
set_option Elab.async false

/-! Primitive local outputs force the recovered exponents to be coprime
to their periods. In particular, even periods give odd exponents, the
compatibility condition needed at a gcd-two cross-prime CRT join. -/
namespace Cryptopals.PrimitiveExponentCompatibility61

theorem exponent_coprime {G : Type*} [Group G] [Finite G]
    (base target : G) (period exponent : Nat)
    (positive : 0 < period)
    (baseOrder : orderOf base = period)
    (targetOrder : orderOf target = period)
    (targetPower : target = base ^ exponent) :
    period.Coprime exponent := by
  have powerOrder : orderOf (base ^ exponent) = period := by
    rw [← targetPower]
    exact targetOrder
  rw [orderOf_pow, baseOrder] at powerOrder
  have gcdOne : Nat.gcd period exponent = 1 :=
    (Nat.div_eq_self.mp powerOrder).resolve_left (Nat.ne_of_gt positive)
  exact gcdOne

theorem exponent_odd {G : Type*} [Group G] [Finite G]
    (base target : G) (period exponent : Nat)
    (positive : 0 < period) (evenPeriod : 2 ∣ period)
    (baseOrder : orderOf base = period)
    (targetOrder : orderOf target = period)
    (targetPower : target = base ^ exponent) :
    exponent % 2 = 1 := by
  have coprime := exponent_coprime base target period exponent
    positive baseOrder targetOrder targetPower
  have notEven : exponent % 2 ≠ 0 := by
    intro even
    have divides : 2 ∣ exponent := Nat.dvd_of_mod_eq_zero even
    have both : 2 ∣ Nat.gcd period exponent := Nat.dvd_gcd evenPeriod divides
    rw [coprime] at both
    exact (by decide : ¬ (2 : Nat) ∣ 1) both
  rcases Nat.mod_two_eq_zero_or_one exponent with zero | one
  · exact False.elim (notEven zero)
  · exact one

end Cryptopals.PrimitiveExponentCompatibility61

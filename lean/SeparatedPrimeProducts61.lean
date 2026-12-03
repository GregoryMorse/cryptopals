import Mathlib.Data.Nat.GCD.BigOperators
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false
set_option Elab.async false

/-! Prime-factor products from disjoint numerical bands are coprime.
Their doubled predecessors therefore have gcd exactly two. -/
namespace Cryptopals.SeparatedPrimeProducts61

theorem coprime_products (left right : List Nat)
    (leftPrime : ∀ a ∈ left, a.Prime)
    (rightPrime : ∀ b ∈ right, b.Prime)
    (separated : ∀ a ∈ left, ∀ b ∈ right, a ≠ b) :
    left.prod.Coprime right.prod := by
  apply Nat.coprime_list_prod_left_iff.mpr
  intro a inLeft
  apply Nat.coprime_list_prod_right_iff.mpr
  intro b inRight
  apply ((leftPrime a inLeft).coprime_iff_not_dvd).mpr
  intro divides
  have oneOrEqual := (Nat.dvd_prime (rightPrime b inRight)).mp divides
  exact oneOrEqual.elim (leftPrime a inLeft).ne_one
    (separated a inLeft b inRight)

theorem doubled_products_gcd_two (left right : List Nat)
    (leftPrime : ∀ a ∈ left, a.Prime)
    (rightPrime : ∀ b ∈ right, b.Prime)
    (separated : ∀ a ∈ left, ∀ b ∈ right, a ≠ b) :
    Nat.gcd (2 * left.prod) (2 * right.prod) = 2 := by
  rw [Nat.gcd_mul_left]
  rw [(coprime_products left right leftPrime rightPrime separated).gcd_eq_one]

end Cryptopals.SeparatedPrimeProducts61

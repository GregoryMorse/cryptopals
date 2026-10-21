import Mathlib.Tactic

/-! The host Schoof implementation computes odd Frobenius powers of the
coordinate `y` from the curve equation `y² = f(x)`. These identities are
pure ring algebra; no probability or unproved division-polynomial fact is
needed for this optimization. -/

namespace Cryptopals.SchoofFrobeniusHalfPower

theorem odd_power_from_square {R : Type*} [CommMonoid R]
    (y f : R) (k : ℕ) (square : y * y = f) :
    y ^ (2 * k + 1) = y * f ^ k := by
  calc
    y ^ (2 * k + 1) = y ^ (1 + 2 * k) := by congr 1; omega
    _ = y * (y * y) ^ k := by rw [pow_add, pow_mul, pow_one, pow_two]
    _ = y * f ^ k := by rw [square]

theorem frobenius_y_from_square {R : Type*} [CommMonoid R]
    (y f : R) (p : ℕ) (odd : p % 2 = 1) (square : y * y = f) :
    y ^ p = y * f ^ ((p - 1) / 2) := by
  have exponent : p = 2 * ((p - 1) / 2) + 1 := by omega
  conv_lhs => rw [exponent]
  exact odd_power_from_square y f ((p - 1) / 2) square

theorem frobenius_y_twice_from_square {R : Type*} [CommMonoid R]
    (y f : R) (p : ℕ) (odd : p % 2 = 1) (square : y * y = f) :
    y ^ (p * p) = y * f ^ ((p * p - 1) / 2) := by
  have squareOdd : (p * p) % 2 = 1 := by
    simp [Nat.mul_mod, odd]
  exact frobenius_y_from_square y f (p * p) squareOdd square

/-- Reuse the first half-exponent factor when computing Frobenius squared.
    This saves one full 256-bit modular power in the 128-bit host case. -/
theorem frobenius_square_reuses_half_factor {R : Type*} [CommMonoid R]
    (y f : R) (p : ℕ) (odd : p % 2 = 1) (square : y * y = f) :
    y ^ (p * p) =
      y * (f ^ ((p - 1) / 2) * (f ^ ((p - 1) / 2)) ^ p) := by
  have exponent : p = 2 * ((p - 1) / 2) + 1 := by omega
  have factorExponent :
      (p * p - 1) / 2 = (p - 1) / 2 + ((p - 1) / 2) * p := by
    let k := (p - 1) / 2
    have exponent' : p = 2 * k + 1 := exponent
    have product : p * p = 2 * (k + k * p) + 1 := by
      calc
        p * p = (2 * k + 1) * (2 * k + 1) := by rw [← exponent']
        _ = 2 * (k + k * (2 * k + 1)) + 1 := by ring
        _ = 2 * (k + k * p) + 1 := by rw [exponent']
    change (p * p - 1) / 2 = k + k * p
    omega
  rw [frobenius_y_twice_from_square y f p odd square,
      factorExponent, pow_add, pow_mul]

end Cryptopals.SchoofFrobeniusHalfPower

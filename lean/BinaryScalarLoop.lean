import AffineManualAddition
import Mathlib.Data.Nat.Size

set_option autoImplicit false

/-! The actual right-to-left double-and-add loop, with an arbitrary
represented additive group. The final doubling is included. Termination
is by the remaining scalar itself, without a supplied loop budget. -/
namespace Cryptopals.BinaryScalarLoop

def loop {R : Type*} (add : R → R → Except Unit R) (scalar : Nat) (accumulator addend : R) : Except Unit R :=
  if zero : scalar = 0 then .ok accumulator else do
    let updated ← if scalar % 2 = 1 then add accumulator addend else .ok accumulator
    let doubled ← add addend addend
    loop add (scalar / 2) updated doubled
termination_by scalar
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem loop_exact {G R : Type*} [AddCommGroup G]
    (encode : G → R) (add : R → R → Except Unit R)
    (law : ∀ left right, add (encode left) (encode right) = .ok (encode (left + right)))
    (scalar : Nat) (accumulator addend : G) :
    loop add scalar (encode accumulator) (encode addend) = .ok (encode (accumulator + scalar • addend)) := by
  induction scalar using Nat.strong_induction_on generalizing accumulator addend with
  | h scalar ih =>
      rw [loop]
      split
      next zero => simp only [zero, zero_nsmul, add_zero]
      next nonzero =>
        have smaller : scalar / 2 < scalar := Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide)
        by_cases odd : scalar % 2 = 1
        · simp only [ite_eq_left odd, law]
          change loop add (scalar / 2) (encode (accumulator + addend)) (encode (addend + addend)) = _
          rw [ih (scalar / 2) smaller (accumulator + addend) (addend + addend)]
          have scalarSplit : scalar = scalar / 2 + scalar / 2 + 1 := by omega
          congr 2
          calc
            (accumulator + addend) + (scalar / 2) • (addend + addend) =
                accumulator + (scalar / 2 + scalar / 2 + 1) • addend := by
                  rw [nsmul_add, add_nsmul, add_nsmul, one_nsmul]
                  abel
            _ = accumulator + scalar • addend := by rw [← scalarSplit]
        · simp only [ite_eq_right odd, law]
          change loop add (scalar / 2) (encode accumulator) (encode (addend + addend)) = _
          rw [ih (scalar / 2) smaller accumulator (addend + addend)]
          have scalarSplit : scalar = scalar / 2 + scalar / 2 := by omega
          congr 2
          rw [nsmul_add, ← add_nsmul, ← scalarSplit]

theorem bit_test (scalar : Nat) : scalar &&& 1 = scalar % 2 := by
  simpa only [show (2 : Nat) ^ 1 - 1 = 1 by decide] using Nat.and_two_pow_sub_one_eq_mod scalar 1

theorem shift_step (scalar : Nat) : scalar >>> 1 = scalar / 2 := by
  rw [Nat.shiftRight_eq_div_pow, pow_one]

theorem odd_iff_not_even (scalar : Nat) : scalar % 2 = 1 ↔ ¬Even scalar := by
  rw [Nat.even_iff]
  omega

def counts (scalar : Nat) : Nat × Nat :=
  if zero : scalar = 0 then (0, 0) else
    let later := counts (scalar / 2)
    (later.1 + 1, later.2 + 1 + scalar % 2)
termination_by scalar
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem counts_finite (scalar : Nat) : (counts scalar).2 ≤ 2 * (counts scalar).1 := by
  induction scalar using Nat.strong_induction_on with
  | h scalar ih =>
      rw [counts]
      split
      · decide
      next nonzero =>
        have bound := ih (scalar / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))
        have bit := Nat.mod_lt scalar (by decide : 0 < 2)
        dsimp only
        omega

theorem counts_iterations (scalar : Nat) : (counts scalar).1 = scalar.size := by
  induction scalar using Nat.binaryRec' with
  | zero => rw [counts]; rfl
  | bit digit scalar nonzero ih =>
      have notZero : Nat.bit digit scalar ≠ 0 := Nat.bit_ne_zero_iff.2 nonzero
      rw [counts, dite_eq_right notZero]
      have half : Nat.bit digit scalar / 2 = scalar := by
        cases digit <;> simp [Nat.bit]
        omega
      dsimp only
      rw [half, ih, Nat.size_bit notZero]

theorem counts_logarithmic (scalar : Nat) : (counts scalar).2 ≤ 2 * scalar.size := by
  rw [← counts_iterations]
  exact counts_finite scalar

end Cryptopals.BinaryScalarLoop

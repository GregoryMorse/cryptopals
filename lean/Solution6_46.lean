import Std

set_option autoImplicit false

namespace Cryptopals.RSAParity

theorem parity_doubling (message modulus : Int)
    (_positive : 0 < modulus) (range : 0 ≤ message ∧ message < modulus)
    (odd : modulus % 2 = 1) : ((2 * message) % modulus) % 2 = 0 ↔ 2 * message < modulus := by
  by_cases lower : 2 * message < modulus
  · rw [Int.emod_eq_of_lt (by omega) lower]
    omega
  · have wrapped : (2 * message) % modulus = 2 * message - modulus := by
      calc
        _ = ((2 * message - modulus) + modulus) % modulus := by congr 1; omega
        _ = (2 * message - modulus) % modulus := by simp
        _ = 2 * message - modulus := Int.emod_eq_of_lt (by omega) (by omega)
    rw [wrapped]
    omega

def Bounds (lower upper denominator message : Int) : Prop :=
  0 < denominator ∧ lower ≤ message * denominator ∧ message * denominator ≤ upper

theorem lower_half_preserves (lower upper denominator message : Int)
    (bounds : Bounds lower upper denominator message)
    (lowerHalf : 2 * (message * denominator) ≤ lower + upper) :
    Bounds (2 * lower) (lower + upper) (2 * denominator) message := by
  unfold Bounds at *
  grind

theorem upper_half_preserves (lower upper denominator message : Int)
    (bounds : Bounds lower upper denominator message)
    (upperHalf : lower + upper ≤ 2 * (message * denominator)) :
    Bounds (lower + upper) (2 * upper) (2 * denominator) message := by
  unfold Bounds at *
  grind

theorem numerator_width_preserved (lower upper : Int) :
    (lower + upper) - 2 * lower = upper - lower ∧
      2 * upper - (lower + upper) = upper - lower := by omega

theorem interval_isolates_integer (lower upper denominator left right : Int)
    (leftBounds : Bounds lower upper denominator left)
    (rightBounds : Bounds lower upper denominator right)
    (narrow : upper - lower < denominator) : left = right := by
  unfold Bounds at *
  by_cases same : left = right
  · exact same
  by_cases smaller : left < right
  · have separated := Int.mul_le_mul_of_nonneg_right (by omega : left + 1 ≤ right)
      (by omega : 0 ≤ denominator)
    rw [Int.add_mul] at separated
    omega
  · have separated := Int.mul_le_mul_of_nonneg_right (by omega : right + 1 ≤ left)
      (by omega : 0 ≤ denominator)
    rw [Int.add_mul] at separated
    omega

theorem composite_modulus_suffices :
    ((2 * (42 : Int)) % 55) % 2 = 1 ∧ ((2 * (17 : Int)) % 55) % 2 = 0 := by
  decide +kernel

theorem even_modulus_fails :
    ((2 * (4 : Int)) % 6) % 2 = 0 ∧ ¬ 2 * (4 : Int) < 6 := by decide +kernel

def run : IO Unit := IO.println "RSA parity: odd composite n=55 already suffices for interval narrowing"
end Cryptopals.RSAParity

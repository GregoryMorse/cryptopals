import LllRationalNormalization62
import LllMagnitudeBits62

set_option autoImplicit false

/-! Bounds on the literal integer operands of manual rational arithmetic,
before sign correction or gcd cancellation. Denominators may be signed
here; validity and zero-division guards are separate properties. -/
namespace Cryptopals.LllRawPairBounds62

open LllRationalPair62 LllMagnitudeBits62

def Height (pair : Pair) (bits : Nat) : Prop :=
  |pair.numerator| ≤ (2 : Int) ^ bits ∧ |pair.denominator| ≤ (2 : Int) ^ bits

def canonical (value : Rat) : Pair := ⟨value.num, value.den⟩

def directSub (first second : Pair) : Pair :=
  ⟨first.numerator * second.denominator - second.numerator * first.denominator,
   first.denominator * second.denominator⟩

theorem sum_same_binary (first second : Int) (bits : Nat)
    (firstBound : |first| ≤ (2 : Int) ^ bits) (secondBound : |second| ≤ (2 : Int) ^ bits) :
    |first + second| ≤ (2 : Int) ^ (bits + 1) := by
  have bounded := le_trans (abs_add_le first second) (add_le_add firstBound secondBound)
  rw [pow_succ]
  linarith

theorem difference_same_binary (first second : Int) (bits : Nat)
    (firstBound : |first| ≤ (2 : Int) ^ bits) (secondBound : |second| ≤ (2 : Int) ^ bits) :
    |first - second| ≤ (2 : Int) ^ (bits + 1) := by
  have bounded := le_trans (abs_sub first second) (add_le_add firstBound secondBound)
  rw [pow_succ]
  linarith

theorem height_mono (pair : Pair) (first second : Nat) (bounded : Height pair first) (order : first ≤ second) :
    Height pair second := by
  have power : (2 : Int) ^ first ≤ 2 ^ second := pow_le_pow_right₀ (by norm_num) order
  exact ⟨le_trans bounded.1 power, le_trans bounded.2 power⟩

theorem canonical_height (value : Rat) (bits : Nat)
    (numerator : |value.num| ≤ (2 : Int) ^ bits) (denominator : (value.den : Int) ≤ (2 : Int) ^ bits) :
    Height (canonical value) bits := by
  exact ⟨numerator, by simpa only [canonical, abs_of_nonneg (Int.natCast_nonneg value.den)] using denominator⟩

theorem integer_height (value : Int) (bits : Nat) (bounded : |value| ≤ (2 : Int) ^ bits) :
    Height ⟨value, 1⟩ bits := by
  exact ⟨bounded, by simpa only [abs_one] using (one_le_pow₀ (by norm_num : (1 : Int) ≤ 2) : (1 : Int) ≤ 2 ^ bits)⟩

theorem neg_height (pair : Pair) (bits : Nat) (bounded : Height pair bits) : Height (neg pair) bits := by
  simpa only [Height, neg, abs_neg] using bounded

theorem add_height (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    Height (add first second) (firstBits + secondBits + 1) := by
  have left := integer_product_binary _ _ firstBits secondBits firstBound.1 secondBound.2
  have right : |second.numerator * first.denominator| ≤ (2 : Int) ^ (firstBits + secondBits) := by
    simpa only [Nat.add_comm] using integer_product_binary _ _ secondBits firstBits secondBound.1 firstBound.2
  have denominator := integer_product_binary _ _ firstBits secondBits firstBound.2 secondBound.2
  exact ⟨sum_same_binary _ _ _ left right,
    le_trans denominator (pow_le_pow_right₀ (by norm_num) (Nat.le_succ _))⟩

theorem mul_height (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    Height (mul first second) (firstBits + secondBits) := by
  exact ⟨integer_product_binary _ _ _ _ firstBound.1 secondBound.1,
    integer_product_binary _ _ _ _ firstBound.2 secondBound.2⟩

theorem div_height (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    Height (div first second) (firstBits + secondBits) := by
  exact ⟨integer_product_binary _ _ _ _ firstBound.1 secondBound.2,
    integer_product_binary _ _ _ _ firstBound.2 secondBound.1⟩

theorem direct_sub_eq_add_neg (first second : Pair) : directSub first second = add first (neg second) := by
  cases first
  cases second
  simp only [directSub, add, neg]
  congr 1
  ring

theorem sub_height (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    Height (directSub first second) (firstBits + secondBits + 1) := by
  rw [direct_sub_eq_add_neg]
  exact add_height first (neg second) firstBits secondBits firstBound (neg_height second secondBits secondBound)

theorem comparison_cross_products (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    |first.numerator * second.denominator| ≤ (2 : Int) ^ (firstBits + secondBits) ∧
      |second.numerator * first.denominator| ≤ (2 : Int) ^ (firstBits + secondBits) := by
  constructor
  · exact integer_product_binary _ _ _ _ firstBound.1 secondBound.2
  · simpa only [Nat.add_comm] using integer_product_binary _ _ _ _ secondBound.1 firstBound.2

theorem scale_height (pair : Pair) (factor : Int) (pairBits factorBits : Nat)
    (pairBound : Height pair pairBits) (factorBound : |factor| ≤ (2 : Int) ^ factorBits) :
    Height (scale pair factor) (pairBits + factorBits) := by
  exact ⟨integer_product_binary _ _ _ _ pairBound.1 factorBound,
    integer_product_binary _ _ _ _ pairBound.2 factorBound⟩

end Cryptopals.LllRawPairBounds62

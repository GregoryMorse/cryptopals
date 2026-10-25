import P256VectorCopy
import Mathlib.Data.Nat.Bitwise

set_option autoImplicit false

/-! Exact 128-bit integer semantics of the lane operations used by the
mixed-add output selector. PSHUFD $0 replicates the low 32-bit lane;
PCMPEQL compares four individual lanes, not whole vectors. -/
namespace Cryptopals.P256SimdLane

def laneRadix : Nat := 2 ^ 32
def vectorRadix : Nat := 2 ^ 128
def mask : Nat := vectorRadix - 1

def lane (value index : Nat) : Nat := value / laneRadix ^ index % laneRadix

def shuffle0 (value : Nat) : Nat :=
  let low := value % laneRadix
  low + laneRadix * (low + laneRadix * (low + laneRadix * low))

def compare (left right : Nat) : Nat :=
  (if lane left 0 = lane right 0 then laneRadix - 1 else 0) +
  laneRadix * (if lane left 1 = lane right 1 then laneRadix - 1 else 0) +
  laneRadix ^ 2 * (if lane left 2 = lane right 2 then laneRadix - 1 else 0) +
  laneRadix ^ 3 * (if lane left 3 = lane right 3 then laneRadix - 1 else 0)

theorem lane_zero (index : Nat) : lane 0 index = 0 := by simp [lane]

theorem compare_self (value : Nat) : compare value value = mask := by norm_num [compare, mask, vectorRadix, laneRadix]

theorem low_digit (low high : Nat) (within : low < laneRadix) :
    (low + laneRadix * high) % laneRadix = low := by
  rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt within]

theorem high_digits (low high : Nat) (within : low < laneRadix) :
    (low + laneRadix * high) / laneRadix = high := by
  rw [Nat.add_mul_div_left _ _ (by decide : 0 < laneRadix), Nat.div_eq_of_lt within, Nat.zero_add]

theorem lane_succ (value index : Nat) : lane value (index + 1) = lane (value / laneRadix) index := by
  simp only [lane, pow_succ, Nat.div_div_eq_div_mul, Nat.mul_comm]

theorem shuffle_lane (value index : Nat) (within : index < 4) : lane (shuffle0 value) index = value % laneRadix := by
  have low := Nat.mod_lt value (by decide : 0 < laneRadix)
  interval_cases index
  · simp only [lane, pow_zero, Nat.div_one, shuffle0, low_digit _ _ low]
  · rw [lane_succ _ 0]
    simp only [lane, pow_zero, Nat.div_one, shuffle0, high_digits _ _ low, low_digit _ _ low]
  · rw [lane_succ _ 1, lane_succ _ 0]
    simp only [lane, pow_zero, Nat.div_one, shuffle0, high_digits _ _ low, low_digit _ _ low]
  · rw [lane_succ _ 2, lane_succ _ 1, lane_succ _ 0]
    simp only [lane, pow_zero, Nat.div_one, shuffle0, high_digits _ _ low, Nat.mod_eq_of_lt low]

theorem compare_shuffled_zero (value : Nat) :
    compare (shuffle0 value) 0 = if value % laneRadix = 0 then mask else 0 := by
  simp only [compare, shuffle_lane value 0 (by decide), shuffle_lane value 1 (by decide),
    shuffle_lane value 2 (by decide), shuffle_lane value 3 (by decide), lane_zero]
  by_cases zero : value % laneRadix = 0 <;> simp only [zero, ↓reduceIte] <;> norm_num [mask, vectorRadix, laneRadix]

theorem compare_bound (left right : Nat) : compare left right < vectorRadix := by
  have h0 : (if lane left 0 = lane right 0 then laneRadix - 1 else 0) ≤ laneRadix - 1 := by split <;> omega
  have h1 : (if lane left 1 = lane right 1 then laneRadix - 1 else 0) ≤ laneRadix - 1 := by split <;> omega
  have h2 : (if lane left 2 = lane right 2 then laneRadix - 1 else 0) ≤ laneRadix - 1 := by split <;> omega
  have h3 : (if lane left 3 = lane right 3 then laneRadix - 1 else 0) ≤ laneRadix - 1 := by split <;> omega
  unfold compare vectorRadix laneRadix at *
  omega

theorem shuffle_bound (value : Nat) : shuffle0 value < vectorRadix := by
  have low := Nat.mod_lt value (by decide : 0 < laneRadix)
  dsimp only [shuffle0, laneRadix, vectorRadix] at *
  omega

theorem and_mask (value : Nat) (within : value < vectorRadix) : value &&& mask = value :=
  Nat.and_two_pow_sub_one_of_lt_two_pow within

theorem mask_bound : mask < vectorRadix := by decide

theorem xor_bound (left right : Nat) (leftBound : left < vectorRadix) (rightBound : right < vectorRadix) :
    Nat.xor left right < vectorRadix := Nat.xor_lt_two_pow leftBound rightBound

theorem and_bound (left right : Nat) (rightBound : right < vectorRadix) :
    Nat.land left right < vectorRadix := Nat.and_lt_two_pow left rightBound

theorem word_vector_radix : P256CarryLimb.radix ^ 2 = vectorRadix := by decide

end Cryptopals.P256SimdLane

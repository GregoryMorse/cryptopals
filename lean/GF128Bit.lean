import Std

/-! The polynomial-bit GCM multiplier used by the Python and C# solutions.
    Bit i is the coefficient of X^i; a carry reduces X^128 by
    X^7 + X^2 + X + 1, encoded as 0x87. -/
namespace Cryptopals.GF128Bit

abbrev Word := BitVec 128

/-! Numeric GCM blocks place the first transmitted bit at bit 127. Polynomial
    elements place the coefficient of X^0 at bit 0. Reversing all 128 bits is
    equivalent to reversing byte order and reversing the bits in every byte. -/
def blockToField (block : Word) : Word := block.reverse
def fieldToBlock (value : Word) : Word := value.reverse

theorem fieldToBlock_blockToField (block : Word) :
    fieldToBlock (blockToField block) = block :=
  BitVec.reverse_reverse_eq

theorem blockToField_fieldToBlock (value : Word) :
    blockToField (fieldToBlock value) = value :=
  BitVec.reverse_reverse_eq

set_option maxRecDepth 10000 in
theorem first_transmitted_bit_is_constant_coefficient :
    blockToField (1 <<< 127) = (1 : Word) := by decide +kernel

def timesX (value : Word) : Word :=
  (value <<< 1) ^^^ (if value.getLsbD 127 then 0x87 else 0)

def selected (bit : Bool) (value : Word) : Word :=
  if bit then value else 0

def multiplyFuel : Nat → Word → Word → Word → Word
  | 0, result, _, _ => result
  | fuel + 1, result, left, right =>
      multiplyFuel fuel (result ^^^ selected (right.getLsbD 0) left)
        (timesX left) (right >>> 1)

def multiply (left right : Word) : Word := multiplyFuel 128 0 left right

/-! `multiplyWhile` stops when the right operand is zero, as both executable
    implementations do. The fuel makes termination and the comparison explicit. -/
def multiplyWhile : Nat → Word → Word → Word → Word
  | 0, result, _, _ => result
  | fuel + 1, result, left, right =>
      if right = 0 then result else
        multiplyWhile fuel (result ^^^ selected (right.getLsbD 0) left)
          (timesX left) (right >>> 1)

theorem timesX_xor (left right : Word) :
    timesX (left ^^^ right) = timesX left ^^^ timesX right := by
  have carry :
      (if (left ^^^ right).getLsbD 127 then (0x87 : Word) else 0) =
        (if left.getLsbD 127 then 0x87 else 0) ^^^
          (if right.getLsbD 127 then 0x87 else 0) := by
    rw [BitVec.getLsbD_xor]
    cases left.getLsbD 127 <;> cases right.getLsbD 127 <;> decide
  unfold timesX
  rw [BitVec.shiftLeft_xor_distrib, carry]
  ac_rfl

theorem selected_xor_value (bit : Bool) (left right : Word) :
    selected bit (left ^^^ right) =
      selected bit left ^^^ selected bit right := by
  cases bit <;> simp [selected]

theorem selected_xor_bit (leftBit rightBit : Bool) (value : Word) :
    selected (leftBit ^^ rightBit) value =
      selected leftBit value ^^^ selected rightBit value := by
  cases leftBit <;> cases rightBit <;> simp [selected]

theorem multiplyFuel_zero_right (fuel : Nat) (result left : Word) :
    multiplyFuel fuel result left 0 = result := by
  induction fuel generalizing result left with
  | zero => rfl
  | succ fuel ih =>
      have step : result ^^^ selected ((0 : Word).getLsbD 0) left = result := by
        simp [selected]
      have shifted : ((0 : Word) >>> 1) = 0 := by decide
      simp only [multiplyFuel]
      rw [step, shifted]
      exact ih result (timesX left)

theorem multiplyWhile_eq_multiplyFuel (fuel : Nat)
    (result left right : Word) :
    multiplyWhile fuel result left right = multiplyFuel fuel result left right := by
  induction fuel generalizing result left right with
  | zero => rfl
  | succ fuel ih =>
      by_cases empty : right = 0
      · subst right
        simp only [multiplyWhile, ↓reduceIte]
        exact (multiplyFuel_zero_right (fuel + 1) result left).symm
      · simp only [multiplyWhile, ite_eq_right empty, multiplyFuel]
        exact ih _ _ _

theorem multiplyFuel_xor_left (fuel : Nat)
    (leftResult rightResult left right multiplier : Word) :
    multiplyFuel fuel (leftResult ^^^ rightResult) (left ^^^ right) multiplier =
      multiplyFuel fuel leftResult left multiplier ^^^
        multiplyFuel fuel rightResult right multiplier := by
  induction fuel generalizing leftResult rightResult left right multiplier with
  | zero => rfl
  | succ fuel ih =>
      simp only [multiplyFuel, selected_xor_value, timesX_xor]
      rw [← ih]
      ac_rfl

theorem multiply_xor_left (left right multiplier : Word) :
    multiply (left ^^^ right) multiplier =
      multiply left multiplier ^^^ multiply right multiplier := by
  simpa [multiply] using
    multiplyFuel_xor_left 128 0 0 left right multiplier

theorem multiplyFuel_xor_right (fuel : Nat)
    (leftResult rightResult multiplier left right : Word) :
    multiplyFuel fuel (leftResult ^^^ rightResult) multiplier (left ^^^ right) =
      multiplyFuel fuel leftResult multiplier left ^^^
        multiplyFuel fuel rightResult multiplier right := by
  induction fuel generalizing leftResult rightResult multiplier left right with
  | zero => rfl
  | succ fuel ih =>
      have selection : selected ((left ^^^ right).getLsbD 0) multiplier =
          selected (left.getLsbD 0) multiplier ^^^
            selected (right.getLsbD 0) multiplier := by
        rw [BitVec.getLsbD_xor]
        exact selected_xor_bit _ _ _
      simp only [multiplyFuel, selection, BitVec.ushiftRight_xor_distrib]
      rw [← ih]
      ac_rfl

theorem multiply_xor_right (multiplier left right : Word) :
    multiply multiplier (left ^^^ right) =
      multiply multiplier left ^^^ multiply multiplier right := by
  simpa [multiply] using
    multiplyFuel_xor_right 128 0 0 multiplier left right

theorem right_shift_128_zero (right : Word) : right >>> 128 = 0 :=
  BitVec.ushiftRight_eq_zero (by decide)

def shiftSteps : Nat → Word → Word
  | 0, right => right
  | steps + 1, right => shiftSteps steps (right >>> 1)

theorem shiftSteps_eq_rightShift (steps : Nat) (right : Word) :
    shiftSteps steps right = right >>> steps := by
  induction steps generalizing right with
  | zero => simp [shiftSteps]
  | succ steps ih =>
      rw [shiftSteps, ih]
      simpa [Nat.add_comm] using (BitVec.shiftRight_add right 1 steps).symm

theorem shiftSteps_128_zero (right : Word) : shiftSteps 128 right = 0 := by
  rw [shiftSteps_eq_rightShift]
  exact right_shift_128_zero right

theorem multiply_zero_right (left : Word) : multiply left 0 = 0 := by
  exact multiplyFuel_zero_right 128 0 left

theorem multiply_zero_left (right : Word) : multiply 0 right = 0 := by
  have linear := multiply_xor_left 0 0 right
  simpa using linear

theorem multiply_one_right (left : Word) : multiply left 1 = left := by
  have bit : selected ((1 : Word).getLsbD 0) left = left := by
    simp [selected]
  have shifted : ((1 : Word) >>> 1) = 0 := by decide
  change multiplyFuel 127
    (0 ^^^ selected ((1 : Word).getLsbD 0) left)
    (timesX left) ((1 : Word) >>> 1) = left
  rw [bit, shifted, multiplyFuel_zero_right]
  simp

theorem carry_reduction_vector :
    multiply (1 <<< 127) 2 = (0x87 : Word) := by decide +kernel

theorem generator_inverse_vector :
    multiply 2 ((1 <<< 127) ^^^ 0x43) = 1 := by decide +kernel

def squareIter : Nat → Word → Word
  | 0, value => value
  | steps + 1, value => squareIter steps (multiply value value)

theorem squareIter_add (first second : Nat) (value : Word) :
    squareIter (first + second) value =
      squareIter second (squareIter first value) := by
  induction first generalizing value with
  | zero => simp [squareIter]
  | succ first ih =>
      simp only [Nat.succ_add, squareIter]
      exact ih (multiply value value)

theorem half_frobenius_vector :
    squareIter 64 2 = 0x61651fea6b5832b944e598a795a299f6 := by decide +kernel

theorem second_half_frobenius_vector :
    squareIter 64 0x61651fea6b5832b944e598a795a299f6 = 2 := by decide +kernel

theorem full_frobenius_vector : squareIter 128 2 = 2 := by
  change squareIter (64 + 64) (2 : Word) = 2
  rw [squareIter_add, half_frobenius_vector, second_half_frobenius_vector]

theorem half_frobenius_difference_inverse_vector :
    multiply (0x61651fea6b5832b944e598a795a299f6 ^^^ 2)
      0x9e4af928ddbc838a41a8cafd2c95b018 = 1 := by decide +kernel

abbrev Wide := BitVec 256

def carrylessFuel : Nat → Wide → Wide → Wide → Wide
  | 0, result, _, _ => result
  | steps + 1, result, left, right =>
      carrylessFuel steps
        (result ^^^ if right.getLsbD 0 then left else 0)
        (left <<< 1) (right >>> 1)

def carryless (left right : Wide) : Wide :=
  carrylessFuel 256 0 left right

/-- An exact Bezout identity over F₂[X], represented in 256 polynomial bits.
    The second factor is the degree-128 GCM reduction polynomial. -/
theorem half_frobenius_bezout_vector :
    carryless 0x9e4af928ddbc838a41a8cafd2c95b018
      (0x61651fea6b5832b944e598a795a299f6 ^^^ 2) ^^^
    carryless 0x34f319a5fb685836214ec51f73e3547b
      ((1 <<< 128) ^^^ 0x87) = (1 : Wide) := by decide +kernel

theorem mixed_product_vector :
    multiply 0x123456789abcdef0123456789abcdef0
      0xfedcba9876543210fedcba9876543210 =
        (0x25cfee53719bb81d3fd5f4496b81a195 : Word) := by decide +kernel

end Cryptopals.GF128Bit

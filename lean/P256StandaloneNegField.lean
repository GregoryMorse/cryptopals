import P256StandaloneNegRaw
import P256FieldPrimitives

set_option autoImplicit false

/-! The exact correction-free field law and its sharp validity condition.
A wrapped borrow contributes one whole Montgomery unit to the result. -/
namespace Cryptopals.P256StandaloneNegField

open P256CarryLimb P256CarryFault P256StandaloneNegRaw P256FieldPrimitives

theorem wrapped_bound (input : Nat) (within : input < limbModulus) : wrapped input < limbModulus := by
  have small := prime_lt_limb
  unfold wrapped
  split_ifs <;> omega

theorem value_bound (input sign : Nat) (within : input < limbModulus) : value input sign < limbModulus := by
  unfold value
  split_ifs
  · exact within
  · exact wrapped_bound input within

theorem zero_sign (input : Nat) : value input 0 = input := by simp [value]

theorem low_sign (input sign : Nat) : value input (sign % radix) = value input sign := by simp only [value, Nat.mod_mod]

theorem unsafe_boundary : value (prime + 1) 1 = limbModulus - 1 := by decide

variable {F : Type*} [Field F] [CharP F prime]

theorem wrapped_decode (input : Nat) (within : input < limbModulus) :
    (decode (wrapped input) : F) = if input ≤ prime then -decode input else 1 - decode input := by
  unfold wrapped
  split_ifs with ordered
  · rw [decode, Nat.cast_sub ordered, CharP.cast_eq_zero F prime]
    simp only [zero_sub, neg_div, decode]
  · have bound : input ≤ limbModulus + prime := by omega
    rw [decode, Nat.cast_sub bound, Nat.cast_add, CharP.cast_eq_zero F prime, add_zero, sub_div,
      div_self modulus_nonzero]
    rfl

theorem signed_decode (input sign : Nat) (within : input < limbModulus) :
    (decode (value input sign) : F) = if sign % radix = 0 then decode input else
      if input ≤ prime then -decode input else 1 - decode input := by
  unfold value
  by_cases zeroSign : sign % radix = 0
  · simp only [zeroSign, ↓reduceIte]
  · simp only [zeroSign, ↓reduceIte]
    exact wrapped_decode (F := F) input within

theorem exact_domain (input sign : Nat) (within : input < limbModulus) :
    (decode (value input sign) : F) = (if sign % radix = 0 then decode input else -decode input) ↔
      sign % radix = 0 ∨ input ≤ prime := by
  rw [signed_decode input sign within]
  by_cases zeroSign : sign % radix = 0
  · simp [zeroSign]
  · by_cases ordered : input ≤ prime
    · simp [zeroSign, ordered]
    · simp only [zeroSign, ordered, ↓reduceIte, false_or]
      constructor
      · intro impossible
        have oneZero : (1 : F) = 0 := by linear_combination impossible
        exact one_ne_zero oneZero
      · intro impossible
        cases impossible

theorem safe_decode (input sign : Nat) (within : input < limbModulus) (safe : sign % radix = 0 ∨ input ≤ prime) :
    (decode (value input sign) : F) = if sign % radix = 0 then decode input else -decode input :=
  (exact_domain input sign within).2 safe

end Cryptopals.P256StandaloneNegField

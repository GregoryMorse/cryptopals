import WordSquareCrosses

set_option autoImplicit false

/-! Full-width doubling of the six-word cross accumulator. The seventh
word records the carry; the source's final ADC has zero outgoing carry. -/
namespace Cryptopals.WordSquareDouble

open P256CarryLimb WordSquareCrosses

def add6 (left right : Words6) : Words6 × Nat :=
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  let s4 := addStep left.w4 right.w4 s3.2
  let s5 := addStep left.w5 right.w5 s4.2
  (⟨s0.1, s1.1, s2.1, s3.1, s4.1, s5.1⟩, s5.2)

theorem six_equations (left right output : Words6) (c1 c2 c3 c4 c5 last : Nat)
    (h0 : output.w0 + radix * c1 = left.w0 + right.w0)
    (h1 : output.w1 + radix * c2 = left.w1 + right.w1 + c1)
    (h2 : output.w2 + radix * c3 = left.w2 + right.w2 + c2)
    (h3 : output.w3 + radix * c4 = left.w3 + right.w3 + c3)
    (h4 : output.w4 + radix * c5 = left.w4 + right.w4 + c4)
    (h5 : output.w5 + radix * last = left.w5 + right.w5 + c5) :
    pack6 output + radix ^ 6 * last = pack6 left + pack6 right := by
  unfold pack6
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3 + radix ^ 4 * h4 + radix ^ 5 * h5

theorem add6_contract (left right : Words6) (leftBound : Bounded6 left) (rightBound : Bounded6 right) :
    Bounded6 (add6 left right).1 ∧ (add6 left right).2 ≤ 1 ∧
      pack6 (add6 left right).1 + radix ^ 6 * (add6 left right).2 = pack6 left + pack6 right := by
  rcases leftBound with ⟨l0, l1, l2, l3, l4, l5⟩
  rcases rightBound with ⟨r0, r1, r2, r3, r4, r5⟩
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  let s4 := addStep left.w4 right.w4 s3.2
  let s5 := addStep left.w5 right.w5 s4.2
  have h0 := addStep_identity left.w0 right.w0 0 l0 r0 (by decide)
  have h1 := addStep_identity left.w1 right.w1 s0.2 l1 r1 h0.2.2
  have h2 := addStep_identity left.w2 right.w2 s1.2 l2 r2 h1.2.2
  have h3 := addStep_identity left.w3 right.w3 s2.2 l3 r3 h2.2.2
  have h4 := addStep_identity left.w4 right.w4 s3.2 l4 r4 h3.2.2
  have h5 := addStep_identity left.w5 right.w5 s4.2 l5 r5 h4.2.2
  exact ⟨⟨h0.2.1, h1.2.1, h2.2.1, h3.2.1, h4.2.1, h5.2.1⟩, h5.2.2,
    six_equations left right ⟨s0.1, s1.1, s2.1, s3.1, s4.1, s5.1⟩ s0.2 s1.2 s2.2 s3.2 s4.2 s5.2
      (by simpa only [Nat.add_zero] using h0.1) h1.1 h2.1 h3.1 h4.1 h5.1⟩

def double (input : Words6) : Words6 × Nat := add6 input input

theorem double_contract (input : Words6) (within : Bounded6 input) :
    Bounded6 (double input).1 ∧ (double input).2 ≤ 1 ∧
      pack6 (double input).1 + radix ^ 6 * (double input).2 = 2 * pack6 input := by
  have result := add6_contract input input within within
  exact ⟨result.1, result.2.1, result.2.2.trans (by omega)⟩

theorem final_adc (carry : Nat) (bit : carry ≤ 1) : addStep 0 0 carry = (carry, 0) := by
  have wordBound : carry < radix := lt_of_le_of_lt bit (by decide : 1 < radix)
  simp only [addStep, Nat.zero_add, Nat.mod_eq_of_lt wordBound, Nat.div_eq_of_lt wordBound]

end Cryptopals.WordSquareDouble

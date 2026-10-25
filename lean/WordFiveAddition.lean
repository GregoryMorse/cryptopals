import P256CarryLimb

set_option autoImplicit false

/-! Five literal ADD/ADC steps, including their final carry. -/
namespace Cryptopals.WordFiveAddition

open P256CarryLimb

structure Words5 where
  w0 : Nat
  w1 : Nat
  w2 : Nat
  w3 : Nat
  w4 : Nat

def pack5 (input : Words5) : Nat := input.w0 + radix * input.w1 + radix ^ 2 * input.w2 +
  radix ^ 3 * input.w3 + radix ^ 4 * input.w4

def Bounded5 (input : Words5) : Prop := input.w0 < radix ∧ input.w1 < radix ∧ input.w2 < radix ∧ input.w3 < radix ∧ input.w4 < radix

def add5 (left right : Words5) : Words5 × Nat :=
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  let s4 := addStep left.w4 right.w4 s3.2
  (⟨s0.1, s1.1, s2.1, s3.1, s4.1⟩, s4.2)

theorem five_equations (left right output : Words5) (c1 c2 c3 c4 last : Nat)
    (h0 : output.w0 + radix * c1 = left.w0 + right.w0)
    (h1 : output.w1 + radix * c2 = left.w1 + right.w1 + c1)
    (h2 : output.w2 + radix * c3 = left.w2 + right.w2 + c2)
    (h3 : output.w3 + radix * c4 = left.w3 + right.w3 + c3)
    (h4 : output.w4 + radix * last = left.w4 + right.w4 + c4) :
    pack5 output + radix ^ 5 * last = pack5 left + pack5 right := by
  unfold pack5
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3 + radix ^ 4 * h4

theorem add5_contract (left right : Words5) (leftBound : Bounded5 left) (rightBound : Bounded5 right) :
    Bounded5 (add5 left right).1 ∧ (add5 left right).2 ≤ 1 ∧
      pack5 (add5 left right).1 + radix ^ 5 * (add5 left right).2 = pack5 left + pack5 right := by
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  let s4 := addStep left.w4 right.w4 s3.2
  have h0 := addStep_identity left.w0 right.w0 0 leftBound.1 rightBound.1 (by decide)
  have h1 := addStep_identity left.w1 right.w1 s0.2 leftBound.2.1 rightBound.2.1 h0.2.2
  have h2 := addStep_identity left.w2 right.w2 s1.2 leftBound.2.2.1 rightBound.2.2.1 h1.2.2
  have h3 := addStep_identity left.w3 right.w3 s2.2 leftBound.2.2.2.1 rightBound.2.2.2.1 h2.2.2
  have h4 := addStep_identity left.w4 right.w4 s3.2 leftBound.2.2.2.2 rightBound.2.2.2.2 h3.2.2
  exact ⟨⟨h0.2.1, h1.2.1, h2.2.1, h3.2.1, h4.2.1⟩, h4.2.2,
    five_equations left right ⟨s0.1, s1.1, s2.1, s3.1, s4.1⟩ s0.2 s1.2 s2.2 s3.2 s4.2
      (by simpa only [Nat.add_zero] using h0.1) h1.1 h2.1 h3.1 h4.1⟩

theorem low_split (input : Words5) : pack5 input = pack ⟨input.w0, input.w1, input.w2, input.w3⟩ + radix ^ 4 * input.w4 := by
  unfold pack5 pack
  ring

end Cryptopals.WordFiveAddition

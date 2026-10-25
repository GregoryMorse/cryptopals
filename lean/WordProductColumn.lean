import WordSquareCrosses
import WordSquareDouble

set_option autoImplicit false

/-! Complete first and accumulated four-word product columns. The last
cell adds its product high word directly into the existing fifth word,
then records the extra carry in a sixth word. No high update is omitted. -/
namespace Cryptopals.WordProductColumn

open P256CarryLimb WordSquareCrosses

structure Last where
  low : Nat
  high : Nat
  top : Nat
  carry : Nat

def lastCell (left right current incoming high : Nat) : Last :=
  let p := WordMultiplyAccumulate.product radix left right
  let s0 := addStep current incoming 0
  let h0 := addStep p.2 0 s0.2
  let s1 := addStep s0.1 p.1 0
  let s2 := addStep high h0.1 s1.2
  let s3 := addStep 0 0 s2.2
  ⟨s1.1, s2.1, s3.1, s3.2⟩

theorem last_contract (left right current incoming high : Nat) (leftBound : left < radix) (rightBound : right < radix)
    (currentBound : current < radix) (incomingBound : incoming < radix) (highBound : high < radix) :
    (lastCell left right current incoming high).low < radix ∧ (lastCell left right current incoming high).high < radix ∧
      (lastCell left right current incoming high).top < radix ∧ (lastCell left right current incoming high).carry = 0 ∧
      (lastCell left right current incoming high).low + radix * (lastCell left right current incoming high).high +
        radix ^ 2 * (lastCell left right current incoming high).top = current + incoming + left * right + radix * high := by
  let p := WordMultiplyAccumulate.product radix left right
  let s0 := addStep current incoming 0
  let h0 := addStep p.2 0 s0.2
  let s1 := addStep s0.1 p.1 0
  let s2 := addStep high h0.1 s1.2
  let s3 := addStep 0 0 s2.2
  have pb := WordMultiplyAccumulate.product_bounds radix left right (by decide) leftBound rightBound
  have pi := WordMultiplyAccumulate.product_identity radix left right
  have a0 := addStep_identity current incoming 0 currentBound incomingBound (by decide)
  have ah := addStep_identity p.2 0 s0.2 pb.2 (by decide) a0.2.2
  have a1 := addStep_identity s0.1 p.1 0 a0.2.1 pb.1 (by decide)
  have a2 := addStep_identity high h0.1 s1.2 highBound ah.2.1 a1.2.2
  have a3 := addStep_identity 0 0 s2.2 (by decide) (by decide) a2.2.2
  have highSum : p.2 + s0.2 < radix := by
    simpa only [p, s0, addStep, WordMultiplyAccumulate.add, Nat.add_zero] using
      WordMultiplyAccumulate.mac_high_first_bound radix left right current incoming
        (by decide) leftBound rightBound currentBound incomingBound
  have highZero : h0.2 = 0 := Nat.div_eq_of_lt (by simpa only [Nat.add_zero] using highSum)
  have final := WordSquareDouble.final_adc s2.2 a2.2.2
  have lastZero : s3.2 = 0 := congrArg Prod.snd final
  refine ⟨a1.2.1, a2.2.1, a3.2.1, lastZero, ?_⟩
  change s1.1 + radix * s2.1 + radix ^ 2 * s3.1 = _
  have e0 : s0.1 + radix * s0.2 = current + incoming := by simpa only [Nat.add_zero] using a0.1
  have eh : h0.1 = p.2 + s0.2 := by
    have value := ah.1
    change h0.1 + radix * h0.2 = p.2 + 0 + s0.2 at value
    simpa only [highZero, mul_zero, Nat.add_zero] using value
  have e1 : s1.1 + radix * s1.2 = s0.1 + p.1 := by simpa only [Nat.add_zero] using a1.1
  have e3 : s3.1 = s2.2 := congrArg Prod.fst final
  linear_combination e0 + e1 + radix * eh + radix * a2.1 + radix ^ 2 * e3 + pi

def firstColumn (input : Words) (right : Nat) : Words6 :=
  let c0 := WordMultiplyAccumulate.product radix input.w0 right
  let c1 := WordRegisterMac.shortValue radix input.w1 right c0.2
  let c2 := WordRegisterMac.shortValue radix input.w2 right c1.2
  let c3 := WordRegisterMac.shortValue radix input.w3 right c2.2
  ⟨c0.1, c1.1, c2.1, c3.1, c3.2, 0⟩

theorem first_contract (input : Words) (right : Nat) (within : bounded input) (rightBound : right < radix) :
    Bounded6 (firstColumn input right) ∧ pack6 (firstColumn input right) = pack input * right := by
  let c0 := WordMultiplyAccumulate.product radix input.w0 right
  let c1 := WordRegisterMac.shortValue radix input.w1 right c0.2
  let c2 := WordRegisterMac.shortValue radix input.w2 right c1.2
  let c3 := WordRegisterMac.shortValue radix input.w3 right c2.2
  have b0 := WordMultiplyAccumulate.product_bounds radix input.w0 right (by decide) within.1 rightBound
  have h0 := WordMultiplyAccumulate.product_identity radix input.w0 right
  have h1 := WordRegisterMac.short_contract radix input.w1 right c0.2 (by decide) within.2.1 rightBound b0.2
  have h2 := WordRegisterMac.short_contract radix input.w2 right c1.2 (by decide) within.2.2.1 rightBound h1.2.1
  have h3 := WordRegisterMac.short_contract radix input.w3 right c2.2 (by decide) within.2.2.2 rightBound h2.2.1
  refine ⟨⟨b0.1, h1.1, h2.1, h3.1, h3.2.1, by change (0 : Nat) < radix; decide⟩, ?_⟩
  change pack6 ⟨c0.1, c1.1, c2.1, c3.1, c3.2, 0⟩ = pack input * right
  unfold pack6 pack
  linear_combination h0 + radix * h1.2.2 + radix ^ 2 * h2.2.2 + radix ^ 3 * h3.2.2

def column (input : Words) (right : Nat) (old : Words6) : Words6 × Nat :=
  let c0 := WordRegisterMac.shortValue radix input.w0 right old.w0
  let c1 := WordMultiplyAccumulate.mac radix input.w1 right old.w1 c0.2
  let c2 := WordMultiplyAccumulate.mac radix input.w2 right old.w2 c1.2
  let c3 := lastCell input.w3 right old.w3 c2.2 old.w4
  (⟨c0.1, c1.1, c2.1, c3.low, c3.high, c3.top⟩, c3.carry)

theorem column_contract (input : Words) (right : Nat) (old : Words6) (within : bounded input)
    (rightBound : right < radix) (oldBound : Bounded6 old) (topZero : old.w5 = 0) :
    Bounded6 (column input right old).1 ∧ (column input right old).2 = 0 ∧
      pack6 (column input right old).1 = pack6 old + pack input * right := by
  let c0 := WordRegisterMac.shortValue radix input.w0 right old.w0
  let c1 := WordMultiplyAccumulate.mac radix input.w1 right old.w1 c0.2
  let c2 := WordMultiplyAccumulate.mac radix input.w2 right old.w2 c1.2
  let c3 := lastCell input.w3 right old.w3 c2.2 old.w4
  have h0 := WordRegisterMac.short_contract radix input.w0 right old.w0 (by decide) within.1 rightBound oldBound.1
  have b1 := WordMultiplyAccumulate.mac_bounds radix input.w1 right old.w1 c0.2 (by decide)
  have h1 := WordMultiplyAccumulate.mac_identity radix input.w1 right old.w1 c0.2
    (by decide) within.2.1 rightBound oldBound.2.1 h0.2.1
  have b2 := WordMultiplyAccumulate.mac_bounds radix input.w2 right old.w2 c1.2 (by decide)
  have h2 := WordMultiplyAccumulate.mac_identity radix input.w2 right old.w2 c1.2
    (by decide) within.2.2.1 rightBound oldBound.2.2.1 b1.2
  have h3 := last_contract input.w3 right old.w3 c2.2 old.w4
    within.2.2.2 rightBound oldBound.2.2.2.1 b2.2 oldBound.2.2.2.2.1
  refine ⟨⟨h0.1, b1.1, b2.1, h3.1, h3.2.1, h3.2.2.1⟩, h3.2.2.2.1, ?_⟩
  change pack6 ⟨c0.1, c1.1, c2.1, c3.low, c3.high, c3.top⟩ = pack6 old + pack input * right
  unfold pack6 pack
  rw [topZero, mul_zero, Nat.add_zero]
  linear_combination h0.2.2 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3.2.2.2.2

end Cryptopals.WordProductColumn

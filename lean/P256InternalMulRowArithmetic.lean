import P256InternalMulRows

set_option autoImplicit false

/-! Exact value and bound invariants for the four computed source rows.
Unconsumed input words occupy the high bank until their own row completes;
the equations account for their removal rather than treating them as zero. -/
namespace Cryptopals.P256InternalMulRowArithmetic

open P256CarryLimb P256InternalMulRows

def row4 (digit : Nat) (right window : Words) : Words × Nat :=
  let c0 := WordRegisterMac.shortValue radix digit right.w0 window.w0
  let c1 := WordMultiplyAccumulate.mac radix digit right.w1 window.w1 c0.2
  let c2 := WordMultiplyAccumulate.mac radix digit right.w2 window.w2 c1.2
  let c3 := WordMultiplyAccumulate.mac radix digit right.w3 window.w3 c2.2
  (⟨c0.1, c1.1, c2.1, c3.1⟩, c3.2)

theorem four_cells (digit : Nat) (right window output : Words) (c1 c2 c3 last : Nat)
    (h0 : output.w0 + radix * c1 = digit * right.w0 + window.w0)
    (h1 : output.w1 + radix * c2 = digit * right.w1 + window.w1 + c1)
    (h2 : output.w2 + radix * c3 = digit * right.w2 + window.w2 + c2)
    (h3 : output.w3 + radix * last = digit * right.w3 + window.w3 + c3) :
    pack output + radix ^ 4 * last = digit * pack right + pack window := by
  unfold pack
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3

theorem row4_contract (digit : Nat) (right window : Words) (digitBound : digit < radix)
    (rightBound : bounded right) (windowBound : bounded window) :
    bounded (row4 digit right window).1 ∧ (row4 digit right window).2 < radix ∧
      pack (row4 digit right window).1 + radix ^ 4 * (row4 digit right window).2 =
        digit * pack right + pack window := by
  let c0 := WordRegisterMac.shortValue radix digit right.w0 window.w0
  let c1 := WordMultiplyAccumulate.mac radix digit right.w1 window.w1 c0.2
  let c2 := WordMultiplyAccumulate.mac radix digit right.w2 window.w2 c1.2
  let c3 := WordMultiplyAccumulate.mac radix digit right.w3 window.w3 c2.2
  have first := WordRegisterMac.short_contract radix digit right.w0 window.w0 (by decide)
    digitBound rightBound.1 windowBound.1
  have second := WordMultiplyAccumulate.mac_identity radix digit right.w1 window.w1 c0.2 (by decide)
    digitBound rightBound.2.1 windowBound.2.1 first.2.1
  have secondBounds := WordMultiplyAccumulate.mac_bounds radix digit right.w1 window.w1 c0.2 (by decide)
  have third := WordMultiplyAccumulate.mac_identity radix digit right.w2 window.w2 c1.2 (by decide)
    digitBound rightBound.2.2.1 windowBound.2.2.1 secondBounds.2
  have thirdBounds := WordMultiplyAccumulate.mac_bounds radix digit right.w2 window.w2 c1.2 (by decide)
  have fourth := WordMultiplyAccumulate.mac_identity radix digit right.w3 window.w3 c2.2 (by decide)
    digitBound rightBound.2.2.2 windowBound.2.2.2 thirdBounds.2
  have fourthBounds := WordMultiplyAccumulate.mac_bounds radix digit right.w3 window.w3 c2.2 (by decide)
  exact ⟨⟨first.1, secondBounds.1, thirdBounds.1, fourthBounds.1⟩, fourthBounds.2,
    four_cells digit right window ⟨c0.1, c1.1, c2.1, c3.1⟩ c0.2 c1.2 c2.2 c3.2 first.2.2 second third fourth⟩

def value (bank : Bank) : Nat := pack bank.low + radix ^ 4 * pack bank.high
def Bounded (bank : Bank) : Prop := bounded bank.low ∧ bounded bank.high ∧ bounded bank.right

theorem row0_contract (bank : Bank) (leftBound : bounded bank.high) (rightBound : bounded bank.right) :
    Bounded (row0 bank) ∧ value (row0 bank) = bank.high.w0 * pack bank.right +
      radix ^ 5 * bank.high.w1 + radix ^ 6 * bank.high.w2 + radix ^ 7 * bank.high.w3 := by
  let a := bank.high.w0
  let b := bank.right
  let c0 := WordMultiplyAccumulate.product radix a b.w0
  let c1 := WordRegisterMac.shortValue radix a b.w1 c0.2
  let c2 := WordRegisterMac.shortValue radix a b.w2 c1.2
  let c3 := WordRegisterMac.shortValue radix a b.w3 c2.2
  have h0 := WordMultiplyAccumulate.product_identity radix a b.w0
  have bound0 := WordMultiplyAccumulate.product_bounds radix a b.w0 (by decide) leftBound.1 rightBound.1
  have h1 := WordRegisterMac.short_contract radix a b.w1 c0.2 (by decide) leftBound.1 rightBound.2.1 bound0.2
  have h2 := WordRegisterMac.short_contract radix a b.w2 c1.2 (by decide) leftBound.1 rightBound.2.2.1 h1.2.1
  have h3 := WordRegisterMac.short_contract radix a b.w3 c2.2 (by decide) leftBound.1 rightBound.2.2.2 h2.2.1
  refine ⟨⟨⟨bound0.1, h1.1, h2.1, h3.1⟩, ⟨h3.2.1, leftBound.2.1, leftBound.2.2.1, leftBound.2.2.2⟩, rightBound⟩, ?_⟩
  change pack ⟨c0.1, c1.1, c2.1, c3.1⟩ + radix ^ 4 * pack ⟨c3.2, bank.high.w1, bank.high.w2, bank.high.w3⟩ = _
  unfold pack
  linear_combination h0 + radix * h1.2.2 + radix ^ 2 * h2.2.2 + radix ^ 3 * h3.2.2

theorem row1_as_row4 (bank : Bank) : row1 bank =
    let result := row4 bank.high.w1 bank.right ⟨bank.low.w1, bank.low.w2, bank.low.w3, bank.high.w0⟩
    ⟨⟨bank.low.w0, result.1.w0, result.1.w1, result.1.w2⟩,
      ⟨result.1.w3, result.2, bank.high.w2, bank.high.w3⟩, bank.right⟩ := rfl

theorem row2_as_row4 (bank : Bank) : row2 bank =
    let result := row4 bank.high.w2 bank.right ⟨bank.low.w2, bank.low.w3, bank.high.w0, bank.high.w1⟩
    ⟨⟨bank.low.w0, bank.low.w1, result.1.w0, result.1.w1⟩,
      ⟨result.1.w2, result.1.w3, result.2, bank.high.w3⟩, bank.right⟩ := rfl

theorem row3_as_row4 (bank : Bank) : row3 bank =
    let result := row4 bank.high.w3 bank.right ⟨bank.low.w3, bank.high.w0, bank.high.w1, bank.high.w2⟩
    ⟨⟨bank.low.w0, bank.low.w1, bank.low.w2, result.1.w0⟩,
      ⟨result.1.w1, result.1.w2, result.1.w3, result.2⟩, bank.right⟩ := rfl

theorem row1_contract (bank : Bank) (within : Bounded bank) :
    Bounded (row1 bank) ∧ value (row1 bank) + radix ^ 5 * bank.high.w1 =
      value bank + radix * bank.high.w1 * pack bank.right := by
  have result := row4_contract bank.high.w1 bank.right
    ⟨bank.low.w1, bank.low.w2, bank.low.w3, bank.high.w0⟩ within.2.1.2.1 within.2.2
    ⟨within.1.2.1, within.1.2.2.1, within.1.2.2.2, within.2.1.1⟩
  rw [row1_as_row4]
  dsimp only
  refine ⟨⟨⟨within.1.1, result.1.1, result.1.2.1, result.1.2.2.1⟩,
    ⟨result.1.2.2.2, result.2.1, within.2.1.2.2.1, within.2.1.2.2.2⟩, within.2.2⟩, ?_⟩
  unfold value pack
  have equation := result.2.2
  unfold pack at equation
  linear_combination radix * equation

theorem row2_contract (bank : Bank) (within : Bounded bank) :
    Bounded (row2 bank) ∧ value (row2 bank) + radix ^ 6 * bank.high.w2 =
      value bank + radix ^ 2 * bank.high.w2 * pack bank.right := by
  have result := row4_contract bank.high.w2 bank.right
    ⟨bank.low.w2, bank.low.w3, bank.high.w0, bank.high.w1⟩ within.2.1.2.2.1 within.2.2
    ⟨within.1.2.2.1, within.1.2.2.2, within.2.1.1, within.2.1.2.1⟩
  rw [row2_as_row4]
  dsimp only
  refine ⟨⟨⟨within.1.1, within.1.2.1, result.1.1, result.1.2.1⟩,
    ⟨result.1.2.2.1, result.1.2.2.2, result.2.1, within.2.1.2.2.2⟩, within.2.2⟩, ?_⟩
  unfold value pack
  have equation := result.2.2
  unfold pack at equation
  linear_combination radix ^ 2 * equation

theorem row3_contract (bank : Bank) (within : Bounded bank) :
    Bounded (row3 bank) ∧ value (row3 bank) + radix ^ 7 * bank.high.w3 =
      value bank + radix ^ 3 * bank.high.w3 * pack bank.right := by
  have result := row4_contract bank.high.w3 bank.right
    ⟨bank.low.w3, bank.high.w0, bank.high.w1, bank.high.w2⟩ within.2.1.2.2.2 within.2.2
    ⟨within.1.2.2.2, within.2.1.1, within.2.1.2.1, within.2.1.2.2.1⟩
  rw [row3_as_row4]
  dsimp only
  refine ⟨⟨⟨within.1.1, within.1.2.1, within.1.2.2.1, result.1.1⟩,
    ⟨result.1.2.1, result.1.2.2.1, result.1.2.2.2, result.2.1⟩, within.2.2⟩, ?_⟩
  unfold value pack
  have equation := result.2.2
  unfold pack at equation
  linear_combination radix ^ 3 * equation

end Cryptopals.P256InternalMulRowArithmetic

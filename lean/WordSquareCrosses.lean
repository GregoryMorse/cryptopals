import WordRegisterMac
import P256CarryLimb

set_option autoImplicit false

/-! Six full cross products for a four-word square. The accumulator is
computed by the exact source short/full carry gadgets; no product term or
carry is discarded. Both physical-register schedules refine this model. -/
namespace Cryptopals.WordSquareCrosses

open P256CarryLimb

structure Words6 where
  w0 : Nat
  w1 : Nat
  w2 : Nat
  w3 : Nat
  w4 : Nat
  w5 : Nat

def pack6 (words : Words6) : Nat := words.w0 + radix * words.w1 + radix ^ 2 * words.w2 +
  radix ^ 3 * words.w3 + radix ^ 4 * words.w4 + radix ^ 5 * words.w5

def Bounded6 (words : Words6) : Prop := words.w0 < radix ∧ words.w1 < radix ∧
  words.w2 < radix ∧ words.w3 < radix ∧ words.w4 < radix ∧ words.w5 < radix

def polynomial (input : Words) : Nat := input.w0 * input.w1 + radix * (input.w0 * input.w2) +
  radix ^ 2 * (input.w0 * input.w3 + input.w1 * input.w2) +
  radix ^ 3 * (input.w1 * input.w3) + radix ^ 4 * (input.w2 * input.w3)

def cross (input : Words) : Words6 :=
  let c01 := WordMultiplyAccumulate.product radix input.w0 input.w1
  let c02 := WordRegisterMac.shortValue radix input.w0 input.w2 c01.2
  let c03 := WordRegisterMac.shortValue radix input.w0 input.w3 c02.2
  let c12 := WordRegisterMac.shortValue radix input.w1 input.w2 c03.1
  let c13 := WordMultiplyAccumulate.mac radix input.w1 input.w3 c03.2 c12.2
  let c23 := WordRegisterMac.shortValue radix input.w2 input.w3 c13.2
  ⟨c01.1, c02.1, c12.1, c13.1, c23.1, c23.2⟩

theorem product_comm (base left right : Nat) :
    WordMultiplyAccumulate.product base left right = WordMultiplyAccumulate.product base right left := by
  unfold WordMultiplyAccumulate.product
  rw [Nat.mul_comm left right]

theorem short_comm (base left right accumulator : Nat) :
    WordRegisterMac.shortValue base left right accumulator = WordRegisterMac.shortValue base right left accumulator := by
  dsimp only [WordRegisterMac.shortValue]
  rw [product_comm base left right]

theorem mac_comm (base left right accumulator incoming : Nat) :
    WordMultiplyAccumulate.mac base left right accumulator incoming =
      WordMultiplyAccumulate.mac base right left accumulator incoming := by
  dsimp only [WordMultiplyAccumulate.mac]
  rw [product_comm base left right]

theorem cross_contract (input : Words) (within : bounded input) :
    Bounded6 (cross input) ∧ pack6 (cross input) = polynomial input := by
  let c01 := WordMultiplyAccumulate.product radix input.w0 input.w1
  let c02 := WordRegisterMac.shortValue radix input.w0 input.w2 c01.2
  let c03 := WordRegisterMac.shortValue radix input.w0 input.w3 c02.2
  let c12 := WordRegisterMac.shortValue radix input.w1 input.w2 c03.1
  let c13 := WordMultiplyAccumulate.mac radix input.w1 input.w3 c03.2 c12.2
  let c23 := WordRegisterMac.shortValue radix input.w2 input.w3 c13.2
  have h01 := WordMultiplyAccumulate.product_identity radix input.w0 input.w1
  have b01 := WordMultiplyAccumulate.product_bounds radix input.w0 input.w1 (by decide) within.1 within.2.1
  have h02 := WordRegisterMac.short_contract radix input.w0 input.w2 c01.2 (by decide) within.1 within.2.2.1 b01.2
  have h03 := WordRegisterMac.short_contract radix input.w0 input.w3 c02.2 (by decide) within.1 within.2.2.2 h02.2.1
  have h12 := WordRegisterMac.short_contract radix input.w1 input.w2 c03.1 (by decide) within.2.1 within.2.2.1 h03.1
  have h13 := WordMultiplyAccumulate.mac_identity radix input.w1 input.w3 c03.2 c12.2 (by decide)
    within.2.1 within.2.2.2 h03.2.1 h12.2.1
  have b13 := WordMultiplyAccumulate.mac_bounds radix input.w1 input.w3 c03.2 c12.2 (by decide)
  have h23 := WordRegisterMac.short_contract radix input.w2 input.w3 c13.2 (by decide) within.2.2.1 within.2.2.2 b13.2
  refine ⟨⟨b01.1, h02.1, h12.1, b13.1, h23.1, h23.2.1⟩, ?_⟩
  change c01.1 + radix * c02.1 + radix ^ 2 * c12.1 + radix ^ 3 * c13.1 +
    radix ^ 4 * c23.1 + radix ^ 5 * c23.2 = polynomial input
  unfold polynomial
  linear_combination h01 + radix * h02.2.2 + radix ^ 2 * h03.2.2 +
    radix ^ 2 * h12.2.2 + radix ^ 3 * h13 + radix ^ 4 * h23.2.2

theorem pack6_bound (words : Words6) (within : Bounded6 words) : pack6 words < radix ^ 6 := by
  rcases within with ⟨h0, h1, h2, h3, h4, h5⟩
  unfold pack6 radix at *
  omega

theorem polynomial_bound (input : Words) (within : bounded input) : polynomial input < radix ^ 6 := by
  rw [← (cross_contract input within).2]
  exact pack6_bound (cross input) (cross_contract input within).1

end Cryptopals.WordSquareCrosses

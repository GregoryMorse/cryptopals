import WordSquareDouble
import P256MontgomeryProduct

set_option autoImplicit false

/-! Four diagonal squares inserted into the doubled cross-term words.
The two intermediate high ADCs lose no bit. The final carry is included
in the exact identity, then proved zero from the full input-width bound. -/
namespace Cryptopals.WordSquareDiagonal

open P256CarryLimb WordSquareCrosses WordSquareDouble

structure Triple where
  first : Nat
  second : Nat
  high : Nat
  carry : Nat

def tripleBound (result : Triple) : Prop := result.first < radix ∧ result.second < radix ∧ result.high < radix

def pairStep (digit high first second : Nat) : Triple :=
  let p := WordMultiplyAccumulate.product radix digit digit
  let s0 := addStep first high 0
  let s1 := addStep second p.1 s0.2
  let s2 := addStep p.2 0 s1.2
  ⟨s0.1, s1.1, s2.1, s2.2⟩

def lastStep (digit high first second top : Nat) : Triple :=
  let p := WordMultiplyAccumulate.product radix digit digit
  let s0 := addStep first high 0
  let s1 := addStep second p.1 s0.2
  let s2 := addStep top p.2 s1.2
  ⟨s0.1, s1.1, s2.1, s2.2⟩

theorem product_high_plus_bit (base left right bit : Nat) (large : 1 < base)
    (leftBound : left < base) (rightBound : right < base) (bitBound : bit ≤ 1) :
    (WordMultiplyAccumulate.product base left right).2 + bit < base := by
  have positive : 0 < base := by omega
  have predecessor : base - 1 + 1 = base := by omega
  have maximum := Nat.mul_le_mul (show left ≤ base - 1 by omega) (show right ≤ base - 1 by omega)
  have strict : left * right < (base - 1) * base := by nlinarith
  have quotient := (Nat.div_lt_iff_lt_mul positive).2 strict
  change left * right / base + bit < base
  omega

theorem pair_contract (digit high first second : Nat) (digitBound : digit < radix)
    (highBound : high < radix) (firstBound : first < radix) (secondBound : second < radix) :
    tripleBound (pairStep digit high first second) ∧ (pairStep digit high first second).carry = 0 ∧
      (pairStep digit high first second).first + radix * (pairStep digit high first second).second +
        radix ^ 2 * (pairStep digit high first second).high = first + radix * second + high + radix * digit ^ 2 := by
  let p := WordMultiplyAccumulate.product radix digit digit
  let s0 := addStep first high 0
  let s1 := addStep second p.1 s0.2
  let s2 := addStep p.2 0 s1.2
  have pb := WordMultiplyAccumulate.product_bounds radix digit digit (by decide) digitBound digitBound
  have pi := WordMultiplyAccumulate.product_identity radix digit digit
  have h0 := addStep_identity first high 0 firstBound highBound (by decide)
  have h1 := addStep_identity second p.1 s0.2 secondBound pb.1 h0.2.2
  have h2 := addStep_identity p.2 0 s1.2 pb.2 (by decide) h1.2.2
  have noOverflow := product_high_plus_bit radix digit digit s1.2 (by decide) digitBound digitBound h1.2.2
  have noCarry : s2.2 = 0 := by
    exact Nat.div_eq_of_lt (by simpa only [Nat.add_zero] using noOverflow)
  refine ⟨⟨h0.2.1, h1.2.1, h2.2.1⟩, noCarry, ?_⟩
  have last : s2.1 = p.2 + s1.2 := by
    have identity : s2.1 + radix * s2.2 = p.2 + s1.2 := h2.1
    rw [noCarry, mul_zero, Nat.add_zero] at identity
    exact identity
  change s0.1 + radix * s1.1 + radix ^ 2 * s2.1 = _
  linear_combination h0.1 + radix * h1.1 + radix ^ 2 * last + radix * pi

theorem last_contract (digit high first second top : Nat) (digitBound : digit < radix)
    (highBound : high < radix) (firstBound : first < radix) (secondBound : second < radix) (topBound : top < radix) :
    tripleBound (lastStep digit high first second top) ∧ (lastStep digit high first second top).carry ≤ 1 ∧
      (lastStep digit high first second top).first + radix * (lastStep digit high first second top).second +
        radix ^ 2 * (lastStep digit high first second top).high + radix ^ 3 * (lastStep digit high first second top).carry =
        first + radix * second + radix ^ 2 * top + high + radix * digit ^ 2 := by
  let p := WordMultiplyAccumulate.product radix digit digit
  let s0 := addStep first high 0
  let s1 := addStep second p.1 s0.2
  let s2 := addStep top p.2 s1.2
  have pb := WordMultiplyAccumulate.product_bounds radix digit digit (by decide) digitBound digitBound
  have pi := WordMultiplyAccumulate.product_identity radix digit digit
  have h0 := addStep_identity first high 0 firstBound highBound (by decide)
  have h1 := addStep_identity second p.1 s0.2 secondBound pb.1 h0.2.2
  have h2 := addStep_identity top p.2 s1.2 topBound pb.2 h1.2.2
  refine ⟨⟨h0.2.1, h1.2.1, h2.2.1⟩, h2.2.2, ?_⟩
  change s0.1 + radix * s1.1 + radix ^ 2 * s2.1 + radix ^ 3 * s2.2 = _
  linear_combination h0.1 + radix * h1.1 + radix ^ 2 * h2.1 + radix * pi

structure Result where
  low : Words
  high : Words
  carry : Nat

def assemble (input : Words) (crossed : Words6) (top : Nat) : Result :=
  let p0 := WordMultiplyAccumulate.product radix input.w0 input.w0
  let s1 := pairStep input.w1 p0.2 crossed.w0 crossed.w1
  let s2 := pairStep input.w2 s1.high crossed.w2 crossed.w3
  let s3 := lastStep input.w3 s2.high crossed.w4 crossed.w5 top
  ⟨⟨p0.1, s1.first, s1.second, s2.first⟩, ⟨s2.second, s3.first, s3.second, s3.high⟩, s3.carry⟩

theorem assembly_identity (input : Words) (crossed : Words6) (top : Nat)
    (within : bounded input) (crossBound : Bounded6 crossed) (topBound : top < radix) :
    bounded (assemble input crossed top).low ∧ bounded (assemble input crossed top).high ∧
      pack (assemble input crossed top).low + radix ^ 4 * pack (assemble input crossed top).high +
        radix ^ 8 * (assemble input crossed top).carry =
        input.w0 ^ 2 + radix ^ 2 * input.w1 ^ 2 + radix ^ 4 * input.w2 ^ 2 + radix ^ 6 * input.w3 ^ 2 +
        radix * pack6 crossed + radix ^ 7 * top := by
  let p0 := WordMultiplyAccumulate.product radix input.w0 input.w0
  let s1 := pairStep input.w1 p0.2 crossed.w0 crossed.w1
  let s2 := pairStep input.w2 s1.high crossed.w2 crossed.w3
  let s3 := lastStep input.w3 s2.high crossed.w4 crossed.w5 top
  have h0 := WordMultiplyAccumulate.product_identity radix input.w0 input.w0
  have b0 := WordMultiplyAccumulate.product_bounds radix input.w0 input.w0 (by decide) within.1 within.1
  have h1 := pair_contract input.w1 p0.2 crossed.w0 crossed.w1 within.2.1 b0.2 crossBound.1 crossBound.2.1
  have h2 := pair_contract input.w2 s1.high crossed.w2 crossed.w3 within.2.2.1 h1.1.2.2 crossBound.2.2.1 crossBound.2.2.2.1
  have h3 := last_contract input.w3 s2.high crossed.w4 crossed.w5 top within.2.2.2 h2.1.2.2
    crossBound.2.2.2.2.1 crossBound.2.2.2.2.2 topBound
  refine ⟨⟨b0.1, h1.1.1, h1.1.2.1, h2.1.1⟩, ⟨h2.1.2.1, h3.1.1, h3.1.2.1, h3.1.2.2⟩, ?_⟩
  change pack ⟨p0.1, s1.first, s1.second, s2.first⟩ +
    radix ^ 4 * pack ⟨s2.second, s3.first, s3.second, s3.high⟩ + radix ^ 8 * s3.carry = _
  unfold pack pack6
  linear_combination h0 + radix * h1.2.2 + radix ^ 3 * h2.2.2 + radix ^ 5 * h3.2.2

def square (input : Words) : Result :=
  let doubled := WordSquareDouble.double (cross input)
  assemble input doubled.1 doubled.2

theorem square_contract (input : Words) (within : bounded input) :
    bounded (square input).low ∧ bounded (square input).high ∧ (square input).carry = 0 ∧
      pack (square input).low + radix ^ 4 * pack (square input).high = pack input ^ 2 := by
  have crosses := cross_contract input within
  let doubled := WordSquareDouble.double (cross input)
  have doubling := double_contract (cross input) crosses.1
  have topBound : doubled.2 < radix := lt_of_le_of_lt doubling.2.1 (by decide : 1 < radix)
  have assembly := assembly_identity input doubled.1 doubled.2 within doubling.1 topBound
  have expansion := P256MontgomeryProduct.square_expansion input.w0 input.w1 input.w2 input.w3 radix
  have exactSquare : pack (square input).low + radix ^ 4 * pack (square input).high + radix ^ 8 * (square input).carry = pack input ^ 2 := by
    change pack (assemble input doubled.1 doubled.2).low + radix ^ 4 * pack (assemble input doubled.1 doubled.2).high +
      radix ^ 8 * (assemble input doubled.1 doubled.2).carry = pack input ^ 2
    have crossEq := crosses.2
    have doubleEq : pack6 doubled.1 + radix ^ 6 * doubled.2 = 2 * pack6 (cross input) := doubling.2.2
    have assembled := assembly.2.2
    unfold polynomial at crossEq
    unfold pack at assembled ⊢
    linear_combination assembled + radix * doubleEq + 2 * radix * crossEq - expansion
  have boundInput := pack_lt_radix_four input within
  have squareBound : pack input ^ 2 < radix ^ 8 := by
    have bound := P256MontgomeryProduct.product_bound (radix ^ 4) (pack input) (pack input) boundInput boundInput
    simpa only [pow_two, ← pow_add] using bound
  have final := P256MontgomeryFold.carry_zero (radix ^ 8)
    (pack (square input).low + radix ^ 4 * pack (square input).high) (square input).carry (pack input ^ 2)
    (by decide) squareBound exactSquare
  exact ⟨assembly.1, assembly.2.1, final⟩

end Cryptopals.WordSquareDiagonal

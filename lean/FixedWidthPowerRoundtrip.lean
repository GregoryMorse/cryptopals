import FixedWidthModularPermutation
import TwoPrimePowerRoundtrip

set_option autoImplicit false

/-! Relate manual modular exponentiation on integers to the corresponding
operation on canonical fixed-width byte blocks. -/
namespace Cryptopals.FixedWidthPowerRoundtrip

open FixedWidthUnsignedBytes FixedWidthModularPermutation ModularArithmetic
open FixedWidthRadixOrder63 (code)

def power {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (exponent : Nat) (block : ResidueBlock width modulus) : ResidueBlock width modulus :=
  let value := code 256 block.val.val
  (canonicalBlockEquiv width modulus fits).symm
    ⟨powMod value exponent modulus, powMod_bound value exponent modulus positive⟩

theorem power_value {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (exponent : Nat) (block : ResidueBlock width modulus) :
    code 256 (power fits positive exponent block).val.val = powMod (code 256 block.val.val) exponent modulus :=
  congrArg Fin.val ((canonicalBlockEquiv width modulus fits).apply_symm_apply _)

theorem encode_power {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (exponent : Nat) (block : ResidueBlock width modulus) :
    encode width (powMod (code 256 block.val.val) exponent modulus) =
      some (power fits positive exponent block).val.val := by
  let output := (power fits positive exponent block).val
  have shape := (valid_iff width output.val).mpr output.property
  have roundTrip := encode_decoded width output.val shape
  have decoded := (decode_some_iff width (code 256 output.val) output.val).mpr
    ⟨output.property.1, output.property.2, rfl⟩
  rw [decoded, Option.bind_some] at roundTrip
  simpa only [output, power_value] using roundTrip

theorem roundtrip_iff_residues {width modulus : Nat}
    (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus) (first second : Nat) :
    (∀ block : ResidueBlock width modulus, power fits positive second (power fits positive first block) = block) ↔
      ∀ value < modulus, powMod (powMod value first modulus) second modulus = value := by
  let representation := canonicalBlockEquiv width modulus fits
  constructor
  · intro roundtrip value bounded
    let block := representation.symm ⟨value, bounded⟩
    have readValue : code 256 block.val.val = value :=
      congrArg Fin.val (representation.apply_symm_apply ⟨value, bounded⟩)
    have numeric := congrArg (fun b : ResidueBlock width modulus => code 256 b.val.val) (roundtrip block)
    simpa only [power_value, readValue] using numeric
  · intro roundtrip block
    apply representation.injective
    apply Fin.ext
    change code 256 (power fits positive second (power fits positive first block)).val.val = code 256 block.val.val
    rw [power_value, power_value, roundtrip _ block.property]

theorem two_prime_roundtrip_iff {width p q : Nat} (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (first second : Nat) (firstPositive : 0 < first) (secondPositive : 0 < second) :
    (∀ block : ResidueBlock width (p * q),
      power fits (Nat.mul_pos hp.pos hq.pos) second (power fits (Nat.mul_pos hp.pos hq.pos) first block) = block) ↔
      first * second ≡ 1 [MOD (p - 1).lcm (q - 1)] :=
  (roundtrip_iff_residues fits (Nat.mul_pos hp.pos hq.pos) first second).trans
    (TwoPrimePowerRoundtrip.roundtrip_iff p q first second hp hq different firstPositive secondPositive)

def twoPrimePowerEquiv {width p q : Nat} (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (first second : Nat) (firstPositive : 0 < first) (secondPositive : 0 < second)
    (congruent : first * second ≡ 1 [MOD (p - 1).lcm (q - 1)]) :
    Equiv.Perm (ResidueBlock width (p * q)) where
  toFun := power fits (Nat.mul_pos hp.pos hq.pos) first
  invFun := power fits (Nat.mul_pos hp.pos hq.pos) second
  left_inv := (two_prime_roundtrip_iff fits hp hq different first second firstPositive secondPositive).mpr congruent
  right_inv := (two_prime_roundtrip_iff fits hp hq different second first secondPositive firstPositive).mpr
    (by rwa [Nat.mul_comm second first])

theorem repeated_prime_block_witness {width p exponent : Nat} (fits : p * p ≤ 256 ^ width)
    (hp : p.Prime) (nontrivial : 1 < exponent) :
    ∃ block : ResidueBlock width (p * p), code 256 block.val.val = p ∧
      power fits (Nat.mul_pos hp.pos hp.pos) exponent block ≠ block := by
  obtain ⟨within, moves⟩ := TwoPrimePowerRoundtrip.repeated_prime_fails p exponent hp nontrivial
  let representation := canonicalBlockEquiv width (p * p) fits
  let block := representation.symm ⟨p, within⟩
  have encoded : code 256 block.val.val = p :=
    congrArg Fin.val (representation.apply_symm_apply ⟨p, within⟩)
  refine ⟨block, encoded, ?_⟩
  intro fixed
  apply moves
  have numeric := congrArg (fun b : ResidueBlock width (p * p) => code 256 b.val.val) fixed
  simpa only [power_value, encoded] using numeric

end Cryptopals.FixedWidthPowerRoundtrip

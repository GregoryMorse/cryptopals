import FixedWidthPowerRoundtrip

set_option autoImplicit false

/-! The canonical representation of residues preserves products and powers.
Adding leading zero bytes changes only the representation width. -/
namespace Cryptopals.FixedWidthResidueArithmetic

open FixedWidthUnsignedBytes FixedWidthModularPermutation FixedWidthPowerRoundtrip
open FixedWidthRadixOrder63 (code digits)

private theorem block_eq_of_code_eq {width modulus : Nat} (fits : modulus ≤ 256 ^ width)
    {left right : ResidueBlock width modulus}
    (equal : code 256 left.val.val = code 256 right.val.val) : left = right :=
  (canonicalBlockEquiv width modulus fits).injective (Fin.ext equal)

private theorem encode_canonical {width modulus : Nat} (block : ResidueBlock width modulus) :
    encode width (code 256 block.val.val) = some block.val.val := by
  have shape := (valid_iff width block.val.val).mpr block.val.property
  have loop := encode_decoded width block.val.val shape
  have read := (decode_some_iff width (code 256 block.val.val) block.val.val).mpr
    ⟨block.val.property.1, block.val.property.2, rfl⟩
  rwa [read, Option.bind_some] at loop

def product {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (left right : ResidueBlock width modulus) : ResidueBlock width modulus :=
  let value := code 256 left.val.val * code 256 right.val.val
  (canonicalBlockEquiv width modulus fits).symm ⟨value % modulus, Nat.mod_lt _ positive⟩

theorem product_value {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (left right : ResidueBlock width modulus) :
    code 256 (product fits positive left right).val.val =
      (code 256 left.val.val * code 256 right.val.val) % modulus :=
  congrArg Fin.val ((canonicalBlockEquiv width modulus fits).apply_symm_apply _)

theorem encode_product {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (left right : ResidueBlock width modulus) :
    encode width ((code 256 left.val.val * code 256 right.val.val) % modulus) =
      some (product fits positive left right).val.val := by
  simpa only [product_value] using encode_canonical (product fits positive left right)

theorem product_residue {width modulus : Nat} [NeZero modulus]
    (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (left right : ResidueBlock width modulus) :
    residues width modulus fits (product fits positive left right) =
      residues width modulus fits left * residues width modulus fits right := by
  apply ZMod.val_injective modulus
  rw [ZMod.val_mul]
  simp only [residue_value, product_value]

theorem product_agrees_with_unit {width modulus : Nat} [NeZero modulus]
    (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    product fits positive ((residues width modulus fits).symm (unit : ZMod modulus)) block =
      multiply fits unit block := by
  apply (residues width modulus fits).injective
  rw [product_residue, Equiv.apply_symm_apply, multiply_residue]

theorem power_residue {width modulus : Nat} [NeZero modulus]
    (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (exponent : Nat) (block : ResidueBlock width modulus) :
    residues width modulus fits (power fits positive exponent block) =
      (residues width modulus fits block) ^ exponent := by
  apply ZMod.val_injective modulus
  rw [residue_value, power_value, ← residue_value fits block, ModularArithmetic.powMod_eq,
    ← ZMod.val_natCast, Nat.cast_pow, ZMod.natCast_zmod_val]

theorem power_product {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (exponent : Nat) (left right : ResidueBlock width modulus) :
    power fits positive exponent (product fits positive left right) =
      product fits positive (power fits positive exponent left) (power fits positive exponent right) := by
  apply block_eq_of_code_eq fits
  simp only [power_value, product_value, ModularArithmetic.reduced_base, ModularArithmetic.product_power]

theorem two_prime_power_event_count {width p q : Nat} (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (first second : Nat) (firstPositive : 0 < first) (secondPositive : 0 < second)
    (congruent : first * second ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (event : ResidueBlock width (p * q) → Prop) :
    Nat.card {block // event (power fits (Nat.mul_pos hp.pos hq.pos) first block)} =
      Nat.card {block // event block} := by
  let permutation := twoPrimePowerEquiv fits hp hq different first second firstPositive secondPositive congruent
  exact Nat.card_congr (permutation.subtypeEquiv fun _ => Iff.rfl)

theorem wider_fit {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (extra : Nat) :
    modulus ≤ 256 ^ (extra + width) := by
  have powerPositive : 1 ≤ (256 : Nat) ^ extra :=
    pow_pos (show 0 < (256 : Nat) by decide) extra
  apply fits.trans
  rw [Nat.pow_add]
  simpa only [Nat.one_mul] using Nat.mul_le_mul_right (256 ^ width) powerPositive

def zeroExtend {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (extra : Nat) :
    ResidueBlock width modulus ≃ ResidueBlock (extra + width) modulus :=
  (canonicalBlockEquiv width modulus fits).trans
    (canonicalBlockEquiv (extra + width) modulus (wider_fit fits extra)).symm

theorem zero_extend_value {width modulus : Nat} (fits : modulus ≤ 256 ^ width)
    (extra : Nat) (block : ResidueBlock width modulus) :
    code 256 (zeroExtend fits extra block).val.val = code 256 block.val.val :=
  congrArg Fin.val ((canonicalBlockEquiv (extra + width) modulus (wider_fit fits extra)).apply_symm_apply
    (canonicalBlockEquiv width modulus fits block))

theorem zero_extend_bytes {width modulus : Nat} (fits : modulus ≤ 256 ^ width)
    (extra : Nat) (block : ResidueBlock width modulus) :
    (zeroExtend fits extra block).val.val = List.replicate extra 0 ++ block.val.val := by
  have within := block.property.trans_le fits
  have originalDigits : digits 256 width (code 256 block.val.val) = block.val.val := by
    exact (congrArg (fun length => digits 256 length (code 256 block.val.val))
      block.val.property.1.symm).trans
      (digits_of_code 256 (by decide) block.val.val block.val.property.2)
  have encoded := encode_canonical (zeroExtend fits extra block)
  rw [zero_extend_value, encode_zero_extend width extra _ within, originalDigits] at encoded
  exact (Option.some.inj encoded).symm

theorem zero_extend_product {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (extra : Nat) (left right : ResidueBlock width modulus) :
    zeroExtend fits extra (product fits positive left right) =
      product (wider_fit fits extra) positive (zeroExtend fits extra left) (zeroExtend fits extra right) := by
  apply block_eq_of_code_eq (wider_fit fits extra)
  simp only [zero_extend_value, product_value]

theorem zero_extend_power {width modulus : Nat} (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (extra exponent : Nat) (block : ResidueBlock width modulus) :
    zeroExtend fits extra (power fits positive exponent block) =
      power (wider_fit fits extra) positive exponent (zeroExtend fits extra block) := by
  apply block_eq_of_code_eq (wider_fit fits extra)
  simp only [zero_extend_value, power_value]

end Cryptopals.FixedWidthResidueArithmetic

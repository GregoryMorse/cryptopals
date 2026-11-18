import FixedWidthUnsignedBytes
import Mathlib.Data.ZMod.Basic
import Mathlib.Algebra.Group.Units.Equiv

set_option autoImplicit false

/-! Multiplication by a unit on canonical fixed-width representations.
The represented residue may be any element of the ring. -/
namespace Cryptopals.FixedWidthModularPermutation

open FixedWidthUnsignedBytes
open FixedWidthRadixOrder63 (code)

abbrev ResidueBlock (width modulus : Nat) :=
  {block : Block width // code 256 block.val < modulus}

def residues (width modulus : Nat) [NeZero modulus] (fits : modulus ≤ 256 ^ width) :
    ResidueBlock width modulus ≃ ZMod modulus :=
  (canonicalBlockEquiv width modulus fits).trans (ZMod.finEquiv modulus).toEquiv

private theorem fin_equiv_val (modulus : Nat) [NeZero modulus] (value : Fin modulus) :
    (ZMod.finEquiv modulus value).val = value.val := by
  cases modulus with
  | zero => exact (NeZero.ne 0 rfl).elim
  | succ modulus => rfl

theorem residue_value {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (block : ResidueBlock width modulus) :
    (residues width modulus fits block).val = code 256 block.val.val :=
  fin_equiv_val modulus (canonicalBlockEquiv width modulus fits block)

def multiply {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) : Equiv.Perm (ResidueBlock width modulus) :=
  let representation := residues width modulus fits
  representation.trans (unit.mulLeft.trans representation.symm)

theorem multiply_residue {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    residues width modulus fits (multiply fits unit block) = (unit : ZMod modulus) * residues width modulus fits block := by
  simp [multiply]

theorem multiply_value {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    code 256 (multiply fits unit block).val.val = (unit.val.val * code 256 block.val.val) % modulus := by
  rw [← residue_value fits (multiply fits unit block), multiply_residue, ZMod.val_mul, residue_value]

theorem encode_multiply {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    encode width ((unit.val.val * code 256 block.val.val) % modulus) = some (multiply fits unit block).val.val := by
  let output := (multiply fits unit block).val
  have shape := (valid_iff width output.val).mpr output.property
  have roundTrip := encode_decoded width output.val shape
  have decoded := (decode_some_iff width (code 256 output.val) output.val).mpr
    ⟨output.property.1, output.property.2, rfl⟩
  rw [decoded, Option.bind_some] at roundTrip
  change encode width (code 256 (multiply fits unit block).val.val) = _ at roundTrip
  rw [multiply_value] at roundTrip
  exact roundTrip

theorem multiply_coprime_value {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (value : Nat) (coprime : Nat.Coprime value modulus) (block : ResidueBlock width modulus) :
    code 256 (multiply fits (ZMod.unitOfCoprime value coprime) block).val.val =
      (value * code 256 block.val.val) % modulus := by
  have represented : (ZMod.unitOfCoprime value coprime).val.val = value % modulus := by
    rw [ZMod.coe_unitOfCoprime, ZMod.val_natCast]
  rw [multiply_value, represented, Nat.mod_mul_mod]

theorem multiply_inverse {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    multiply fits unit⁻¹ (multiply fits unit block) = block := by
  apply (residues width modulus fits).injective
  rw [multiply_residue, multiply_residue]
  exact unit.inv_mul_cancel_left _

theorem multiply_preserves_unit_status {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    IsUnit (residues width modulus fits (multiply fits unit block)) ↔ IsUnit (residues width modulus fits block) := by
  rw [multiply_residue]
  constructor
  · intro scaled
    simpa only [unit.inv_mul_cancel_left] using (unit⁻¹).isUnit.mul scaled
  · exact unit.isUnit.mul

theorem multiply_event_count {width modulus : Nat} [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (unit : (ZMod modulus)ˣ) (event : ResidueBlock width modulus → Prop) :
    Nat.card {block // event (multiply fits unit block)} = Nat.card {block // event block} := by
  let permutation := multiply fits unit
  exact Nat.card_congr {
    toFun block := ⟨permutation block.val, block.property⟩
    invFun block := ⟨permutation.symm block.val, by
      change event (permutation (permutation.symm block.val))
      rw [permutation.apply_symm_apply]
      exact block.property⟩
    left_inv block := Subtype.ext (permutation.symm_apply_apply block.val)
    right_inv block := Subtype.ext (permutation.apply_symm_apply block.val) }

end Cryptopals.FixedWidthModularPermutation

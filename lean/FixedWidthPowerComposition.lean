import FixedWidthResidueArithmetic

set_option autoImplicit false

/-! Composition of unit multiplication, powers and canonical byte widths.
The block always represents an arbitrary residue of the ring. -/
namespace Cryptopals.FixedWidthPowerComposition

open FixedWidthUnsignedBytes FixedWidthModularPermutation
open FixedWidthPowerRoundtrip FixedWidthResidueArithmetic
open FixedWidthRadixOrder63 (code)

variable {width modulus p q : Nat}

theorem power_multiply [NeZero modulus] (fits : modulus ≤ 256 ^ width) (positive : 0 < modulus)
    (unit : (ZMod modulus)ˣ) (exponent : Nat) (block : ResidueBlock width modulus) :
    power fits positive exponent (multiply fits unit block) =
      multiply fits (unit ^ exponent) (power fits positive exponent block) := by
  apply (residues width modulus fits).injective
  rw [power_residue, multiply_residue, multiply_residue, power_residue, mul_pow, Units.val_pow_eq_pow_val]

theorem zero_extend_residue [NeZero modulus] (fits : modulus ≤ 256 ^ width) (extra : Nat)
    (block : ResidueBlock width modulus) :
    residues (extra + width) modulus (wider_fit fits extra) (zeroExtend fits extra block) =
      residues width modulus fits block := by
  apply ZMod.val_injective modulus
  rw [residue_value, residue_value, zero_extend_value]

theorem zero_extend_multiply [NeZero modulus] (fits : modulus ≤ 256 ^ width) (extra : Nat)
    (unit : (ZMod modulus)ˣ) (block : ResidueBlock width modulus) :
    zeroExtend fits extra (multiply fits unit block) =
      multiply (wider_fit fits extra) unit (zeroExtend fits extra block) := by
  apply (residues (extra + width) modulus (wider_fit fits extra)).injective
  rw [zero_extend_residue, multiply_residue, multiply_residue, zero_extend_residue]

theorem decode_extended_power_multiply [NeZero modulus] (fits : modulus ≤ 256 ^ width)
    (positive : 0 < modulus) (extra exponent : Nat) (unit : (ZMod modulus)ˣ)
    (block : ResidueBlock width modulus) :
    decode (extra + width)
      (List.replicate extra 0 ++ (multiply fits (unit ^ exponent) (power fits positive exponent block)).val.val) =
        some ((((unit : ZMod modulus) * residues width modulus fits block) ^ exponent).val) := by
  rw [← power_multiply fits positive unit exponent block]
  let output := power fits positive exponent (multiply fits unit block)
  change decode (extra + width) (List.replicate extra 0 ++ output.val.val) = _
  rw [← zero_extend_bytes fits extra output]
  apply (decode_some_iff _ _ _).mpr
  refine ⟨(zeroExtend fits extra output).val.property.1, (zeroExtend fits extra output).val.property.2, ?_⟩
  rw [zero_extend_value, ← residue_value fits output]
  change (residues width modulus fits (power fits positive exponent (multiply fits unit block))).val = _
  rw [power_residue, multiply_residue]

/-- The power permutation intertwines the two unit multiplications. The
equality is between equivalences and therefore includes their inverses. -/
theorem two_prime_commuting_equiv [NeZero (p * q)] (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) (first second : Nat)
    (firstPositive : 0 < first) (secondPositive : 0 < second)
    (inverseExponents : first * second ≡ 1 [MOD (p - 1).lcm (q - 1)]) (unit : (ZMod (p * q))ˣ) :
    let powerMap := twoPrimePowerEquiv fits hp hq distinct first second firstPositive secondPositive inverseExponents
    (multiply fits unit).trans powerMap = powerMap.trans (multiply fits (unit ^ first)) := by
  intro powerMap
  apply Equiv.ext
  intro block
  exact power_multiply fits (Nat.mul_pos hp.pos hq.pos) unit first block

theorem two_prime_widening_equiv (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) (first second extra : Nat)
    (firstPositive : 0 < first) (secondPositive : 0 < second)
    (inverseExponents : first * second ≡ 1 [MOD (p - 1).lcm (q - 1)]) :
    let powerMap := twoPrimePowerEquiv fits hp hq distinct first second firstPositive secondPositive inverseExponents
    let wideMap := twoPrimePowerEquiv (wider_fit fits extra) hp hq distinct
      first second firstPositive secondPositive inverseExponents
    powerMap.trans (zeroExtend fits extra) = (zeroExtend fits extra).trans wideMap := by
  intro powerMap wideMap
  apply Equiv.ext
  intro block
  exact zero_extend_power fits (Nat.mul_pos hp.pos hq.pos) extra first block

theorem composed_event_count [NeZero (p * q)] (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) (first second extra : Nat)
    (firstPositive : 0 < first) (secondPositive : 0 < second)
    (inverseExponents : first * second ≡ 1 [MOD (p - 1).lcm (q - 1)]) (unit : (ZMod (p * q))ˣ)
    (event : ResidueBlock (extra + width) (p * q) → Prop) :
    Nat.card {block // event (zeroExtend fits extra
      (multiply fits (unit ^ first) (power fits (Nat.mul_pos hp.pos hq.pos) first block)))} =
        Nat.card {block // event block} := by
  let powerMap := twoPrimePowerEquiv fits hp hq distinct first second firstPositive secondPositive inverseExponents
  let composed := powerMap.trans ((multiply fits (unit ^ first)).trans (zeroExtend fits extra))
  exact Nat.card_congr (composed.subtypeEquiv fun _ => Iff.rfl)

end Cryptopals.FixedWidthPowerComposition

import CyclicAffineFibers
import Mathlib.Data.Finset.Image
import Mathlib.Data.Fintype.Card
import Mathlib.Data.ZMod.Basic

/-! Multiplication on all canonical residues, including zero and nonunits. -/

namespace Cryptopals.CanonicalResidueMultiplication

variable (modulus : Nat) [NeZero modulus]

def scale (multiplier : Nat) (input : Fin modulus) : Fin modulus :=
  ⟨multiplier * input.val % modulus, Nat.mod_lt _ (Nat.pos_of_ne_zero (NeZero.ne modulus))⟩

def residue (input : Fin modulus) : ZMod modulus := input.val

omit [NeZero modulus] in
theorem residue_injective : Function.Injective (residue modulus) := by
  intro first second equal
  have values := congrArg ZMod.val equal
  exact Fin.ext (by simpa only [residue, ZMod.val_natCast_of_lt first.isLt,
    ZMod.val_natCast_of_lt second.isLt] using values)

theorem scale_residue (multiplier : Nat) (input : Fin modulus) :
    residue modulus (scale modulus multiplier input) =
      (multiplier : ZMod modulus) * residue modulus input := by
  change ((multiplier * input.val % modulus : Nat) : ZMod modulus) = _
  rw [← ZMod.val_natCast modulus (multiplier * input.val), ZMod.natCast_zmod_val, Nat.cast_mul]
  rfl

omit [NeZero modulus] in
private theorem nsmul_formula (multiplier input : Nat) :
    multiplier • (input • (1 : ZMod modulus)) = (multiplier : ZMod modulus) * (input : ZMod modulus) := by
  rw [nsmul_eq_mul, nsmul_eq_mul, mul_one]

private theorem scale_eq_iff (multiplier : Nat) (input target : Fin modulus) :
    scale modulus multiplier input = target ↔
      0 • (1 : ZMod modulus) + multiplier • (input.val • (1 : ZMod modulus)) =
        target.val • (1 : ZMod modulus) := by
  rw [zero_nsmul, zero_add, nsmul_formula, Nat.smul_one_eq_cast]
  constructor
  · intro equal
    have lifted := congrArg (residue modulus) equal
    rw [scale_residue] at lifted
    exact lifted
  · intro equal
    apply residue_injective modulus
    rw [scale_residue]
    exact equal

theorem same_output_iff (multiplier : Nat) (first second : Fin modulus) :
    scale modulus multiplier first = scale modulus multiplier second ↔
      first.val ≡ second.val [MOD modulus / modulus.gcd multiplier] := by
  have law := CyclicAffineFibers.affine_equal_iff (1 : ZMod modulus) 0 multiplier first.val second.val
  rw [ZMod.addOrderOf_one, zero_add, zero_add, nsmul_formula, nsmul_formula] at law
  constructor
  · intro equal
    have lifted := congrArg (residue modulus) equal
    rw [scale_residue, scale_residue] at lifted
    exact law.1 lifted
  · intro congruent
    apply residue_injective modulus
    rw [scale_residue, scale_residue]
    exact law.2 congruent

theorem fiber_card (multiplier : Nat) (target : Fin modulus) :
    Nat.card {input : Fin modulus // scale modulus multiplier input = target} =
      if modulus.gcd multiplier ∣ target.val then modulus.gcd multiplier else 0 := by
  have count := CyclicAffineFibers.point_equation_card (1 : ZMod modulus) 0 multiplier target.val
  simp only [ZMod.addOrderOf_one, Int.natCast_zero, sub_zero, Int.natCast_dvd_natCast] at count
  have transport := congrArg (fun order : Nat =>
    Nat.card {coordinate : Fin order //
      0 • (1 : ZMod modulus) + multiplier • (coordinate.val • (1 : ZMod modulus)) =
        target.val • (1 : ZMod modulus)}) (ZMod.addOrderOf_one modulus).symm
  exact (Nat.card_congr (Equiv.subtypeEquivRight (fun input : Fin modulus =>
    scale_eq_iff modulus multiplier input target))).trans (transport.trans count)

theorem image_iff (multiplier : Nat) (target : Fin modulus) :
    (∃ input : Fin modulus, scale modulus multiplier input = target) ↔
      modulus.gcd multiplier ∣ target.val := by
  have exists_iff_count : (∃ input : Fin modulus, scale modulus multiplier input = target) ↔
      0 < Nat.card {input : Fin modulus // scale modulus multiplier input = target} := by
    rw [Nat.card_eq_fintype_card, Fintype.card_pos_iff]
    exact ⟨fun ⟨input, equal⟩ => ⟨⟨input, equal⟩⟩, fun ⟨input⟩ => ⟨input.val, input.property⟩⟩
  rw [exists_iff_count, fiber_card]
  by_cases divisible : modulus.gcd multiplier ∣ target.val
  · rw [ite_eq_left divisible]
    exact iff_of_true (Nat.gcd_pos_of_pos_left multiplier (Nat.pos_of_ne_zero (NeZero.ne modulus))) divisible
  · rw [ite_eq_right divisible]
    exact iff_of_false (Nat.lt_irrefl _) divisible

theorem image_card (multiplier : Nat) :
    (Finset.univ.image (scale modulus multiplier)).card = modulus / modulus.gcd multiplier := by
  let divisor := modulus.gcd multiplier
  let period := modulus / divisor
  have positive : 0 < divisor := Nat.gcd_pos_of_pos_left multiplier (Nat.pos_of_ne_zero (NeZero.ne modulus))
  have product : divisor * period = modulus := Nat.mul_div_cancel_left' (Nat.gcd_dvd_left _ _)
  have count := CyclicAffineFibers.congruence_fiber_card divisor period 0 positive
  rw [product] at count
  rw [← Fintype.card_coe, ← Nat.card_eq_fintype_card]
  refine (Nat.card_congr (Equiv.subtypeEquivRight (fun target : Fin modulus => ?_))).trans count
  simp only [Finset.mem_image, Finset.mem_univ, true_and, image_iff, Nat.ModEq, Nat.zero_mod,
    Nat.dvd_iff_mod_eq_zero, divisor]

theorem nonunit_collision (multiplier : Nat) (notUnit : ¬ modulus.Coprime multiplier) :
    ∃ first second : Fin modulus, first ≠ second ∧
      scale modulus multiplier first = scale modulus multiplier second := by
  let divisor := modulus.gcd multiplier
  let period := modulus / divisor
  have positive : 0 < modulus := Nat.pos_of_ne_zero (NeZero.ne modulus)
  have divisorPositive : 0 < divisor := Nat.gcd_pos_of_pos_left multiplier positive
  have aboveOne : 1 < divisor := by
    change divisor ≠ 1 at notUnit
    omega
  have product : period * divisor = modulus := Nat.div_mul_cancel (Nat.gcd_dvd_left _ _)
  have periodPositive : 0 < period := by
    by_contra! notPositive
    simp only [Nat.eq_zero_of_le_zero notPositive, Nat.zero_mul] at product
    exact positive.ne' product.symm
  have periodBound : period < modulus := by
    have smaller := Nat.mul_lt_mul_of_pos_left aboveOne periodPositive
    simpa only [Nat.mul_one, product] using smaller
  let first : Fin modulus := ⟨0, positive⟩
  let second : Fin modulus := ⟨period, periodBound⟩
  refine ⟨first, second, ?_, (same_output_iff modulus multiplier first second).2 ?_⟩
  · intro same
    exact periodPositive.ne' (congrArg Fin.val same).symm
  · change 0 % period = period % period
    rw [Nat.zero_mod, Nat.mod_self]

theorem scale_injective_iff (multiplier : Nat) :
    Function.Injective (scale modulus multiplier) ↔ modulus.Coprime multiplier := by
  constructor
  · intro injective
    by_contra notUnit
    obtain ⟨first, second, different, equal⟩ := nonunit_collision modulus multiplier notUnit
    exact different (injective equal)
  · intro unit first second equal
    have same := (same_output_iff modulus multiplier first second).1 equal
    rw [unit, Nat.div_one] at same
    exact Fin.ext (by simpa only [Nat.ModEq, Nat.mod_eq_of_lt first.isLt, Nat.mod_eq_of_lt second.isLt] using same)

theorem scale_bijective_iff (multiplier : Nat) :
    Function.Bijective (scale modulus multiplier) ↔ modulus.Coprime multiplier :=
  Finite.injective_iff_bijective.symm.trans (scale_injective_iff modulus multiplier)

omit [NeZero modulus] in
theorem inverse_exists_iff (multiplier : Nat) :
    (∃ inverse : ZMod modulus, (multiplier : ZMod modulus) * inverse = 1) ↔
      modulus.Coprime multiplier := by
  constructor
  · rintro ⟨inverse, equal⟩
    exact ((ZMod.isUnit_iff_coprime multiplier modulus).1 (IsUnit.of_mul_eq_one inverse equal)).symm
  · intro coprime
    exact ⟨(multiplier : ZMod modulus)⁻¹, ZMod.coe_mul_inv_eq_one multiplier coprime.symm⟩

theorem factor_counterexample (firstFactor secondFactor : Nat) (firstLarge : 1 < firstFactor)
    (secondPositive : 0 < secondFactor) :
    0 < secondFactor ∧ secondFactor < firstFactor * secondFactor ∧
      (firstFactor * 0) % (firstFactor * secondFactor) =
        (firstFactor * secondFactor) % (firstFactor * secondFactor) := by
  have smaller := Nat.mul_lt_mul_of_pos_right firstLarge secondPositive
  exact ⟨secondPositive, by simpa only [Nat.one_mul] using smaller, by simp⟩

end Cryptopals.CanonicalResidueMultiplication

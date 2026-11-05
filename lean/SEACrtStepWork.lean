import SEAFieldInverseWork
import SEAControllerCompositeInverse59

set_option autoImplicit false
set_option Elab.async false

/-! Actual manual SEA CRT update, including composite accumulated inputs,
signed unreduced differences/products, both host normalization schedules
and failed inversions. No successful-inverse premise enters its price. -/
namespace Cryptopals.SEACrtStepWork

open SchoofCrtStepWork SEAFieldScalarWork

abbrev State := Int × Nat

structure Report where
  result : Option State
  work : Nat

def arithmetic (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue inv : Int) : State :=
  let q := normalize csharp ell ((residue - trace) * inv)
  (normalize csharp (modulus * ell) (trace + (modulus : Int) * q), modulus * ell)

def arithmeticCost (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue inv : Int) : Nat :=
  let delta := residue - trace
  let product := delta * inv
  let q := normalize csharp ell product
  let scaled := (modulus : Int) * q
  charge residue trace + charge delta inv +
    normalizeCost csharp ell product + charge modulus q + charge trace scaled +
    normalizeCost csharp (modulus * ell) (trace + scaled) + 8

def arithmeticBudget (bits : Nat) : Nat := 12 * (2 * (4 * bits + 4) + 1)^2 + 20

def compute (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue : Int) : Report :=
  let checked := SEAFieldInverseWork.compute csharp ell modulus
  let paid := charge modulus ell + checked.work
  match checked.value with
  | none => ⟨none, paid + 1⟩
  | some inv => ⟨some (arithmetic csharp trace modulus ell residue inv),
      paid + arithmeticCost csharp trace modulus ell residue inv + 3⟩

def budget (ell bits : Nat) : Nat := SEAFieldInverseWork.budget ell bits + arithmeticBudget bits + 3

theorem arithmetic_value (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue inv : Int)
    (modulusPositive : 0 < modulus) (ellPositive : 0 < ell) :
    arithmetic csharp trace modulus ell residue inv =
      (SchoofTraceCRT.crtStep trace modulus ell residue inv, modulus * ell) := by
  unfold arithmetic SchoofTraceCRT.crtStep
  rw [normalize_exact csharp ell ellPositive]
  dsimp only
  rw [normalize_exact csharp (modulus * ell) (Nat.mul_pos modulusPositive ellPositive)]
  simp only [Nat.cast_mul]

theorem arithmetic_canonical (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue inv : Int)
    (modulusPositive : 0 < modulus) (ellPositive : 0 < ell) :
    0 ≤ (arithmetic csharp trace modulus ell residue inv).1 ∧
      (arithmetic csharp trace modulus ell residue inv).1 < (modulus * ell : Nat) :=
  normalize_canonical csharp (modulus * ell) (Nat.mul_pos modulusPositive ellPositive) _

theorem arithmetic_complete_cost (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue inv : Int)
    (modulusPositive : 0 < modulus) (ellPositive : 0 < ell) (bits : Nat)
    (traceBits : trace.natAbs.size ≤ bits) (modulusBits : modulus.size ≤ bits)
    (ellBits : ell.size ≤ bits) (residueBits : residue.natAbs.size ≤ bits)
    (inverseBits : inv.natAbs.size ≤ bits) :
    charge modulus ell + arithmeticCost csharp trace modulus ell residue inv ≤ arithmeticBudget bits := by
  have deltaBits := sum_bits residue (-trace) bits residueBits (by simpa only [Int.natAbs_neg] using traceBits)
  have delta : (residue - trace).natAbs.size ≤ bits + 1 := by simpa only [sub_eq_add_neg] using deltaBits
  have product := signed_product_bits (residue - trace) inv (bits + 1) bits delta inverseBits
  have q := normalize_canonical csharp ell ellPositive ((residue - trace) * inv)
  have qBits := canonical_bits _ ell bits q ellBits
  have period := product_bits modulus ell bits bits modulusBits ellBits
  have scaled := signed_product_bits (modulus : Int) (normalize csharp ell ((residue - trace) * inv)) bits bits
    (by simpa only [Int.natAbs_natCast] using modulusBits) qBits
  have total := sum_bits trace ((modulus : Int) * normalize csharp ell ((residue - trace) * inv)) (2 * bits)
    (by omega) (by omega)
  let cap := 4 * bits + 4
  have first := charge_bound modulus ell cap
    (by simp only [Int.natAbs_natCast]; dsimp only [cap]; omega)
    (by simp only [Int.natAbs_natCast]; dsimp only [cap]; omega)
  have second := charge_bound residue trace cap (by dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  have third := charge_bound (residue - trace) inv cap (by dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  have fourth := charge_bound modulus (normalize csharp ell ((residue - trace) * inv)) cap
    (by simp only [Int.natAbs_natCast]; dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  have fifth := charge_bound trace ((modulus : Int) * normalize csharp ell ((residue - trace) * inv)) cap
    (by dsimp only [cap]; omega) (by dsimp only [cap]; omega)
  have inner := normalize_complete_cost csharp ell (2 * bits + 1) ellPositive ((residue - trace) * inv) (by omega)
  have outer := normalize_complete_cost csharp (modulus * ell) (2 * bits + 1)
    (Nat.mul_pos modulusPositive ellPositive)
    (trace + (modulus : Int) * normalize csharp ell ((residue - trace) * inv)) (by omega)
  have innerBudget : normalizeBudget ell (2 * bits + 1) ≤ 3 * (2 * cap + 1)^2 + 5 := by
    have width : (2 * bits + 1) + ell.size + 1 ≤ cap := by dsimp only [cap]; omega
    unfold normalizeBudget
    exact Nat.add_le_add_right (Nat.mul_le_mul_left 3
      (Nat.pow_le_pow_left (Nat.add_le_add_right (Nat.mul_le_mul_left 2 width) 1) 2)) 5
  have outerBudget : normalizeBudget (modulus * ell) (2 * bits + 1) ≤ 3 * (2 * cap + 1)^2 + 5 := by
    have width : (2 * bits + 1) + (modulus * ell).size + 1 ≤ cap := by dsimp only [cap]; omega
    unfold normalizeBudget
    exact Nat.add_le_add_right (Nat.mul_le_mul_left 3
      (Nat.pow_le_pow_left (Nat.add_le_add_right (Nat.mul_le_mul_left 2 width) 1) 2)) 5
  change _ ≤ 12 * (2 * cap + 1)^2 + 20
  unfold arithmeticCost
  dsimp only
  omega

theorem complete_cost (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue : Int)
    (modulusPositive : 0 < modulus) (bits : Nat) (traceBits : trace.natAbs.size ≤ bits)
    (modulusBits : modulus.size ≤ bits) (ellBits : ell.size ≤ bits) (residueBits : residue.natAbs.size ≤ bits) :
    (compute csharp trace modulus ell residue).work ≤ budget ell bits := by
  have checked := SEAFieldInverseWork.complete_cost csharp ell bits (modulus : Int)
    (by simpa only [Int.natAbs_natCast] using modulusBits)
  have initial := charge_bound modulus ell bits
    (by simpa only [Int.natAbs_natCast] using modulusBits)
    (by simpa only [Int.natAbs_natCast] using ellBits)
  have widened := Nat.pow_le_pow_left (by omega : 2 * bits + 1 ≤ 2 * (4 * bits + 4) + 1) 2
  have initialBudget : charge modulus ell ≤ arithmeticBudget bits := by
    unfold arithmeticBudget
    omega
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · rename_i inv returned
    have canonical := SEAFieldInverseWork.returned_canonical csharp ell modulus inv returned
    have inverseBits := canonical_bits inv ell bits canonical.2 ellBits
    have arithmetic := arithmetic_complete_cost csharp trace modulus ell residue inv modulusPositive (by omega)
      bits traceBits modulusBits ellBits residueBits inverseBits
    dsimp only [budget]
    omega

theorem returned_canonical (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue : Int)
    (modulusPositive : 0 < modulus) (state : State)
    (returned : (compute csharp trace modulus ell residue).result = some state) :
    state.2 = modulus * ell ∧ 0 ≤ state.1 ∧ state.1 < state.2 := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i inv found
    have exactState := Option.some.inj returned
    have inverseDomain := SEAFieldInverseWork.returned_canonical csharp ell modulus inv found
    have canonical := arithmetic_canonical csharp trace modulus ell residue inv modulusPositive (by omega)
    rw [← exactState]
    exact ⟨rfl, canonical⟩

theorem ready_result (csharp : Bool) (trace : Int) (modulus ell : Nat) (residue : Int)
    (large : 1 < ell) (modulusPositive : 0 < modulus) (coprime : modulus.Coprime ell) :
    (compute csharp trace modulus ell residue).result =
      some (SchoofTraceCRT.crtStep trace modulus ell residue
        (SEAControllerCompositeInverse59.inverse modulus ell), modulus * ell) := by
  obtain ⟨inv, found, _⟩ := SEAControllerCompositeInverse59.manual_inverse_nat_coprime ell modulus coprime
  have manual : SchoofIntBridge.manualInverseInt ell (modulus : Int) = some inv :=
    (SchoofCrtInverseWork.inverse_eq_manual_int modulus ell).symm.trans
      ((SchoofCrtInverseWork.inverse_eq_manual_nat modulus ell).trans found)
  have checked : (SEAFieldInverseWork.compute csharp ell modulus).value = some inv := by
    rw [SEAFieldInverseWork.source_refinement, ite_eq_right (by omega), manual]
  have extracted : SEAControllerCompositeInverse59.inverse modulus ell = inv := by
    simp only [SEAControllerCompositeInverse59.inverse, Int.toNat_natCast, found, Option.getD_some]
  simp only [compute, checked]
  rw [arithmetic_value csharp trace modulus ell residue inv modulusPositive (by omega), extracted]

theorem host_agreement (trace : Int) (modulus ell : Nat) (residue : Int)
    (modulusPositive : 0 < modulus) :
    (compute false trace modulus ell residue).result = (compute true trace modulus ell residue).result := by
  have inv := SEAFieldInverseWork.host_agreement ell modulus
  unfold compute
  dsimp only
  rw [inv]
  cases found : (SEAFieldInverseWork.compute true ell modulus).value with
  | none => rfl
  | some value =>
      have domain := SEAFieldInverseWork.returned_canonical true ell modulus value found
      dsimp only
      rw [arithmetic_value false trace modulus ell residue value modulusPositive (by omega),
        arithmetic_value true trace modulus ell residue value modulusPositive (by omega)]

end Cryptopals.SEACrtStepWork

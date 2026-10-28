import SEAFieldInverseWork

set_option autoImplicit false

/-! Scalar division is an attempted manual inverse followed by the actual
unreduced product and conditional signed normalization. Inverse rejection
keeps its complete cost. No inverse or runtime-success oracle is assumed. -/
namespace Cryptopals.SEAFieldDivisionWork

open SchoofCrtStepWork SEAFieldScalarWork

def compute (csharp : Bool) (p : Nat) (left right : Int) : SEAFieldInverseWork.Report :=
  let inverse := SEAFieldInverseWork.compute csharp p right
  match inverse.value with
  | none => ⟨none,inverse.work+2⟩
  | some value =>
      let product := SEAFieldScalarWork.compute csharp p .mul left value
      ⟨some product.value,inverse.work+product.work+4⟩

def budget (p leftBits rightBits : Nat) : Nat :=
  SEAFieldInverseWork.budget p rightBits+
    SEAFieldScalarWork.budget p (max leftBits p.size)+4

theorem complete_cost (csharp : Bool) (p leftBits rightBits : Nat) (left right : Int)
    (hl : left.natAbs.size ≤ leftBits) (hr : right.natAbs.size ≤ rightBits) :
    (compute csharp p left right).work ≤ budget p leftBits rightBits := by
  have inverse := SEAFieldInverseWork.complete_cost csharp p rightBits right hr
  unfold compute
  dsimp only
  split
  · dsimp only
    unfold budget
    omega
  next value returned =>
    have canonical := SEAFieldInverseWork.returned_canonical csharp p right value returned
    have output := SEAFieldInverseWork.returned_bits csharp p right value returned
    have product := SEAFieldScalarWork.complete_cost csharp p (max leftBits p.size)
      (by omega) .mul left value (hl.trans (Nat.le_max_left _ _))
      (output.trans (Nat.le_max_right _ _))
    dsimp only
    unfold budget
    omega

theorem succeeds_iff_inverse (csharp : Bool) (p : Nat) (left right : Int) :
    (compute csharp p left right).value.isSome=
      (SEAFieldInverseWork.compute csharp p right).value.isSome := by
  unfold compute
  dsimp only
  split <;> simp_all only [Option.isSome_none,Option.isSome_some]

theorem success_iff (csharp : Bool) (p : Nat) (left right : Int) :
    (compute csharp p left right).value.isSome=true ↔
      1 < p ∧ Nat.Coprime (right % (p : Int)).toNat p := by
  rw [succeeds_iff_inverse,SEAFieldInverseWork.success_iff]

theorem rejection_exact_cost (csharp : Bool) (p : Nat) (left right : Int)
    (rejected : (SEAFieldInverseWork.compute csharp p right).value=none) :
    compute csharp p left right=
      ⟨none,(SEAFieldInverseWork.compute csharp p right).work+2⟩ := by
  simp only [compute,rejected]

theorem returned_product (csharp : Bool) (p : Nat) (left right result : Int)
    (returned : (compute csharp p left right).value=some result) :
    ∃ inverse, (SEAFieldInverseWork.compute csharp p right).value=some inverse ∧
      (SEAFieldScalarWork.compute csharp p .mul left inverse).value=result := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · contradiction
  next inverse found => exact ⟨inverse,found,Option.some.inj returned⟩

theorem returned_canonical (csharp : Bool) (p : Nat) (left right result : Int)
    (returned : (compute csharp p left right).value=some result) :
    1 < p ∧ 0 ≤ result ∧ result < (p : Int) := by
  obtain ⟨inverse,found,equal⟩ := returned_product csharp p left right result returned
  have domain := SEAFieldInverseWork.returned_canonical csharp p right inverse found
  rw [← equal]
  exact ⟨domain.1,SEAFieldScalarWork.result_canonical csharp p (by omega) .mul left inverse⟩

theorem returned_bits (csharp : Bool) (p : Nat) (left right result : Int)
    (returned : (compute csharp p left right).value=some result) :
    result.natAbs.size ≤ p.size :=
  canonical_bits result p p.size (returned_canonical csharp p left right result returned).2 (Nat.le_refl _)

theorem host_agreement (p : Nat) (left right : Int) :
    (compute false p left right).value=(compute true p left right).value := by
  have inverse := SEAFieldInverseWork.host_agreement p right
  unfold compute
  dsimp only
  rw [inverse]
  split
  · rfl
  next value returned =>
    have domain := SEAFieldInverseWork.returned_canonical true p right value returned
    exact congrArg some (SEAFieldScalarWork.operation_host_agreement p (by omega) .mul left value)

theorem returned_field (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (left right result : Int) (returned : (compute csharp p left right).value=some result) :
    (result : ZMod p)=(left : ZMod p)/(right : ZMod p) := by
  obtain ⟨inverse,found,equal⟩ := returned_product csharp p left right result returned
  rw [← equal,SEAFieldScalarWork.result_field csharp p (Fact.out : Nat.Prime p).pos]
  simp only [SEAFieldScalarWork.raw,Int.cast_mul]
  rw [SEAFieldInverseWork.returned_field_inverse csharp p right inverse found,div_eq_mul_inv]

theorem prime_total (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : Int) :
    (compute csharp p left right).value.isSome=true ↔ (right : ZMod p) ≠ 0 := by
  rw [succeeds_iff_inverse]
  by_cases zero : (right : ZMod p)=0
  · simp only [SEAFieldInverseWork.prime_zero_rejects csharp p right zero,Option.isSome_none,
      Bool.false_eq_true,false_iff,not_not]
    exact zero
  · obtain ⟨result,found,_⟩ := SEAFieldInverseWork.prime_success csharp p right zero
    simp only [found,Option.isSome_some,true_iff]
    exact zero

end Cryptopals.SEAFieldDivisionWork

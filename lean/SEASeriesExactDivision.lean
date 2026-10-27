import SEASeriesReductionWork

set_option autoImplicit false

/-! Exact integer division in the series coefficient ring. The two signed
quotient/remainder conventions remain distinct until the exactness guard
has accepted. Rejected divisions retain their complete arithmetic cost. -/
namespace Cryptopals.SEASeriesExactDivision

open SchoofCrtStepWork

def quotient (csharp : Bool) (value : Int) (divisor : Nat) : Int :=
  if csharp then value.tdiv divisor else value / divisor

def remainder (csharp : Bool) (value : Int) (divisor : Nat) : Int :=
  if csharp then value.tmod divisor else value % divisor

def compute (csharp : Bool) (value : Int) (divisor : Nat) : Option Int :=
  if remainder csharp value divisor = 0 then some (quotient csharp value divisor) else none

def cost (csharp : Bool) (value : Int) (divisor : Nat) : Nat :=
  2 * charge value divisor + charge (remainder csharp value divisor) 0 + 10

def budget (inputBits divisorBits : Nat) : Nat :=
  3 * (2 * (inputBits + divisorBits) + 1) ^ 2 + 10

theorem remainder_zero_iff (csharp : Bool) (value : Int) (divisor : Nat) :
    remainder csharp value divisor = 0 ↔ (divisor : Int) ∣ value := by
  cases csharp
  · exact Int.dvd_iff_emod_eq_zero.symm
  · exact Int.dvd_iff_tmod_eq_zero.symm

theorem quotient_exact (csharp : Bool) (value : Int) (divisor : Nat)
    (exactDivision : (divisor : Int) ∣ value) : quotient csharp value divisor = value / divisor := by
  cases csharp
  · rfl
  · exact Int.tdiv_eq_ediv_of_dvd exactDivision

theorem compute_eq_some_iff (csharp : Bool) (value : Int) (divisor : Nat) (answer : Int) :
    compute csharp value divisor = some answer ↔
      (divisor : Int) ∣ value ∧ answer = value / divisor := by
  by_cases exactDivision : (divisor : Int) ∣ value
  · simp only [compute, (remainder_zero_iff csharp value divisor).mpr exactDivision, ite_true,
      quotient_exact csharp value divisor exactDivision, Option.some.injEq, exactDivision, true_and]
    exact eq_comm
  · have rejected := mt (remainder_zero_iff csharp value divisor).mp exactDivision
    simp only [compute, rejected, ite_false, reduceCtorEq, exactDivision, false_and]

theorem rejected_iff (csharp : Bool) (value : Int) (divisor : Nat) :
    compute csharp value divisor = none ↔ ¬(divisor : Int) ∣ value := by
  by_cases exactDivision : (divisor : Int) ∣ value
  · have guard := (remainder_zero_iff csharp value divisor).mpr exactDivision
    simp only [compute,guard,ite_true,reduceCtorEq,exactDivision,not_true_eq_false]
  · have guard := mt (remainder_zero_iff csharp value divisor).mp exactDivision
    simp only [compute,guard,ite_false,exactDivision,not_false_eq_true]

theorem host_agreement (value : Int) (divisor : Nat) :
    compute true value divisor = compute false value divisor := by
  by_cases exactDivision : (divisor : Int) ∣ value
  · have left := (compute_eq_some_iff true value divisor (value / divisor)).mpr ⟨exactDivision,rfl⟩
    have right := (compute_eq_some_iff false value divisor (value / divisor)).mpr ⟨exactDivision,rfl⟩
    exact left.trans right.symm
  · rw [(rejected_iff true value divisor).mpr exactDivision,
      (rejected_iff false value divisor).mpr exactDivision]

theorem returned_product (csharp : Bool) (value : Int) (divisor : Nat) (answer : Int)
    (returned : compute csharp value divisor = some answer) : answer * (divisor : Int) = value := by
  obtain ⟨exactDivision,rfl⟩ := (compute_eq_some_iff csharp value divisor answer).mp returned
  exact Int.ediv_mul_cancel exactDivision

theorem quotient_bits (csharp : Bool) (value : Int) (divisor inputBits : Nat)
    (bounded : value.natAbs.size ≤ inputBits) :
    (quotient csharp value divisor).natAbs.size ≤ inputBits := by
  cases csharp
  · exact (Nat.size_le_size (Int.natAbs_ediv_le_natAbs value divisor)).trans bounded
  · exact (Nat.size_le_size (Int.natAbs_tdiv_le_natAbs value divisor)).trans bounded

theorem remainder_bits (csharp : Bool) (value : Int) (divisor : Nat) (positive : 0 < divisor) :
    (remainder csharp value divisor).natAbs.size ≤ divisor.size := by
  cases csharp
  · exact canonical_bits _ divisor divisor.size
      ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ (by omega)⟩ (le_refl _)
  · exact SEASeriesReductionWork.signed_remainder_bits value divisor positive

theorem returned_bits (csharp : Bool) (value : Int) (divisor inputBits : Nat) (answer : Int)
    (bounded : value.natAbs.size ≤ inputBits) (returned : compute csharp value divisor = some answer) :
    answer.natAbs.size ≤ inputBits := by
  obtain ⟨exactDivision,rfl⟩ := (compute_eq_some_iff csharp value divisor answer).mp returned
  exact quotient_bits false value divisor inputBits bounded

theorem complete_cost (csharp : Bool) (value : Int) (divisor inputBits divisorBits : Nat)
    (positive : 0 < divisor) (bounded : value.natAbs.size ≤ inputBits) (hd : divisor.size ≤ divisorBits) :
    cost csharp value divisor ≤ budget inputBits divisorBits := by
  have rb := remainder_bits csharp value divisor positive
  have first := charge_bound value divisor (inputBits+divisorBits) (by omega)
    (by simpa only [Int.natAbs_natCast] using (show divisor.size ≤ inputBits+divisorBits by omega))
  have last := charge_bound (remainder csharp value divisor) 0 (inputBits+divisorBits) (by omega) (by simp)
  unfold cost budget
  omega

theorem zero_accepted (csharp : Bool) (divisor : Nat) : compute csharp 0 divisor = some 0 := by
  apply (compute_eq_some_iff csharp 0 divisor 0).mpr
  exact ⟨dvd_zero _,by simp⟩

end Cryptopals.SEASeriesExactDivision

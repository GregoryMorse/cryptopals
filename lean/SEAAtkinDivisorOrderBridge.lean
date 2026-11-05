import SEAAtkinDivisorWork
import SEAAtkinDivisorMeaning
import SEAAtkinMatrixGuardMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The actual divisor list discharges the quantified PGL-order test.
Its entries and quotient exponents have derived original-input bounds.
Finite-list traversal and the full candidate scan are composed later. -/
namespace Cryptopals.SEAAtkinDivisorOrderBridge

open SEAAtkinDivisorPrograms

theorem member_domain (csharp : Bool) (value q : Nat) (positive : 0<value)
    (member : q∈(compute csharp value).factors) :
    q.Prime ∧ 2≤q ∧ q≤value ∧ q∣value ∧ 0<value/q ∧ (value/q).size≤value.size := by
  have selected := (SEAAtkinDivisorMeaning.membership csharp value q positive).mp member
  have bound := Nat.le_of_dvd positive selected.2
  exact ⟨selected.1,selected.1.two_le,bound,selected.2,Nat.div_pos bound selected.1.pos,
    Nat.size_le_size (Nat.div_le_self value q)⟩

theorem exact_projective_order (host csharp : Bool) (p order : Nat) [Fact (Nat.Prime p)] (positive : 0<order)
    (base : SEAAtkinMatrixWork.Value) (invertible : (SEAAtkinMatrixMeaning.denote p base).det≠0) :
    ((SEAAtkinScalarPowerWork.compute host p base order).value=true ∧
      ∀ q∈(compute csharp order).factors,(SEAAtkinScalarPowerWork.compute host p base (order/q)).value≠true) ↔
        SEAAtkinCompanion.HasProjectiveOrder (SEAAtkinMatrixMeaning.denote p base) order := by
  rw [SEAAtkinDivisorMeaning.all_prime_divisors_iff csharp order positive]
  exact SEAAtkinMatrixGuardMeaning.projective_test_exact host p order positive base invertible

theorem complete_correctness (csharp : Bool) (value : Nat) :
    (compute csharp value).work≤SEAAtkinDivisorWork.budget value ∧
      (compute csharp value).factors.Pairwise (·<·) ∧ (compute csharp value).factors.Nodup ∧
      (compute csharp value).factors.length≤value.size-1 ∧ (compute csharp value).divisions≤value.size-1 ∧
      (0<value→∀ q : Nat,q∈(compute csharp value).factors ↔ q.Prime ∧ q∣value) :=
  ⟨SEAAtkinDivisorWork.complete_cost csharp value,SEAAtkinDivisorMeaning.ordered csharp value,
    SEAAtkinDivisorMeaning.nodup csharp value,SEAAtkinDivisorCounts.output_bound csharp value,
    SEAAtkinDivisorCounts.division_bound csharp value,fun positive q => SEAAtkinDivisorMeaning.membership csharp value q positive⟩

end Cryptopals.SEAAtkinDivisorOrderBridge

import SEAAtkinDivisorPrograms
import SEAAtkinManualDivisors
import Mathlib.Data.List.Sort

set_option autoImplicit false
set_option Elab.async false

/-! Complete prime membership, strict order and literal list refinement
of the actually shrinking trial scan, including its last residual. -/
namespace Cryptopals.SEAAtkinDivisorMeaning

open SEAAtkinDivisorPrograms SEAAtkinDivisorInvariant SEAAtkinDivisorPrices

def Correct (divisor value : Nat) (factors : List Nat) : Prop :=
  (∀ q : Nat,q∈factors ↔ q.Prime ∧ q∣value) ∧
    factors.Pairwise (·<·) ∧ ∀ q∈factors,divisor≤q

theorem weaken (left right value : Nat) (factors : List Nat) (le : left≤right)
    (correct : Correct right value factors) : Correct left value factors :=
  ⟨correct.1,correct.2.1,fun q member => le.trans (correct.2.2 q member)⟩

theorem terminal (divisor value : Nat) (positive : 0<value) (rough : Rough divisor value)
    (stopped : value<divisor*divisor) : Correct divisor value (if 1<value then [value] else []) := by
  by_cases large : 1<value
  · rw [ite_eq_left large]
    have prime := final_prime divisor value large rough stopped
    refine ⟨?_,by simp,?_⟩
    · intro q
      rw [List.mem_singleton]
      constructor
      · intro same; subst q; exact ⟨prime,dvd_refl _⟩
      · rintro ⟨qPrime,divides⟩
        exact (Nat.prime_dvd_prime_iff_eq qPrime prime).mp divides
    · intro q member
      have same := List.mem_singleton.mp member
      subst q
      exact final_lower divisor value rough prime
  · rw [ite_eq_right large]
    refine ⟨?_,by simp,by simp⟩
    intro q
    constructor
    · intro member; cases member
    · rintro ⟨prime,divides⟩
      have lower := prime.two_le
      have bound := Nat.le_of_dvd positive divides
      omega

theorem prepend (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) (rough : Rough divisor value)
    (divides : divisor∣value) (factors : List Nat)
    (correct : Correct (divisor+1) (SEAAtkinDivisorStrip.compute divisor value lower positive).residue factors) :
    Correct divisor value (divisor::factors) := by
  have prime := appended_prime divisor value lower rough divides
  refine ⟨?_,?_,?_⟩
  · intro q
    constructor
    · intro member
      rcases List.mem_cons.mp member with same | later
      · subst q; exact ⟨prime,divides⟩
      · have result := (correct.1 q).mp later
        exact ⟨result.1,result.2.trans (SEAAtkinDivisorStrip.residue_dvd divisor value lower positive)⟩
    · rintro ⟨qPrime,member⟩
      rcases (SEAAtkinDivisorStrip.prime_split divisor value lower positive prime divides q qPrime).mp member with same | later
      · exact List.mem_cons.mpr (Or.inl same)
      · exact List.mem_cons.mpr (Or.inr ((correct.1 q).mpr ⟨qPrime,later⟩))
  · apply List.pairwise_cons.mpr
    exact ⟨fun q member => by have := correct.2.2 q member; omega,correct.2.1⟩
  · intro q member
    rcases List.mem_cons.mp member with same | later
    · omega
    · have := correct.2.2 q later
      omega

theorem loop_correct (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) (positive : 0<value)
    (rough : Rough divisor value) : Correct divisor value (loop csharp value divisor lower).factors := by
  rw [loop]
  split
  · rename_i active
    split
    · rename_i divisible
      have entered := (running_domain csharp value divisor lower active).1
      have stripped := SEAAtkinDivisorStrip.basic divisor value lower entered
      have later := loop_correct csharp _ (divisor+1) (by omega) stripped.2.1
        (advance_strip divisor value lower entered rough)
      exact prepend divisor value lower entered rough (Nat.dvd_of_mod_eq_zero divisible) _ later
    · rename_i nondivisible
      have nondivisor : ¬divisor∣value := fun member => nondivisible (Nat.mod_eq_zero_of_dvd member)
      exact weaken divisor (divisor+1) value _ (by omega)
        (loop_correct csharp value (divisor+1) (by omega) positive (advance_without divisor value rough nondivisor))
  · rename_i inactive
    have stopped : value<divisor*divisor := by
      have nonSquare : ¬divisor*divisor≤value :=
        fun within => inactive ((running_iff csharp value divisor (by omega : 0<divisor)).mpr within)
      omega
    exact terminal divisor value positive rough stopped
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem compute_correct (csharp : Bool) (value : Nat) (positive : 0<value) : Correct 2 value (compute csharp value).factors :=
  loop_correct csharp value 2 (Nat.le_refl _) positive (initial value)

theorem membership (csharp : Bool) (value q : Nat) (positive : 0<value) :
    q∈(compute csharp value).factors ↔ q.Prime ∧ q∣value :=
  (compute_correct csharp value positive).1 q

theorem ordered (csharp : Bool) (value : Nat) : (compute csharp value).factors.Pairwise (·<·) := by
  by_cases positive : 0<value
  · exact (compute_correct csharp value positive).2.1
  · have zero : value=0 := by omega
    subst value
    rw [zero_exact]
    simp

theorem exhaustive_membership (csharp : Bool) (value q : Nat) (positive : 0<value) :
    q∈(compute csharp value).factors ↔ q∈SEAAtkinManualDivisors.primeDivisors value := by
  rw [membership csharp value q positive,SEAAtkinManualDivisors.mem_prime_divisors_iff value q positive]

theorem nodup (csharp : Bool) (value : Nat) : (compute csharp value).factors.Nodup :=
  (ordered csharp value).nodup

theorem host_agreement (value : Nat) : (compute false value).factors=(compute true value).factors := by
  by_cases positive : 0<value
  · apply List.Pairwise.eq_of_mem_iff (ordered false value) (ordered true value)
    intro q
    rw [membership false value q positive,membership true value q positive]
  · have zero : value=0 := by omega
    subst value
    rw [zero_exact,zero_exact]

theorem exhaustive_agreement (csharp : Bool) (value : Nat) (positive : 0<value) :
    (compute csharp value).factors=SEAAtkinManualDivisors.primeDivisors value := by
  apply List.Pairwise.eq_of_mem_iff (ordered csharp value)
    ((List.pairwise_lt_range (n := value+1)).filter _)
  exact fun q => exhaustive_membership csharp value q positive

theorem all_prime_divisors_iff (csharp : Bool) (value : Nat) (positive : 0<value) (guard : Nat→Prop) :
    (∀ q∈(compute csharp value).factors,guard q) ↔ (∀ q : Nat,q.Prime→q∣value→guard q) := by
  constructor
  · intro all q prime divides
    exact all q ((membership csharp value q positive).mpr ⟨prime,divides⟩)
  · intro all q member
    obtain ⟨prime,divides⟩ := (membership csharp value q positive).mp member
    exact all q prime divides

end Cryptopals.SEAAtkinDivisorMeaning

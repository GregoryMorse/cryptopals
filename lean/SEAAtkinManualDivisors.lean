import Mathlib.Data.Nat.Prime.Defs
import Mathlib.Tactic

set_option autoImplicit false

/-! A deliberately simple, library-free trial route for the prime divisors
used by the Atkin proper-suborder guard. It tests every candidate up to the
order against all smaller possible divisors. The Python/C# hosts use a faster
quotient-shrinking trial scan; relating that loop to this specification is a
separate source-refinement obligation. -/
namespace Cryptopals.SEAAtkinManualDivisors

def trialPrime (q : Nat) : Bool :=
  decide (2 ≤ q ∧ ∀ d ∈ List.range q, 2 ≤ d → ¬ d ∣ q)

theorem trial_prime_iff (q : Nat) :
    trialPrime q = true ↔ Nat.Prime q := by
  simp only [trialPrime, decide_eq_true_eq]
  constructor
  · rintro ⟨lower, noDivisor⟩
    apply Nat.prime_def_lt'.mpr
    refine ⟨lower, ?_⟩
    intro d atLeastTwo smaller
    exact noDivisor d (List.mem_range.mpr smaller) atLeastTwo
  · intro prime
    obtain ⟨lower, noDivisor⟩ := Nat.prime_def_lt'.mp prime
    refine ⟨lower, ?_⟩
    intro d member atLeastTwo
    exact noDivisor d atLeastTwo (List.mem_range.mp member)

def primeDivisors (order : Nat) : List Nat :=
  (List.range (order + 1)).filter
    (fun q => trialPrime q && decide (q ∣ order))

theorem mem_prime_divisors_iff (order q : Nat) (positive : 0 < order) :
    q ∈ primeDivisors order ↔ Nat.Prime q ∧ q ∣ order := by
  constructor
  · intro member
    obtain ⟨_, selected⟩ := List.mem_filter.mp member
    obtain ⟨prime, divides⟩ := Bool.and_eq_true_iff.mp selected
    exact ⟨(trial_prime_iff q).mp prime, (decide_eq_true_eq).mp divides⟩
  · rintro ⟨prime, divides⟩
    apply List.mem_filter.mpr
    refine ⟨List.mem_range.mpr (Nat.lt_succ_of_le
      (Nat.le_of_dvd positive divides)), ?_⟩
    exact Bool.and_eq_true_iff.mpr
      ⟨(trial_prime_iff q).mpr prime, decide_eq_true divides⟩

theorem all_prime_divisors_iff (order : Nat) (positive : 0 < order)
    (guard : Nat → Prop) :
    (∀ q ∈ primeDivisors order, guard q) ↔
      (∀ q, Nat.Prime q → q ∣ order → guard q) := by
  constructor
  · intro all q prime divides
    exact all q ((mem_prime_divisors_iff order q positive).mpr
      ⟨prime, divides⟩)
  · intro all q member
    obtain ⟨prime, divides⟩ :=
      (mem_prime_divisors_iff order q positive).mp member
    exact all q prime divides

end Cryptopals.SEAAtkinManualDivisors

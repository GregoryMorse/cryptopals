module

import Mathlib.NumberTheory.Bertrand
public import Mathlib.Data.Nat.Size
public import Mathlib.Data.Nat.Prime.Defs
public import Mathlib.Data.List.Range
import Mathlib.Tactic

/-! Exact trial division and bounded auxiliary-prime search. The search
uses no probable-prime assumption. Bertrand supplies a finite scan bound,
not an asymptotic bound for the complete point-counting algorithm. -/
public section

namespace Cryptopals.SchoofPrimeSearch

@[expose]
def trialPrime (n : Nat) : Bool :=
  decide (2 ≤ n) && (List.range' 2 (n.sqrt - 1)).all (fun d => decide (n % d ≠ 0))

theorem trial_prime_correct (n : Nat) : trialPrime n = true ↔ Nat.Prime n := by
  simp only [trialPrime, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
  rw [Nat.prime_def_le_sqrt]
  constructor
  · rintro ⟨large, tests⟩
    have rootPositive : 0 < n.sqrt := Nat.sqrt_pos.mpr (by omega)
    refine ⟨large, ?_⟩
    intro d lower upper divides
    have member : d ∈ List.range' 2 (n.sqrt - 1) := by rw [List.mem_range'_1]; omega
    have tested := tests d member
    exact tested (Nat.mod_eq_zero_of_dvd divides)
  · rintro ⟨large, tests⟩
    have rootPositive : 0 < n.sqrt := Nat.sqrt_pos.mpr (by omega)
    refine ⟨large, ?_⟩
    intro d member
    rw [List.mem_range'_1] at member
    exact fun zero => tests d (by omega) (by omega) (Nat.dvd_of_mod_eq_zero zero)

/-- Check exactly `n` candidates, from `n+1` through `2n`. -/
@[expose]
def nextPrime (n : Nat) : Option Nat :=
  (List.range' (n + 1) n).find? trialPrime

theorem next_prime_properties (n q : Nat) (returned : nextPrime n = some q) :
    Nat.Prime q ∧ n < q ∧ q ≤ 2 * n := by
  have prime := (trial_prime_correct q).mp (List.find?_some returned)
  have member := List.mem_of_find?_eq_some returned
  change q ∈ List.range' (n + 1) n at member
  rw [List.mem_range'_1] at member
  exact ⟨prime, by omega, by omega⟩

theorem next_prime_exists (n : Nat) (positive : 0 < n) :
    ∃ q, nextPrime n = some q := by
  obtain ⟨q, prime, lower, upper⟩ := Nat.exists_prime_lt_and_le_two_mul n (by omega)
  have found : ((List.range' (n + 1) n).find? trialPrime).isSome := by
    apply List.find?_isSome.mpr
    refine ⟨q, ?_, (trial_prime_correct q).mpr prime⟩
    rw [List.mem_range'_1]
    omega
  change (nextPrime n).isSome = true at found
  cases observed : nextPrime n with
  | none => simp only [observed, Option.isSome_none, Bool.false_eq_true] at found
  | some result => exact ⟨result, rfl⟩

/-- Skip the field characteristic once, preserving strictly increasing primes. -/
@[expose]
def nextAuxiliary (field previous : Nat) : Option Nat := do
  let q ← nextPrime previous
  if q = field then nextPrime q else some q

theorem next_auxiliary_exists (field previous : Nat) (large : 2 ≤ previous) :
    ∃ q, nextAuxiliary field previous = some q ∧ Nat.Prime q ∧
      previous < q ∧ q ≤ 4 * previous ∧ q ≠ field := by
  obtain ⟨first, returned⟩ := next_prime_exists previous (by omega)
  obtain ⟨firstPrime, firstLower, firstUpper⟩ := next_prime_properties previous first returned
  by_cases same : first = field
  · obtain ⟨second, nextReturned⟩ := next_prime_exists first (by omega)
    obtain ⟨secondPrime, secondLower, secondUpper⟩ := next_prime_properties first second nextReturned
    refine ⟨second, ?_, secondPrime, by omega, by omega, by omega⟩
    rw [nextAuxiliary, returned]
    change (if first = field then nextPrime first else some first) = some second
    rw [ite_eq_left same, nextReturned]
  · refine ⟨first, ?_, firstPrime, firstLower, by omega, same⟩
    rw [nextAuxiliary, returned]
    change (if first = field then nextPrime first else some first) = some first
    rw [ite_eq_right same]

@[expose]
def FactorsBelow (modulus previous : Nat) : Prop :=
  ∀ q, Nat.Prime q → q ∣ modulus → q ≤ previous

theorem next_coprime_and_factors (previous modulus q : Nat)
    (factors : FactorsBelow modulus previous) (prime : Nat.Prime q) (larger : previous < q) :
    modulus.Coprime q ∧ FactorsBelow (modulus * q) q := by
  constructor
  · apply Nat.Coprime.symm
    apply prime.coprime_iff_not_dvd.mpr
    intro divides
    have bound := factors q prime divides
    omega
  · intro r rPrime divides
    rcases rPrime.dvd_mul.mp divides with old | new
    · exact (factors r rPrime old).trans (by omega)
    · have same := (Nat.prime_dvd_prime_iff_eq rPrime prime).mp new
      omega

@[expose]
def ValidPrefix (field : Nat) : Nat → Nat → List Nat → Prop
  | _, _, [] => True
  | previous, modulus, q :: rest =>
      Nat.Prime q ∧ previous < q ∧ q ≤ 4 * previous ∧ q ≠ field ∧ modulus.Coprime q ∧
        ValidPrefix field q (modulus * q) rest

@[expose]
def selectPrefix (field bound : Nat) : Nat → Nat → Nat → Option (List Nat × Nat)
  | fuel, previous, modulus =>
      if 2 * bound < modulus then some ([], modulus)
      else match fuel with
        | 0 => none
        | remaining + 1 => do
            let q ← nextAuxiliary field previous
            let (tail, final) ← selectPrefix field bound remaining q (modulus * q)
            some (q :: tail, final)

theorem select_prefix_correct (field bound fuel previous modulus : Nat)
    (large : 2 ≤ previous) (positive : 0 < modulus)
    (factors : FactorsBelow modulus previous)
    (enough : 2 * bound < 2 ^ fuel * modulus) :
    ∃ output final, selectPrefix field bound fuel previous modulus = some (output, final) ∧
      ValidPrefix field previous modulus output ∧ final = modulus * output.prod ∧
        2 * bound < final ∧ output.length ≤ fuel := by
  induction fuel generalizing previous modulus with
  | zero =>
    have wide : 2 * bound < modulus := by simpa using enough
    refine ⟨[], modulus, ?_, trivial, by simp, wide, by simp⟩
    rw [selectPrefix, ite_eq_left wide]
  | succ fuel ih =>
    by_cases wide : 2 * bound < modulus
    · refine ⟨[], modulus, ?_, trivial, by simp, wide, by simp⟩
      rw [selectPrefix, ite_eq_left wide]
    · obtain ⟨q, nextReturned, prime, larger, upper, distinct⟩ := next_auxiliary_exists field previous large
      obtain ⟨coprime, nextFactors⟩ := next_coprime_and_factors previous modulus q factors prime larger
      have nextEnough : 2 * bound < 2 ^ fuel * (modulus * q) := by
        apply enough.trans_le
        calc
          2 ^ (fuel + 1) * modulus = 2 ^ fuel * (modulus * 2) := by ring
          _ ≤ 2 ^ fuel * (modulus * q) :=
            Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ prime.two_le)
      obtain ⟨tail, final, returned, valid, product, width, length⟩ :=
        ih q (modulus * q) (by omega) (Nat.mul_pos positive prime.pos) nextFactors nextEnough
      refine ⟨q :: tail, final, ?_, ⟨prime, larger, upper, distinct, coprime, valid⟩,
        ?_, width, by simp only [List.length_cons]; omega⟩
      · rw [selectPrefix, ite_eq_right wide, nextReturned]
        change (do
          let result ← selectPrefix field bound fuel q (modulus * q)
          some (q :: result.1, result.2)) = some (q :: tail, final)
        rw [returned]
        rfl
      · simpa only [List.prod_cons, Nat.mul_assoc] using product

/-- At most the bit length of twice the stopping bound many auxiliary
primes suffice, because every reached prime multiplies the modulus by
at least two. This is a finite iteration bound, not a prime-density or
full Schoof bit-complexity theorem. -/
theorem default_prefix_exists (field bound : Nat) :
    ∃ output final,
      selectPrefix field bound (Nat.size (2 * bound)) 2 1 = some (output, final) ∧
      ValidPrefix field 2 1 output ∧ final = output.prod ∧
        2 * bound < final ∧ output.length ≤ Nat.size (2 * bound) := by
  have factors : FactorsBelow 1 2 := by
    intro q prime divides
    have same := Nat.eq_one_of_dvd_one divides
    omega
  obtain ⟨output, final, returned, valid, product, wide, length⟩ :=
    select_prefix_correct field bound (Nat.size (2 * bound)) 2 1 (by decide) (by decide)
      factors (by simpa only [Nat.mul_one] using Nat.lt_size_self (2 * bound))
  exact ⟨output, final, returned, valid, by simpa only [Nat.one_mul] using product, wide, length⟩

end Cryptopals.SchoofPrimeSearch

end

import SchoofOddSelectorPublic
import SchoofOddSelectorCounters

set_option autoImplicit false
set_option Elab.async false

/-! Ordered, unique, characteristic-free generated prefixes and global
search/candidate counts. These contracts expose the actual returned list,
not a separately supplied list of favorable auxiliary primes. -/
namespace Cryptopals.SchoofSelectorPrefixFacts

open SchoofOddSelectorProgram SchoofOddSelectorDomain SchoofOddSelectorMeaning

theorem all_after (field previous modulus : Nat) (values : List Nat)
    (valid : SchoofPrimeSearch.ValidPrefix field previous modulus values) : ∀ prime ∈ values, previous < prime := by
  induction values generalizing previous modulus with
  | nil => intro prime member; cases member
  | cons first rest ih =>
      obtain ⟨_, lower, _, _, _, tail⟩ := valid
      intro prime member
      rcases List.mem_cons.mp member with same | belongs
      · subst prime
        exact lower
      · exact lower.trans (ih first (modulus*first) tail prime belongs)

theorem increasing (field previous modulus : Nat) (values : List Nat)
    (valid : SchoofPrimeSearch.ValidPrefix field previous modulus values) : values.Pairwise (· < ·) := by
  induction values generalizing previous modulus with
  | nil => constructor
  | cons first rest ih =>
      have tail := valid.2.2.2.2.2
      exact List.pairwise_cons.mpr ⟨all_after field first (modulus*first) rest tail, ih first (modulus*first) tail⟩

theorem unique (field previous modulus : Nat) (values : List Nat)
    (valid : SchoofPrimeSearch.ValidPrefix field previous modulus values) : values.Nodup :=
  (increasing field previous modulus values valid).imp (fun less => Nat.ne_of_lt less)

theorem prime_and_distinct (field previous modulus : Nat) (values : List Nat)
    (valid : SchoofPrimeSearch.ValidPrefix field previous modulus values) : ∀ prime ∈ values, Nat.Prime prime ∧ prime ≠ field := by
  induction values generalizing previous modulus with
  | nil => intro prime member; cases member
  | cons first rest ih =>
      obtain ⟨actual, _, _, different, _, tail⟩ := valid
      intro prime member
      rcases List.mem_cons.mp member with same | belongs
      · subst prime
        exact ⟨actual, different⟩
      · exact ih first (modulus*first) tail prime belongs

theorem compute_searches (csharp : Bool) (field target cutoff : Nat) (valid : 5 ≤ field) (cutoffLarge : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    (compute csharp field target).searches ≤ (compute csharp field target).appended+1 := by
  have potential := SchoofOddSelectorCounters.searches_potential csharp field target cutoff (fuel target) (fuel target) 2 1 0
    (initial field target cutoff cutoffLarge) wide room
  have remaining : SchoofSelectorSearchPotential.remaining field 2 = 1 := by
    unfold SchoofSelectorSearchPotential.remaining
    have before : 2 < field := by omega
    simp only [before, ↓reduceIte]
  rw [remaining] at potential
  have allowed : ¬ field < 5 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < fuel target) := by
    rintro ⟨host, overflow⟩
    have fits := fuelFits host
    omega
  simp only [compute, allowed, safe, ↓reduceIte]
  omega

theorem compute_tests (csharp : Bool) (field target cutoff : Nat) (valid : 5 ≤ field) (cutoffLarge : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    (compute csharp field target).tested ≤ 3*cutoff*(compute csharp field target).appended := by
  have tests := SchoofOddSelectorCounters.tests_bound csharp field target cutoff (fuel target) (fuel target) 2 1 0
    (initial field target cutoff cutoffLarge) wide room
  have allowed : ¬ field < 5 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < fuel target) := by
    rintro ⟨host, overflow⟩
    have fits := fuelFits host
    omega
  simpa only [compute, allowed, safe, ↓reduceIte] using tests

end Cryptopals.SchoofSelectorPrefixFacts

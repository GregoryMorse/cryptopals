import GeneratedRSA61FactorCover
import SeparatedPrimeProducts61

set_option autoImplicit false
set_option Elab.async false

/-! The two first-match generated predecessors have gcd two because
all their odd prime factors lie in disjoint certified numerical bands. -/
namespace Cryptopals.GeneratedRSA61SelectedGcd

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61FactorCover

def oddFactors (base : List Nat) (pair : Nat × Nat) : List Nat :=
  base ++ [pair.1, pair.2]

theorem admitted_odd_factors_prime (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    ∀ factor ∈ oddFactors base pair, factor.Prime := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨_, _⟩, certificate⟩, _⟩, _⟩, _⟩, _⟩
  obtain ⟨_, _, primeTests, _, _⟩ :=
    (PracticalLucasAdmission61.valid_lucas_iff
      (candidate base pair) lucasWitness (factorList base pair)).mp certificate
  intro factor member
  have full : factor ∈ factorList base pair := by
    change factor ∈ 2 :: oddFactors base pair
    exact List.mem_cons_of_mem 2 member
  exact (DuplicateRSA61TrialPrime.trial_prime_iff factor).mp
    (primeTests factor full)

theorem pair_scan_ranges (start count : Nat) (pair : Nat × Nat)
    (inside : pair ∈ pairScan (primesIn start count)) :
    start ≤ pair.1 ∧ pair.1 < start + count ∧
    start ≤ pair.2 ∧ pair.2 < start + count := by
  obtain ⟨productMember, _⟩ := List.mem_filter.mp inside
  obtain ⟨leftIn, rightIn⟩ := List.mem_product.mp productMember
  obtain ⟨leftLower, leftUpper⟩ := primesIn_bounds start count pair.1 leftIn
  obtain ⟨rightLower, rightUpper⟩ := primesIn_bounds start count pair.2 rightIn
  exact ⟨leftLower, leftUpper, rightLower, rightUpper⟩

theorem selectedP_odd_factors_range (pair : Nat × Nat)
    (found : firstP = some pair) :
    ∀ factor ∈ oddFactors baseP pair,
      57500 ≤ factor ∧ factor < 58501 := by
  have inside : pair ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using found)
  obtain ⟨firstLower, firstUpper, secondLower, secondUpper⟩ :=
    pair_scan_ranges 57500 1001 pair inside
  intro factor member
  simp only [oddFactors, List.mem_append] at member
  rcases member with inBase | inPair
  · rw [baseP_value] at inBase
    simp at inBase
    omega
  · simp at inPair
    rcases inPair with first | second
    · subst factor
      omega
    · subst factor
      omega

theorem selectedQ_odd_factors_range (pair : Nat × Nat)
    (found : firstQ = some pair) :
    ∀ factor ∈ oddFactors baseQ pair,
      59000 ≤ factor ∧ factor < 60001 := by
  have inside : pair ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using found)
  obtain ⟨firstLower, firstUpper, secondLower, secondUpper⟩ :=
    pair_scan_ranges 59000 1001 pair inside
  intro factor member
  simp only [oddFactors, List.mem_append] at member
  rcases member with inBase | inPair
  · rw [baseQ_value] at inBase
    simp at inBase
    omega
  · simp at inPair
    rcases inPair with first | second
    · subst factor
      omega
    · subst factor
      omega

theorem selected_predecessor_gcd_two
    (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ) :
    Nat.gcd (candidate baseP pairP - 1) (candidate baseQ pairQ - 1) = 2 := by
  have leftPrime := admitted_odd_factors_prime baseP pairP 5
    (firstP_sound pairP foundP)
  have rightPrime := admitted_odd_factors_prime baseQ pairQ 2
    (firstQ_sound pairQ foundQ)
  have separated : ∀ a ∈ oddFactors baseP pairP,
      ∀ b ∈ oddFactors baseQ pairQ, a ≠ b := by
    intro a inLeft b inRight
    have leftRange := selectedP_odd_factors_range pairP foundP a inLeft
    have rightRange := selectedQ_odd_factors_range pairQ foundQ b inRight
    omega
  have gcd := SeparatedPrimeProducts61.doubled_products_gcd_two
    (oddFactors baseP pairP) (oddFactors baseQ pairQ)
    leftPrime rightPrime separated
  have periodP : candidate baseP pairP - 1 =
      2 * (oddFactors baseP pairP).prod := by
    simp [candidate, oddFactors]
  have periodQ : candidate baseQ pairQ - 1 =
      2 * (oddFactors baseQ pairQ).prod := by
    simp [candidate, oddFactors]
  rw [periodP, periodQ]
  exact gcd

end Cryptopals.GeneratedRSA61SelectedGcd

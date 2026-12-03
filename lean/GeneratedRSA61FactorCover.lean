import GeneratedRSA61SearchAdmission
import SquarefreeFactorCover61

set_option autoImplicit false
set_option Elab.async false

/-! Factor-table coverage for the searched RSA primes. -/
namespace Cryptopals.GeneratedRSA61FactorCover

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open PracticalLucasAdmission61

theorem admitted_factor_cover (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true)
    (nodup : (factorList base pair).Nodup) :
    (factorList base pair).foldl Nat.lcm 1 = candidate base pair - 1 := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨_, _⟩, certificate⟩, _⟩, _⟩, _⟩, _⟩
  obtain ⟨_, product, primeTests, _, _⟩ :=
    (valid_lucas_iff (candidate base pair) lucasWitness
      (factorList base pair)).mp certificate
  rw [SquarefreeFactorCover61.foldl_lcm_eq_prod_of_prime_nodup]
  · exact product.symm
  · intro factor member
    exact (DuplicateRSA61TrialPrime.trial_prime_iff factor).mp
      (primeTests factor member)
  · exact nodup

theorem factor_nodup (base : List Nat) (pair : Nat × Nat)
    (baseNodup : base.Nodup) (twoNotBase : 2 ∉ base)
    (firstNotBase : pair.1 ∉ base) (secondNotBase : pair.2 ∉ base)
    (firstLarge : 2 < pair.1) (secondLarge : 2 < pair.2)
    (ordered : pair.1 < pair.2) :
    (factorList base pair).Nodup := by
  have pairNodup : ([pair.1, pair.2] : List Nat).Nodup := by
    apply List.nodup_cons.mpr
    constructor
    · simp only [List.mem_singleton]
      exact ne_of_lt ordered
    · simp
  have appendNodup : (base ++ [pair.1, pair.2]).Nodup := by
    apply List.nodup_append.mpr
    refine ⟨baseNodup, pairNodup, ?_⟩
    intro value insideBase member inPair
    simp at inPair
    rcases inPair with same | same
    · subst member
      intro equal
      exact firstNotBase (equal ▸ insideBase)
    · subst member
      intro equal
      exact secondNotBase (equal ▸ insideBase)
  unfold factorList
  apply List.nodup_cons.mpr
  refine ⟨?_, appendNodup⟩
  intro member
  simp at member
  rcases member with inBase | first | second
  · exact twoNotBase inBase
  · omega
  · omega

theorem admitted_pair_not_base (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    pair.1 ∉ base ∧ pair.2 ∉ base := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq] at accepted
  rcases accepted.1 with ⟨⟨⟨⟨⟨⟨_, excluded⟩, _⟩, _⟩, _⟩, _⟩, _⟩
  exact excluded

theorem primesIn_bounds (start count value : Nat)
    (inside : value ∈ primesIn start count) :
    start ≤ value ∧ value < start + count := by
  obtain ⟨inMap, _⟩ := List.mem_filter.mp inside
  obtain ⟨offset, inRange, equal⟩ := List.mem_map.mp inMap
  have offsetBound := List.mem_range.mp inRange
  omega

theorem pair_scan_bounds (start count : Nat) (pair : Nat × Nat)
    (inside : pair ∈ pairScan (primesIn start count)) :
    start ≤ pair.1 ∧ start ≤ pair.2 ∧ pair.1 < pair.2 := by
  obtain ⟨productMember, ordered⟩ := List.mem_filter.mp inside
  obtain ⟨firstInside, secondInside⟩ := List.mem_product.mp productMember
  exact ⟨(primesIn_bounds start count pair.1 firstInside).1,
    (primesIn_bounds start count pair.2 secondInside).1,
    decide_eq_true_eq.mp ordered⟩

theorem selectedP_nodup (pair : Nat × Nat) (found : firstP = some pair) :
    (factorList baseP pair).Nodup := by
  have inside : pair ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using found)
  obtain ⟨firstLarge, secondLarge, ordered⟩ :=
    pair_scan_bounds 57500 1001 pair inside
  obtain ⟨firstExcluded, secondExcluded⟩ :=
    admitted_pair_not_base baseP pair 5 (firstP_sound pair found)
  apply factor_nodup baseP pair
  · rw [baseP_value]
    decide
  · rw [baseP_value]
    decide
  · exact firstExcluded
  · exact secondExcluded
  · omega
  · omega
  · exact ordered

theorem selectedQ_nodup (pair : Nat × Nat) (found : firstQ = some pair) :
    (factorList baseQ pair).Nodup := by
  have inside : pair ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using found)
  obtain ⟨firstLarge, secondLarge, ordered⟩ :=
    pair_scan_bounds 59000 1001 pair inside
  obtain ⟨firstExcluded, secondExcluded⟩ :=
    admitted_pair_not_base baseQ pair 2 (firstQ_sound pair found)
  apply factor_nodup baseQ pair
  · rw [baseQ_value]
    decide
  · rw [baseQ_value]
    decide
  · exact firstExcluded
  · exact secondExcluded
  · omega
  · omega
  · exact ordered

theorem selectedP_cover (pair : Nat × Nat) (found : firstP = some pair) :
    (factorList baseP pair).foldl Nat.lcm 1 = candidate baseP pair - 1 :=
  admitted_factor_cover baseP pair 5 (firstP_sound pair found)
    (selectedP_nodup pair found)

theorem selectedQ_cover (pair : Nat × Nat) (found : firstQ = some pair) :
    (factorList baseQ pair).foldl Nat.lcm 1 = candidate baseQ pair - 1 :=
  admitted_factor_cover baseQ pair 2 (firstQ_sound pair found)
    (selectedQ_nodup pair found)

end Cryptopals.GeneratedRSA61FactorCover

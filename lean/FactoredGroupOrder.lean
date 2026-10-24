import BoundedSearchBudget
import Mathlib.Algebra.BigOperators.Group.List.Lemmas

set_option autoImplicit false

/-! Exact group-order checking from a complete prime-factor list.
Repeated prime factors are permitted. A finite selector checks computed
powers; no proposed order or successful selection is substituted as output. -/
namespace Cryptopals.FactoredGroupOrder

theorem prime_divisor_mem (factors : List Nat) (prime : Nat) (isPrime : prime.Prime)
    (allPrime : ∀ factor ∈ factors, factor.Prime) (divides : prime ∣ factors.prod) :
    prime ∈ factors := by
  induction factors with
  | nil => exact False.elim (isPrime.not_dvd_one (by simpa using divides))
  | cons factor rest ih =>
      rw [List.prod_cons] at divides
      rcases isPrime.dvd_mul.mp divides with head | tail
      · have same : prime = factor :=
          ((Nat.dvd_prime (allPrime factor (by simp))).mp head).resolve_left isPrime.ne_one
        simp [same]
      · exact List.mem_cons_of_mem factor
          (ih (fun value member => allPrime value (by simp [member])) tail)

def screen {G : Type*} [Monoid G] [DecidableEq G]
    (element : G) (period : Nat) (factors : List Nat) : Bool :=
  decide (0 < period ∧ element ^ period = 1) &&
    factors.all (fun prime => decide (element ^ (period / prime) ≠ 1))

theorem screen_iff_exact_order {G : Type*} [Monoid G] [DecidableEq G]
    (element : G) (period : Nat) (factors : List Nat)
    (positive : 0 < period) (product : factors.prod = period)
    (allPrime : ∀ prime ∈ factors, prime.Prime) :
    screen element period factors = true ↔ orderOf element = period := by
  constructor
  · intro accepted
    have checks : (0 < period ∧ element ^ period = 1) ∧
        ∀ prime ∈ factors, element ^ (period / prime) ≠ 1 := by
      simpa only [screen, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] using accepted
    apply orderOf_eq_of_pow_and_pow_div_prime positive checks.1.2
    intro prime primeProof divides
    exact checks.2 prime (prime_divisor_mem factors prime primeProof allPrime (product ▸ divides))
  · intro exactOrder
    have periodLaw : element ^ period = 1 := by
      rw [← exactOrder]
      exact pow_orderOf_eq_one element
    have checks : ∀ prime ∈ factors, element ^ (period / prime) ≠ 1 := by
      intro prime member
      have primeProof := allPrime prime member
      have divides : prime ∣ period := product ▸ List.dvd_prod member
      have quotientPositive : 0 < period / prime :=
        Nat.div_pos (Nat.le_of_dvd positive divides) primeProof.pos
      apply pow_ne_one_of_lt_orderOf quotientPositive.ne'
      rw [exactOrder]
      exact Nat.div_lt_self positive primeProof.one_lt
    simpa only [screen, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
      using And.intro (And.intro positive periodLaw) checks

def select {G : Type*} [Monoid G] [DecidableEq G]
    (candidates : List G) (period : Nat) (factors : List Nat) : Option G × Nat :=
  BoundedSearchBudget.firstSomeCount
    (fun element => if screen element period factors then some element else none) candidates

theorem selection_sound {G : Type*} [Monoid G] [DecidableEq G]
    (candidates : List G) (period : Nat) (factors : List Nat) (element : G)
    (positive : 0 < period) (product : factors.prod = period)
    (allPrime : ∀ prime ∈ factors, prime.Prime)
    (returned : (select candidates period factors).1 = some element) :
    element ∈ candidates ∧ orderOf element = period := by
  rw [select, BoundedSearchBudget.first_some_result] at returned
  obtain ⟨selected, member, checked⟩ := List.exists_of_findSome?_eq_some returned
  split_ifs at checked with accepted
  · cases checked
    exact ⟨member, (screen_iff_exact_order element period factors positive product allPrime).mp accepted⟩

theorem selection_complete {G : Type*} [Monoid G] [DecidableEq G]
    (candidates : List G) (period : Nat) (factors : List Nat) (witness : G)
    (positive : 0 < period) (product : factors.prod = period)
    (allPrime : ∀ prime ∈ factors, prime.Prime) (member : witness ∈ candidates)
    (exactOrder : orderOf witness = period) : (select candidates period factors).1 ≠ none := by
  have accepted := (screen_iff_exact_order witness period factors positive product allPrime).mpr exactOrder
  have present : (candidates.findSome? (fun element =>
      if screen element period factors then some element else none)).isSome := by
    apply List.findSome?_isSome_iff.mpr
    exact ⟨witness, member, by simp [accepted]⟩
  rw [select, BoundedSearchBudget.first_some_result]
  intro absent
  simp [absent] at present

theorem selection_cost_le {G : Type*} [Monoid G] [DecidableEq G]
    (candidates : List G) (period : Nat) (factors : List Nat) :
    (select candidates period factors).2 ≤ candidates.length :=
  BoundedSearchBudget.first_some_count_le _ _

theorem projected_order {G : Type*} [Monoid G] (element : G) (period divisor : Nat)
    (positive : 0 < period) (exactOrder : orderOf element = period) (divides : divisor ∣ period) :
    orderOf (element ^ (period / divisor)) = divisor := by
  rw [← exactOrder] at positive divides ⊢
  exact orderOf_pow_orderOf_div positive.ne' divides

end Cryptopals.FactoredGroupOrder

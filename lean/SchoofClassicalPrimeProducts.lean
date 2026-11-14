import SchoofSelectorPrimeProducts

set_option autoImplicit false
set_option Elab.async false

/-! Consecutive raw primes for the leading-two policy. The accumulated
product contains exactly the permitted primes strictly below the current
candidate. Unlike the odd selector, the current candidate is unconsumed. -/
namespace Cryptopals.SchoofClassicalPrimeProducts

def primes (bound field : Nat) : Finset Nat :=
  (Finset.range (bound+1)).filter (fun prime => Nat.Prime prime ∧ prime ≠ field)

def product (bound field : Nat) : Nat := ∏ prime ∈ primes bound field, prime

theorem member (bound field prime : Nat) :
    prime ∈ primes bound field ↔ prime ≤ bound ∧ Nat.Prime prime ∧ prime ≠ field := by
  simp only [primes, Finset.mem_filter, Finset.mem_range]
  constructor
  · rintro ⟨within, meaning⟩
    exact ⟨by omega, meaning⟩
  · rintro ⟨within, meaning⟩
    exact ⟨by omega, meaning⟩

theorem product_one (field : Nat) : product 1 field = 1 := by
  have empty : primes 1 field = ∅ := by
    apply Finset.eq_empty_iff_forall_notMem.mpr
    intro prime present
    have meaning := (member 1 field prime).mp present
    have lower := meaning.2.1.two_le
    omega
  simp only [product, empty, Finset.prod_empty]

theorem positive (bound field : Nat) : 0 < product bound field := by
  unfold product
  exact Finset.prod_pos (fun prime present => ((member bound field prime).mp present).2.1.pos)

theorem monotone (field before after : Nat) (within : before ≤ after) : product before field ≤ product after field := by
  unfold product
  apply Finset.prod_le_prod_of_subset_of_one_le
  · intro prime present
    have meaning := (member before field prime).mp present
    exact (member after field prime).mpr ⟨by omega, meaning.2⟩
  · intro prime present _
    exact ((member after field prime).mp present).2.1.one_lt.le

theorem odd_le (bound field : Nat) : SchoofPrimeProductFinite.product bound field ≤ product bound field := by
  unfold SchoofPrimeProductFinite.product product
  apply Finset.prod_le_prod_of_subset_of_one_le
  · intro prime present
    have meaning := (SchoofPrimeProductFinite.member bound field prime).mp present
    exact (member bound field prime).mpr ⟨meaning.1, meaning.2.1, meaning.2.2.2⟩
  · intro prime present _
    exact ((member bound field prime).mp present).2.1.one_lt.le

theorem next_set (field current next : Nat) (two : 2 ≤ current) (actual : Nat.Prime current)
    (larger : current < next)
    (least : ∀ candidate, current < candidate → candidate < next → ¬ Nat.Prime candidate) :
    primes (next-1) field = if current = field then primes (current-1) field else insert current (primes (current-1) field) := by
  classical
  have cover : ∀ candidate, candidate ∈ primes (next-1) field → candidate ≤ current := by
    intro candidate present
    have meaning := (member (next-1) field candidate).mp present
    by_contra later
    exact least candidate (by omega) (by omega) meaning.2.1
  by_cases same : current = field
  · rw [ite_eq_left same]
    apply Finset.ext
    intro candidate
    constructor
    · intro present
      have meaning := (member (next-1) field candidate).mp present
      have within := cover candidate present
      exact (member (current-1) field candidate).mpr ⟨by omega, meaning.2⟩
    · intro present
      have meaning := (member (current-1) field candidate).mp present
      exact (member (next-1) field candidate).mpr ⟨by omega, meaning.2⟩
  · rw [ite_eq_right same]
    apply Finset.ext
    intro candidate
    constructor
    · intro present
      have meaning := (member (next-1) field candidate).mp present
      have within := cover candidate present
      by_cases equal : candidate = current
      · exact Finset.mem_insert.mpr (Or.inl equal)
      · exact Finset.mem_insert_of_mem ((member (current-1) field candidate).mpr ⟨by omega, meaning.2⟩)
    · intro present
      rcases Finset.mem_insert.mp present with equal | earlier
      · subst candidate
        exact (member (next-1) field current).mpr ⟨by omega, actual, same⟩
      · have meaning := (member (current-1) field candidate).mp earlier
        exact (member (next-1) field candidate).mpr ⟨by omega, meaning.2⟩

theorem next_product (field current next : Nat) (two : 2 ≤ current) (actual : Nat.Prime current)
    (larger : current < next)
    (least : ∀ candidate, current < candidate → candidate < next → ¬ Nat.Prime candidate) :
    product (next-1) field = if current = field then product (current-1) field else product (current-1) field*current := by
  classical
  have absent : current ∉ primes (current-1) field := fun present => by
    have within := ((member (current-1) field current).mp present).1
    omega
  unfold product
  rw [next_set field current next two actual larger least]
  split
  · rfl
  · rw [Finset.prod_insert absent]
    exact Nat.mul_comm _ _

theorem narrow_candidate (field target cutoff current modulus : Nat)
    (provenance : modulus = product (current-1) field)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field) (narrow : modulus ≤ 2*target) : current ≤ cutoff := by
  by_contra beyond
  have compared := (odd_le cutoff field).trans (monotone field cutoff (current-1) (by omega))
  rw [← provenance] at compared
  omega

end Cryptopals.SchoofClassicalPrimeProducts

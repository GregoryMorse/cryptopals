import SchoofPrimeProductBound
import SchoofNextPrimeHost

set_option autoImplicit false
set_option Elab.async false

/-! Exact permitted-prime prefix products. The next source search is
least, so no permitted prime can be skipped. This connects the analytic
finite product to generated cursors; no ideal prime stream is supplied. -/
namespace Cryptopals.SchoofSelectorPrimeProducts

open SchoofPrimeProductFinite

theorem product_two (field : Nat) : product 2 field = 1 := by
  have empty : primes 2 field = ∅ := by
    apply Finset.eq_empty_iff_forall_notMem.mpr
    intro prime present
    have meaning := (member 2 field prime).mp present
    have lower := meaning.2.1.two_le
    exact meaning.2.2.1 (by omega)
  simp only [product, empty, Finset.prod_empty]

theorem product_mono (field before after : Nat) (within : before ≤ after) : product before field ≤ product after field := by
  unfold product
  apply Finset.prod_le_prod_of_subset_of_one_le
  · intro prime present
    have meaning := (member before field prime).mp present
    exact (member after field prime).mpr ⟨by omega, meaning.2⟩
  · intro prime present _
    exact Nat.le_trans (by decide : 1 ≤ 2) ((member after field prime).mp present).2.1.two_le

theorem next_set (field previous next : Nat) (two : 2 ≤ previous) (prime : Nat.Prime next)
    (larger : previous < next) (different : next ≠ field)
    (least : SchoofNextAuxiliaryMeaning.Least field previous next) :
    primes next field = insert next (primes previous field) := by
  classical
  apply Finset.ext
  intro candidate
  constructor
  · intro present
    have meaning := (member next field candidate).mp present
    by_cases same : candidate = next
    · simp only [same, Finset.mem_insert, true_or]
    · have earlier : candidate ≤ previous := by
        by_contra later
        exact least candidate (by omega) (by omega) meaning.2.2.2 meaning.2.1
      exact Finset.mem_insert_of_mem ((member previous field candidate).mpr ⟨earlier, meaning.2⟩)
  · intro present
    rcases Finset.mem_insert.mp present with same | earlier
    · subst candidate
      exact (member next field next).mpr ⟨Nat.le_refl _, prime, by omega, different⟩
    · have meaning := (member previous field candidate).mp earlier
      exact (member next field candidate).mpr ⟨by omega, meaning.2⟩

theorem next_product (field previous next : Nat) (two : 2 ≤ previous) (prime : Nat.Prime next)
    (larger : previous < next) (different : next ≠ field)
    (least : SchoofNextAuxiliaryMeaning.Least field previous next) :
    product next field = product previous field*next := by
  classical
  have absent : next ∉ primes previous field := fun present => by
    have within := ((member previous field next).mp present).1
    omega
  unfold product
  rw [next_set field previous next two prime larger different least, Finset.prod_insert absent]
  exact Nat.mul_comm _ _

theorem narrow_cursor (field target cutoff previous : Nat)
    (wide : 2*target < product cutoff field) (narrow : product previous field ≤ 2*target) : previous < cutoff := by
  by_contra beyond
  have monotone := product_mono field cutoff previous (by omega)
  omega

theorem narrow_next (field target cutoff previous next : Nat)
    (least : SchoofNextAuxiliaryMeaning.Least field previous next)
    (wide : 2*target < product cutoff field) (narrow : product previous field ≤ 2*target) : next ≤ cutoff := by
  classical
  by_contra beyond
  have subset : primes cutoff field ⊆ primes previous field := by
    intro candidate present
    have meaning := (member cutoff field candidate).mp present
    have earlier : candidate ≤ previous := by
      by_contra later
      exact least candidate (by omega) (by omega) meaning.2.2.2 meaning.2.1
    exact (member previous field candidate).mpr ⟨earlier, meaning.2⟩
  have compared : product cutoff field ≤ product previous field := by
    unfold product
    apply Finset.prod_le_prod_of_subset_of_one_le subset
    intro candidate present _
    exact Nat.le_trans (by decide : 1 ≤ 2) ((member previous field candidate).mp present).2.1.two_le
  omega

end Cryptopals.SchoofSelectorPrimeProducts

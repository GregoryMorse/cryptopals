import SchoofClassicalSelectorProgram

set_option autoImplicit false
set_option Elab.async false

/-! Generated classical cursor/product bounds, including the unused
next candidate after the final append. It may exceed the emitted cutoff
and may equal the characteristic; neither means it was consumed. -/
namespace Cryptopals.SchoofClassicalSelectorDomain

open SchoofClassicalSelectorProgram

structure Domain (field target cutoff current modulus : Nat) : Prop where
  two : 2 ≤ current
  prime : Nat.Prime current
  product : modulus = SchoofClassicalPrimeProducts.product (current-1) field
  within : current ≤ 2*cutoff
  factors : SchoofPrimeSearch.FactorsBelow modulus (current-1)
  modulusBound : modulus ≤ 1+2*target*cutoff

theorem initial (field target cutoff : Nat) (large : 2 ≤ cutoff) : Domain field target cutoff 2 1 := by
  refine ⟨by decide, Nat.prime_two, (SchoofClassicalPrimeProducts.product_one field).symm, by omega, ?_, by omega⟩
  intro prime actual divides
  have one := Nat.eq_one_of_dvd_one divides
  have two := actual.two_le
  omega

theorem positive (field target cutoff current modulus : Nat) (domain : Domain field target cutoff current modulus) : 0 < modulus := by
  rw [domain.product]
  exact SchoofClassicalPrimeProducts.positive (current-1) field

theorem narrow_current (field target cutoff current modulus : Nat) (domain : Domain field target cutoff current modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field) (narrow : modulus ≤ 2*target) : current ≤ cutoff :=
  SchoofClassicalPrimeProducts.narrow_candidate field target cutoff current modulus domain.product wide narrow

theorem advance (csharp : Bool) (field target cutoff current modulus : Nat)
    (domain : Domain field target cutoff current modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field) (narrow : modulus ≤ 2*target)
    (room : csharp = true → 2*cutoff ≤ 2147483647) :
    ∃ next, (SchoofNextPrimeProgram.compute csharp (current : Int)).result = .ok next ∧
      current < next ∧ next ≤ 2*current ∧ modulus.Coprime current ∧
      Domain field target cutoff next (if current = field then modulus else modulus*current) := by
  have within := narrow_current field target cutoff current modulus domain wide narrow
  obtain ⟨next, returned, actual, lower, upper, least⟩ := SchoofNextPrimeMeaning.compute_completes csharp (current : Int)
    (by have two := domain.two; omega)
    (fun host => by have fits := room host; simp only [Int.toNat_natCast]; omega)
  simp only [Int.toNat_natCast] at lower upper least
  have factors := SchoofPrimeSearch.next_coprime_and_factors (current-1) modulus current domain.factors domain.prime (by have two := domain.two; omega)
  have product := SchoofClassicalPrimeProducts.next_product field current next domain.two domain.prime lower least
  have paidProduct := Nat.mul_le_mul narrow within
  refine ⟨next, returned, lower, upper, factors.1, ?_⟩
  by_cases same : current = field
  · rw [ite_eq_left same] at product ⊢
    refine ⟨by have two := domain.two; omega, actual, by rw [product]; exact domain.product, by omega, ?_, domain.modulusBound⟩
    intro prime primeActual divides
    have before := domain.factors prime primeActual divides
    omega
  · rw [ite_eq_right same] at product ⊢
    refine ⟨by have two := domain.two; omega, actual, by rw [product, ← domain.product], by omega, ?_, by omega⟩
    intro prime primeActual divides
    have before := factors.2 prime primeActual divides
    omega

theorem remaining_mono (field before after : Nat) (increases : before ≤ after) : remaining field after ≤ remaining field before := by
  unfold remaining
  split <;> split <;> omega

theorem skipped_remaining (field current next : Nat) (same : current = field) (larger : current < next) :
    remaining field current = 1 ∧ remaining field next = 0 := by
  have before : current ≤ field := by omega
  have after : ¬ next ≤ field := by omega
  simp only [remaining, before, after, ↓reduceIte, and_self]

end Cryptopals.SchoofClassicalSelectorDomain

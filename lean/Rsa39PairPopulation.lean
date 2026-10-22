import Rsa39PrimeBands
import Mathlib.Data.Finset.Prod

/-!
Challenge 39: count a conservative set of distinct, full-width RSA prime
pairs. The analytic prime-density theorem stays an explicit premise.
-/

namespace Cryptopals.Rsa39PairPopulation

open Cryptopals.Rsa39PrimeBudget Cryptopals.Rsa39PrimeBands

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

variable {α : Type*} [DecidableEq α]

/-- Two disjoint rectangles: first factor in the upper quarter and second
in the upper third, or first in the rest of the upper third and second in
the upper quarter. The diagonal is deleted from the first rectangle. -/
def acceptedRectangle (A B : Finset α) : Finset (α × α) :=
  ((A.product B) \ A.diag) ∪ ((B \ A).product A)

theorem acceptedRectangle_card (A B : Finset α) (hAB : A ⊆ B) :
    (acceptedRectangle A B).card =
      A.card * B.card - A.card + (B.card - A.card) * A.card := by
  have hDiag : A.diag ⊆ A.product B := by
    intro pair hPair
    have h := Finset.mem_diag.mp hPair
    exact Finset.mem_product.mpr ⟨h.1, by simpa [← h.2] using hAB h.1⟩
  have hDisjoint :
      Disjoint ((A.product B) \ A.diag) ((B \ A).product A) := by
    apply Finset.disjoint_left.mpr
    intro pair hLeft hRight
    have hA := (Finset.mem_product.mp (Finset.mem_sdiff.mp hLeft).1).1
    have hNotA := (Finset.mem_sdiff.mp (Finset.mem_product.mp hRight).1).2
    exact hNotA hA
  unfold acceptedRectangle
  rw [Finset.card_union_of_disjoint hDisjoint,
    Finset.card_sdiff_of_subset hDiag]
  simp only [Finset.product_eq_sprod, Finset.card_product,
    Finset.diag_card, Finset.card_sdiff_of_subset hAB]

theorem acceptedRectangle_members (A B : Finset α) (pair : α × α)
    (h : pair ∈ acceptedRectangle A B) :
    (pair.1 ∈ A ∧ pair.2 ∈ B ∧ pair.1 ≠ pair.2) ∨
    (pair.1 ∈ B ∧ pair.1 ∉ A ∧ pair.2 ∈ A) := by
  unfold acceptedRectangle at h
  rcases Finset.mem_union.mp h with hFirst | hSecond
  · have hProd := Finset.mem_product.mp (Finset.mem_sdiff.mp hFirst).1
    left
    refine ⟨hProd.1, hProd.2, ?_⟩
    intro equality
    exact (Finset.mem_sdiff.mp hFirst).2
      (Finset.mem_diag.mpr ⟨hProd.1, equality⟩)
  · have hProd := Finset.mem_product.mp hSecond
    right
    exact ⟨(Finset.mem_sdiff.mp hProd.1).1,
      (Finset.mem_sdiff.mp hProd.1).2, hProd.2⟩

theorem quarter_subset_third : upperQuarter ⊆ upperThird := by
  have hCut : thirdCut ≤ quarterCut := by unfold thirdCut quarterCut; decide
  intro core hCore
  have hPrime := (Finset.mem_filter.mp hCore).1
  have hQuarter := (Finset.mem_filter.mp hCore).2
  exact Finset.mem_filter.mpr ⟨hPrime, by omega⟩

theorem band_pair_properties
    (first second : Core)
    (hFirst : first ∈ upperQuarter)
    (hSecond : second ∈ upperThird)
    (hDistinct : first ≠ second) :
    first ∈ primeCores ∧ second ∈ primeCores ∧
    first ≠ second ∧
    2^2048 ≤ 2 * (candidate first * candidate second) := by
  have hWidth := full_width_of_upper_bands
    (candidate first) (candidate second) (2^1024)
    (quarterCut_forces_width _ (Finset.mem_filter.mp hFirst).2)
    (thirdCut_forces_width _ (Finset.mem_filter.mp hSecond).2)
  refine ⟨(Finset.mem_filter.mp hFirst).1,
    (Finset.mem_filter.mp hSecond).1, hDistinct, ?_⟩
  have hPower : 2^2048 = 2^1024 * 2^1024 := by decide
  simpa only [hPower] using hWidth

theorem rectangle_fraction_of_card (n a b c : Nat)
    (hn : 100 ≤ n)
    (ha : 49 * n ≤ 100 * a)
    (hb : 65 * n ≤ 100 * b)
    (hab : a ≤ b) (hbn : b ≤ n)
    (hCard : c + a * a + a = a * b + a * b) :
    3 * n^2 ≤ 8 * c := by
  have hFrac := accepted_pair_fraction (n : ℤ) (a : ℤ) (b : ℤ)
    (by exact_mod_cast hn) (by exact_mod_cast ha)
    (by exact_mod_cast hb) (by exact_mod_cast hab)
    (by exact_mod_cast hbn)
  have hCardInt : (c : ℤ) + (a : ℤ) * a + a =
      (a : ℤ) * b + (a : ℤ) * b := by exact_mod_cast hCard
  have hResult : 3 * (n : ℤ)^2 ≤ 8 * (c : ℤ) := by
    nlinarith only [hFrac, hCardInt]
  exact_mod_cast hResult

def sourceRectangle : Finset (Core × Core) :=
  acceptedRectangle upperQuarter upperThird

theorem sourceRectangle_card : sourceRectangle.card =
    upperQuarter.card * upperThird.card - upperQuarter.card +
      (upperThird.card - upperQuarter.card) * upperQuarter.card := by
  exact acceptedRectangle_card upperQuarter upperThird quarter_subset_third

end Cryptopals.Rsa39PairPopulation

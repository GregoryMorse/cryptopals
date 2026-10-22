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

theorem acceptedRectangle_sound (A B : Finset α) (value : α → Nat)
    (U : Nat)
    (hA : ∀ x ∈ A, 3 * U ≤ 4 * value x)
    (hB : ∀ x ∈ B, 2 * U ≤ 3 * value x)
    (pair : α × α) (h : pair ∈ acceptedRectangle A B) :
    pair.1 ≠ pair.2 ∧ U * U ≤ 2 * (value pair.1 * value pair.2) := by
  rcases acceptedRectangle_members A B pair h with
    ⟨hFirst, hSecond, hNe⟩ | ⟨hSecond, hNotFirst, hFirst⟩
  · exact ⟨hNe, full_width_of_upper_bands _ _ _
      (hA _ hFirst) (hB _ hSecond)⟩
  · have hNe : pair.1 ≠ pair.2 := by
      intro equality
      exact hNotFirst (by simpa [← equality] using hFirst)
    have hWidth := full_width_of_upper_bands
      (value pair.2) (value pair.1) U
      (hA _ hFirst) (hB _ hSecond)
    exact ⟨hNe, by simpa only [Nat.mul_comm] using hWidth⟩

theorem acceptedRectangle_subset_product (A B G : Finset α)
    (hA : A ⊆ G) (hB : B ⊆ G) :
    acceptedRectangle A B ⊆ G.product G := by
  intro pair hPair
  rcases acceptedRectangle_members A B pair hPair with
    ⟨hFirst, hSecond, _⟩ | ⟨hFirst, _, hSecond⟩
  · exact Finset.mem_product.mpr ⟨hA hFirst, hB hSecond⟩
  · exact Finset.mem_product.mpr ⟨hB hFirst, hA hSecond⟩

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

theorem rectangle_count_identity (a b c : Nat)
    (hab : a ≤ b)
    (hCard : c = a * b - a + (b - a) * a) :
    c + a * a + a = a * b + a * b := by
  have hMul : a ≤ a * b := by
    by_cases hZero : a = 0
    · simp [hZero]
    · have hPositive : 1 ≤ b := by omega
      simpa only [mul_one] using Nat.mul_le_mul_left a hPositive
  have hDiff : (b - a) * a + a * a = b * a := by
    calc
      _ = ((b - a) + a) * a := by rw [add_mul]
      _ = b * a := by rw [Nat.sub_add_cancel hab]
  have hSub : a * b - a + a = a * b := Nat.sub_add_cancel hMul
  have hComm : b * a = a * b := Nat.mul_comm _ _
  omega

def sourceRectangle : Finset (Core × Core) :=
  acceptedRectangle upperQuarter upperThird

theorem sourceRectangle_card : sourceRectangle.card =
    upperQuarter.card * upperThird.card - upperQuarter.card +
      (upperThird.card - upperQuarter.card) * upperQuarter.card := by
  exact acceptedRectangle_card upperQuarter upperThird quarter_subset_third

/-- Abstract cardinal variables keep the kernel from unfolding a 2^1022-
element interval while composing the source counts. The equalities identify
those variables with the actual source filters and pair rectangle. -/
theorem source_rectangle_fraction
    (h : PublishedThetaBound)
    (n a b c : Nat)
    (hn : n = primeCores.card)
    (ha : a = upperQuarter.card)
    (hb : b = upperThird.card)
    (hc : c = sourceRectangle.card) :
    3 * n^2 ≤ 8 * c := by
  obtain ⟨_, hN, hA, hB⟩ := source_band_counts_from_published h
  have hAB : a ≤ b := by
    rw [ha, hb]
    exact Finset.card_le_card quarter_subset_third
  have hBN : b ≤ n := by
    rw [hb, hn]
    exact Finset.card_le_card (Finset.filter_subset _ _)
  have hSourceCard := sourceRectangle_card
  rw [← ha, ← hb, ← hc] at hSourceCard
  have hMain := rectangle_count_identity a b c hAB hSourceCard
  apply rectangle_fraction_of_card n a b c
  · simpa only [hn] using hN
  · simpa only [hn, ha] using hA
  · simpa only [hn, hb] using hB
  · exact hAB
  · exact hBN
  · exact hMain

end Cryptopals.Rsa39PairPopulation

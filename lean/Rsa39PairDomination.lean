import Rsa39FirstHitLaw
import Rsa39SourcePairLaw

/-!
Pair rejection from conditional subuniform prime laws. No independence or
normalization of the completed searches is assumed: stopping can remove
mass. The source's certified good rectangle leaves at most 5/8 bad pairs.
-/

namespace Cryptopals.Rsa39PairDomination

open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PairPopulation
open Cryptopals.Rsa39SourcePairLaw
open MeasureTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem rejected_product_fraction
    {α : Type*} [DecidableEq α] (good : Finset α) (accepted : Finset (α × α))
    (hSubset : accepted ⊆ good.product good)
    (hPopulation : 3 * good.card^2 ≤ 8 * accepted.card) :
    8 * (good.product good \ accepted).card ≤ 5 * good.card^2 := by
  have hUpper := Finset.card_le_card hSubset
  rw [Finset.product_eq_sprod, Finset.card_product] at hUpper
  rw [Finset.card_sdiff_of_subset hSubset, Finset.product_eq_sprod, Finset.card_product, pow_two]
  rw [pow_two] at hPopulation
  omega

theorem weighted_pair_rejection_bound
    {Ω α : Type*} [MeasurableSpace Ω] [DecidableEq α]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (good : Finset α) (hGood : 0 < good.card) (bad : Finset (α × α))
    (hMembers : ∀ pair ∈ bad, pair.1 ∈ good ∧ pair.2 ∈ good)
    (hPopulation : 8 * bad.card ≤ 5 * good.card^2)
    (current : Set Ω) (first : α → Set Ω) (pairEvent : α → α → Set Ω) (failure : Set Ω)
    (hFirst : ∀ p ∈ good, (good.card : ℝ) * P.real (first p) ≤ P.real current)
    (hSecond : ∀ pair ∈ bad, (good.card : ℝ) * P.real (pairEvent pair.1 pair.2) ≤ P.real (first pair.1))
    (hCoverage : failure ⊆ ⋃ pair : {pair : α × α // pair ∈ bad}, pairEvent pair.val.1 pair.val.2) :
    P.real failure ≤ (5 : ℝ) / 8 * P.real current := by
  classical
  let n : ℝ := good.card
  have hN : 0 < n := by dsimp only [n]; exact_mod_cast hGood
  have hPair (pair : {pair : α × α // pair ∈ bad}) :
      n^2 * P.real (pairEvent pair.val.1 pair.val.2) ≤ P.real current := by
    have hLeft := (hMembers pair.val pair.property).1
    calc
      n^2 * P.real (pairEvent pair.val.1 pair.val.2) =
          n * (n * P.real (pairEvent pair.val.1 pair.val.2)) := by ring
      _ ≤ n * P.real (first pair.val.1) :=
        mul_le_mul_of_nonneg_left (hSecond pair.val pair.property) (le_of_lt hN)
      _ ≤ P.real current := hFirst pair.val.1 hLeft
  have hUnion : P.real failure ≤
      ∑ pair : {pair : α × α // pair ∈ bad}, P.real (pairEvent pair.val.1 pair.val.2) :=
    (measureReal_mono hCoverage).trans (measureReal_iUnion_fintype_le _)
  have hScaled : n^2 * P.real failure ≤ (bad.card : ℝ) * P.real current := by
    calc
      n^2 * P.real failure ≤
          n^2 * ∑ pair : {pair : α × α // pair ∈ bad}, P.real (pairEvent pair.val.1 pair.val.2) :=
        mul_le_mul_of_nonneg_left hUnion (sq_nonneg n)
      _ = ∑ pair : {pair : α × α // pair ∈ bad}, n^2 * P.real (pairEvent pair.val.1 pair.val.2) :=
        Finset.mul_sum _ _ _
      _ ≤ ∑ _pair : {pair : α × α // pair ∈ bad}, P.real current :=
        Finset.sum_le_sum (fun pair _ => hPair pair)
      _ = (bad.card : ℝ) * P.real current := by simp
  have hCount : (8 : ℝ) * bad.card ≤ 5 * n^2 := by dsimp only [n]; exact_mod_cast hPopulation
  have hFinal : n^2 * (8 * P.real failure) ≤ n^2 * (5 * P.real current) := by
    calc
      n^2 * (8 * P.real failure) = 8 * (n^2 * P.real failure) := by ring
      _ ≤ 8 * ((bad.card : ℝ) * P.real current) := mul_le_mul_of_nonneg_left hScaled (by norm_num)
      _ = (8 * (bad.card : ℝ)) * P.real current := by ring
      _ ≤ (5 * n^2) * P.real current := mul_le_mul_of_nonneg_right hCount measureReal_nonneg
      _ = n^2 * (5 * P.real current) := by ring
  have hCancelled := le_of_mul_le_mul_left hFinal (pow_pos hN 2)
  linarith

/-- The source cardinalities are kept abstract during kernel checking, as
in `source_cardinal_pair_law`; the explicit equalities tie every count to
the actual source prime population and certified rectangle. -/
theorem source_cardinal_rejected_fraction
    {α : Type*} [DecidableEq α] (good : Finset α) (accepted : Finset (α × α))
    (hSubset : accepted ⊆ good.product good) (hPublished : PublishedThetaBound)
    (n a b c : Nat) (hn : n = primeCores.card) (ha : a = upperQuarter.card)
    (hb : b = upperThird.card) (hc : c = sourceRectangle.card)
    (hGoodCard : good.card = n) (hAcceptedCard : accepted.card = c) :
    8 * (good.product good \ accepted).card ≤ 5 * good.card^2 := by
  apply rejected_product_fraction good accepted hSubset
  have hPopulation := source_rectangle_fraction hPublished n a b c hn ha hb hc
  simpa only [hGoodCard, hAcceptedCard] using hPopulation

end Cryptopals.Rsa39PairDomination

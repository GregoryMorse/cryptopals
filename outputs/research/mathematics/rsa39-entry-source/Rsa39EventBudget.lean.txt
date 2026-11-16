import Rsa39TotalProbability
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

/-!
The finite union accounting for the actual default Challenge 39 call budgets.
The event families are indexed by *potential* calls, including calls skipped by
early exit. Source coverage and the per-call laws remain explicit premises;
no fixed trace or empirical prime table is promoted to an OS distribution law.
-/

namespace Cryptopals.Rsa39EventBudget

open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39FailureEvents
open Cryptopals.Rsa39TotalProbability
open Finset MeasureTheory

private theorem finite_union_budget
    {Ω ι : Type*} [MeasurableSpace Ω] [Fintype ι]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bad : ι → Set Ω) (cell : ℝ)
    (hCell : ∀ i, P.real (bad i) ≤ cell) :
    P.real (⋃ i, bad i) ≤ Fintype.card ι * cell := by
  calc
    P.real (⋃ i, bad i) ≤ ∑ i, P.real (bad i) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ _i : ι, cell := by
      apply sum_le_sum
      intro i _
      exact hCell i
    _ = Fintype.card ι * cell := by simp

theorem indexed_failure_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (trace : Ω → List KeyRound)
    (mrBad : Fin (2^27) → Set Ω)
    (primeBad : Fin 512 → Set Ω)
    (samplerBad : Fin (2^34) → Set Ω)
    (extraFailure : Set Ω)
    (hMrCover : {ω | Misclassified (trace ω)} ⊆ ⋃ i, mrBad i)
    (hPrimeCover : {ω | CleanPrimeFailure (trace ω)} ⊆
      (⋃ i, primeBad i) ∪ (⋃ i, samplerBad i))
    (hExtraCover : extraFailure ⊆ ⋃ i, samplerBad i)
    (hMrCell : ∀ i, P.real (mrBad i) ≤ (1 : ℝ) / 2^160)
    (hPrimeCell : ∀ i, P.real (primeBad i) ≤ (1 : ℝ) / 2^192)
    (hSamplerCell : ∀ i, P.real (samplerBad i) ≤ (1 : ℝ) / 2^256)
    (hPair : P.real {ω | CleanPairExhaustion (trace ω)} ≤
      (1 : ℝ) / 2^160) :
    P.real ({ω | TotalFailure (trace ω)} ∪ extraFailure) <
      (1 : ℝ) / 2^128 := by
  have hMrUnion : P.real (⋃ i, mrBad i) ≤ (1 : ℝ) / 2^133 := by
    have h := finite_union_budget P mrBad ((1 : ℝ) / 2^160) hMrCell
    calc
      P.real (⋃ i, mrBad i) ≤ (2^27 : ℝ) * (1 / 2^160) := by
        simpa only [Fintype.card_fin, Nat.cast_pow, Nat.cast_ofNat] using h
      _ = (1 : ℝ) / 2^133 := by norm_num
  have hPrimeUnion : P.real (⋃ i, primeBad i) ≤ (1 : ℝ) / 2^183 := by
    have h := finite_union_budget P primeBad ((1 : ℝ) / 2^192) hPrimeCell
    calc
      P.real (⋃ i, primeBad i) ≤ (512 : ℝ) * (1 / 2^192) := by
        simpa only [Fintype.card_fin, Nat.cast_ofNat] using h
      _ = (1 : ℝ) / 2^183 := by norm_num
  have hSamplerUnion : P.real (⋃ i, samplerBad i) ≤
      (1 : ℝ) / 2^222 := by
    have h := finite_union_budget P samplerBad ((1 : ℝ) / 2^256) hSamplerCell
    calc
      P.real (⋃ i, samplerBad i) ≤ (2^34 : ℝ) * (1 / 2^256) := by
        simpa only [Fintype.card_fin, Nat.cast_pow, Nat.cast_ofNat] using h
      _ = (1 : ℝ) / 2^222 := by norm_num
  let mr : Set Ω := ⋃ i, mrBad i
  let prime : Set Ω := ⋃ i, primeBad i
  let sampler : Set Ω := ⋃ i, samplerBad i
  let pair : Set Ω := {ω | CleanPairExhaustion (trace ω)}
  let failure : Set Ω := {ω | TotalFailure (trace ω)}
  have hSubset : failure ∪ extraFailure ⊆
      mr ∪ (prime ∪ (sampler ∪ pair)) := by
    intro ω hω
    rcases hω with hTrace | hExtra
    · rcases total_failure_partitioned (trace ω) hTrace with
        hWrong | hPrime | hPair
      · exact Or.inl (hMrCover hWrong)
      · rcases hPrimeCover hPrime with hPrime | hSampler
        · exact Or.inr (Or.inl hPrime)
        · exact Or.inr (Or.inr (Or.inl hSampler))
      · exact Or.inr (Or.inr (Or.inr hPair))
    · exact Or.inr (Or.inr (Or.inl (hExtraCover hExtra)))
  have hOne := measureReal_union_le (μ := P) mr (prime ∪ (sampler ∪ pair))
  have hTwo := measureReal_union_le (μ := P) prime (sampler ∪ pair)
  have hThree := measureReal_union_le (μ := P) sampler pair
  have hNumeric : (1 : ℝ) / 2^133 + 1 / 2^183 +
      1 / 2^222 + 1 / 2^160 < 1 / 2^128 := by norm_num
  have hTotal := measureReal_mono (μ := P) hSubset
  dsimp [failure] at hTotal ⊢
  dsimp [mr, prime, sampler, pair] at hOne hTwo hThree hTotal
  have hSum : P.real ({ω | TotalFailure (trace ω)} ∪ extraFailure) ≤
      P.real (⋃ i, mrBad i) + P.real (⋃ i, primeBad i) +
        P.real (⋃ i, samplerBad i) +
          P.real {ω | CleanPairExhaustion (trace ω)} := by
    calc
      _ ≤ P.real (mr ∪ (prime ∪ (sampler ∪ pair))) := hTotal
      _ ≤ P.real mr + P.real (prime ∪ (sampler ∪ pair)) := hOne
      _ ≤ P.real mr +
          (P.real prime + P.real (sampler ∪ pair)) :=
        add_le_add_right hTwo _
      _ ≤ P.real mr +
          (P.real prime + (P.real sampler + P.real pair)) :=
        add_le_add_right (add_le_add_right hThree _) _
      _ = P.real (⋃ i, mrBad i) + P.real (⋃ i, primeBad i) +
          P.real (⋃ i, samplerBad i) +
            P.real {ω | CleanPairExhaustion (trace ω)} := by
        dsimp [mr, prime, sampler, pair]
        ring
  have hBudget : P.real ({ω | TotalFailure (trace ω)} ∪ extraFailure) ≤
      (1 : ℝ) / 2^133 + 1 / 2^183 + 1 / 2^222 + 1 / 2^160 := by
    exact le_trans hSum
      (add_le_add (add_le_add (add_le_add hMrUnion hPrimeUnion)
        hSamplerUnion) hPair)
  exact lt_of_le_of_lt hBudget hNumeric

end Cryptopals.Rsa39EventBudget

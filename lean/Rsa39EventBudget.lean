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
    (hMrCover : {ω | Misclassified (trace ω)} ⊆ ⋃ i, mrBad i)
    (hPrimeCover : {ω | CleanPrimeFailure (trace ω)} ⊆
      (⋃ i, primeBad i) ∪ (⋃ i, samplerBad i))
    (hMrCell : ∀ i, P.real (mrBad i) ≤ (1 : ℝ) / 2^160)
    (hPrimeCell : ∀ i, P.real (primeBad i) ≤ (1 : ℝ) / 2^192)
    (hSamplerCell : ∀ i, P.real (samplerBad i) ≤ (1 : ℝ) / 2^256)
    (hPair : P.real {ω | CleanPairExhaustion (trace ω)} ≤
      (1 : ℝ) / 2^160) :
    P.real {ω | TotalFailure (trace ω)} < (1 : ℝ) / 2^128 := by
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
  have hMr : P.real {ω | Misclassified (trace ω)} ≤
      (1 : ℝ) / 2^133 :=
    le_trans (measureReal_mono hMrCover) hMrUnion
  have hPrime : P.real {ω | CleanPrimeFailure (trace ω)} ≤
      (1 : ℝ) / 2^183 + 1 / 2^222 := by
    calc
      P.real {ω | CleanPrimeFailure (trace ω)} ≤
          P.real ((⋃ i, primeBad i) ∪ (⋃ i, samplerBad i)) :=
        measureReal_mono hPrimeCover
      _ ≤ P.real (⋃ i, primeBad i) +
          P.real (⋃ i, samplerBad i) := measureReal_union_le _ _
      _ ≤ (1 : ℝ) / 2^183 + 1 / 2^222 :=
        add_le_add hPrimeUnion hSamplerUnion
  exact total_failure_below_two_pow_128 P trace hMr hPrime hPair

end Cryptopals.Rsa39EventBudget

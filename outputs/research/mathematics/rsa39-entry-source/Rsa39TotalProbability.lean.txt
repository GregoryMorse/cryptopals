import Rsa39FailureEvents
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

/-!
The Challenge 39 total-failure budget is conditional on *source-specific*
event bounds, rather than silently promoting the numeric budget to a result
about the host. `Rsa39FailureEvents` proves the event inclusion. The remaining
obligation is to derive the three inputs below from the IID OS stream,
Miller–Rabin witnesses, published prime count, and pair distribution.
-/

namespace Cryptopals.Rsa39TotalProbability

open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39FailureEvents
open MeasureTheory

theorem total_failure_below_two_pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (trace : Ω → List KeyRound)
    (hMisclassified :
      P.real {ω | Misclassified (trace ω)} ≤ (1 : ℝ) / 2^133)
    (hPrimeFailure :
      P.real {ω | CleanPrimeFailure (trace ω)} ≤
        (1 : ℝ) / 2^183 + 1 / 2^222)
    (hPairExhaustion :
      P.real {ω | CleanPairExhaustion (trace ω)} ≤ (1 : ℝ) / 2^160) :
    P.real {ω | TotalFailure (trace ω)} < (1 : ℝ) / 2^128 := by
  let wrong : Set Ω := {ω | Misclassified (trace ω)}
  let prime : Set Ω := {ω | CleanPrimeFailure (trace ω)}
  let pair : Set Ω := {ω | CleanPairExhaustion (trace ω)}
  let failure : Set Ω := {ω | TotalFailure (trace ω)}
  have hSubset : failure ⊆ wrong ∪ (prime ∪ pair) := by
    intro ω hω
    rcases total_failure_partitioned (trace ω) hω with hWrong | hPrime | hPair
    · exact Or.inl hWrong
    · exact Or.inr (Or.inl hPrime)
    · exact Or.inr (Or.inr hPair)
  have hUnion : P.real failure ≤ P.real wrong + P.real prime + P.real pair := by
    calc
      P.real failure ≤ P.real (wrong ∪ (prime ∪ pair)) :=
        measureReal_mono hSubset
      _ ≤ P.real wrong + P.real (prime ∪ pair) :=
        measureReal_union_le wrong (prime ∪ pair)
      _ ≤ P.real wrong + P.real prime + P.real pair := by
        linarith [measureReal_union_le (μ := P) prime pair]
  have hNumeric : (1 : ℝ) / 2^133 +
      (1 / 2^183 + 1 / 2^222) + 1 / 2^160 < 1 / 2^128 := by
    norm_num
  dsimp [failure] at hUnion ⊢
  dsimp [wrong] at hUnion hMisclassified
  dsimp [prime] at hUnion hPrimeFailure
  dsimp [pair] at hUnion hPairExhaustion
  linarith

end Cryptopals.Rsa39TotalProbability

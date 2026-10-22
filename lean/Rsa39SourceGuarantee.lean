import Rsa39StrongQuarter
import Rsa39SourceTotalFailure

/-!
Final default fresh-key guarantee for the actual bounded RSA byte source.
The strong-liar count is proved, not assumed. The remaining external model
premises are IID uniform OS bytes and the named published theta estimate.
-/

namespace Cryptopals.Rsa39SourceGuarantee

open Cryptopals.Rsa39StrongQuarter
open Cryptopals.Rsa39SourceTotalFailure
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinHost
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option exponentiation.threshold 1000000

theorem candidate_source_quarter (word : Nat) (hComposite : ¬Nat.Prime (candidateWord word)) :
    4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3 := by
  have hLower := (candidateWord_range word).1
  have hModulus : 3 ≤ candidateWord word := by omega
  exact source_quarter_of_full_quarter (candidateWord word) hModulus
    (full_source_quarter (candidateWord word) hModulus (candidateWord_odd word) hComposite)

theorem wrong_or_no_key_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPublished : PublishedThetaBound) (steps : Nat) (hBudget : 2^34 ≤ steps) :
    P.real {ω | WrongOrNoKey bytes steps ω} ≤
        (1 : ℝ) / 2^134 + (1 / 2^222 + (1 / 2^183 + 1 / 2^160)) ∧
      P.real {ω | WrongOrNoKey bytes steps ω} < (1 : ℝ) / 2^128 :=
  Cryptopals.Rsa39SourceTotalFailure.wrong_or_no_key_probability P bytes
    hIndependent hMeasurable hUniform hPublished candidate_source_quarter steps hBudget

end Cryptopals.Rsa39SourceGuarantee

import Rsa39ReportedKeySound
import Rsa39SlotSelector

/-!
Disjoint categories of reported-key unsoundness and source sampler faults are
charged once in the finite RSA failure budget. Recheck `some` failures for a
composite factor require the broader accepted-composite bridge still tracked
in Round 04c.4.
-/

namespace Cryptopals.Rsa39ReportedFaultUnion

open Cryptopals.Rsa39ReportedKeySound
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def ReportOrSamplerFault {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  EverUnsoundReportedKey bytes ω ∨
    observedSamplerFault witnessPass bytes ω

theorem report_or_sampler_fault_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat,
      ¬Nat.Prime (candidateWord word) →
        4 * (passingSamples (candidateWord word)).card ≤
          candidateWord word - 3) :
    P.real {ω | ReportOrSamplerFault bytes ω} <
      (1 : ℝ) / 2^133 := by
  have hReport := unsound_report_probability P bytes hIndependent
    hMeasurable hUniform hQuarter
  have hSampler := observedSamplerFault_probability P witnessPass
    bytes hIndependent hMeasurable hUniform
  have hUnion : {ω | ReportOrSamplerFault bytes ω} =
      {ω | EverUnsoundReportedKey bytes ω} ∪
        {ω | observedSamplerFault witnessPass bytes ω} := by
    ext ω
    rfl
  rw [hUnion]
  have hNumeric : (1 : ℝ) / 2^134 + 1 / 2^222 <
      1 / 2^133 := by norm_num
  exact lt_of_le_of_lt
    ((measureReal_union_le _ _).trans (add_le_add hReport hSampler))
    hNumeric

end Cryptopals.Rsa39ReportedFaultUnion

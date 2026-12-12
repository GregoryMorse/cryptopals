import Fault66ActualHostEventCoverage
import OverapproximatedAbortBound

set_option autoImplicit false
set_option Elab.async false

/-! The final probabilistic transfer obligation for an on-demand host result.
    Synthetic failure on any reserved exhausted table only enlarges the bad
    event. A literal host must still be shown to agree with the source model
    whenever the reserved source has no exhausted table. -/
namespace Cryptopals.Fault66ActualSourceResultTransfer

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66ActualHostEventCoverage
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.OverapproximatedAbortBound

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World

noncomputable def syntheticAbort (source : Source) : Bool :=
  by
    classical
    exact decide (source ∈ samplerExhaustion
      (fun index (sample : Source) => sample.1 index))

theorem synthetic_abort_covered (source : Source)
    (failed : syntheticAbort source = true) :
    source ∈ samplerExhaustion
      (fun index (sample : Source) => sample.1 index) := by
  classical
  exact of_decide_eq_true (by simpa only [syntheticAbort] using failed)

theorem actual_result_wrong_or_missing_at_most_target
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : Source => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set Source)))
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0))
    (actualResult : Source → Option Nat)
    (cleanAgreement : ∀ source,
      source ∉ samplerExhaustion
        (fun index (sample : Source) => sample.1 index) →
      actualResult source = idealHostResult templates full
        syntheticAbort base publicPoint source) :
    (uniformOn (Set.univ : Set Source)).real
      {source | actualResult source ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  let abort : Set Source := samplerExhaustion
    (fun index (sample : Source) => sample.1 index)
  let model := idealHostResult templates full syntheticAbort
    base publicPoint
  have missingOnAbort : ∀ source ∈ abort,
      model source ≠ some secret := by
    intro source aborted
    change source ∈ samplerExhaustion
      (fun index (sample : Source) => sample.1 index) at aborted
    have failed : syntheticAbort source = true :=
      by
        classical
        simp [syntheticAbort, aborted]
    simp [model, idealHostResult,
      Cryptopals.Fault66FiniteHostCoverage.modeledHostResult, failed]
  have modelBound :
      (uniformOn (Set.univ : Set Source)).real
        {source | model source ≠ some secret} ≤
          (1 : ℝ) / 2 ^ 128 := by
    exact ideal_host_wrong_or_missing_at_most_target
      templates full length templateKnown templateFull drawLaw
      syntheticAbort synthetic_abort_covered base publicPoint
      secret nonzero given encoded
  exact actual_bad_at_most
    (uniformOn (Set.univ : Set Source)) abort actualResult model
    secret ((1 : ℝ) / 2 ^ 128) missingOnAbort cleanAgreement
    modelBound

end Cryptopals.Fault66ActualSourceResultTransfer

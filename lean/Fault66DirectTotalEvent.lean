import Fault66DirectStageEvent
import Fault66SourceEventTotal
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

set_option autoImplicit false
set_option Elab.async false

/-! Join the direct source tree's stage-exhaustion half-budget with the
bounded raw-sampler half-budget. Both source laws remain explicit premises. -/
namespace Cryptopals.Fault66DirectTotalEvent

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66SamplerExhaustionBudget

private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

def stageExhaustion {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω) : Set Ω :=
  ⋃ stage : Fin 123, stageFailure (frames stage) (reached stage)

theorem wrong_or_missing_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (choiceLaw : ∀ stage history
      (choice : Fin (choices (frames stage) history)),
      P.real (reached stage (history ++ [choice.val])) ≤
        P.real (reached stage history) /
          (choices (frames stage) history : ℝ))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (wrongOrMissing : Set Ω)
    (coverage : wrongOrMissing ⊆
      stageExhaustion frames reached ∪ samplerExhaustion draws) :
    P.real wrongOrMissing ≤ (1 : ℝ) / 2 ^ 128 := by
  have stages : P.real (stageExhaustion frames reached) ≤
      (1 : ℝ) / 2 ^ 129 := by
    exact all_stage_exhaustions_at_most_half
      P frames reached choiceLaw
  have sampler : P.real (samplerExhaustion draws) ≤
      (1 : ℝ) / 2 ^ 129 := by
    exact all_uniform_raw_requests_exhaustion_at_most_half P draws drawLaw
  calc
    P.real wrongOrMissing ≤
        P.real (stageExhaustion frames reached ∪ samplerExhaustion draws) :=
      measureReal_mono coverage
    _ ≤ P.real (stageExhaustion frames reached) +
        P.real (samplerExhaustion draws) := measureReal_union_le _ _
    _ ≤ (1 : ℝ) / 2 ^ 129 + (1 : ℝ) / 2 ^ 129 :=
      add_le_add stages sampler
    _ = (1 : ℝ) / 2 ^ 128 := by norm_num [pow_succ]

end Cryptopals.Fault66DirectTotalEvent

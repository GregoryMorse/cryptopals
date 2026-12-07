import Fault66HalfBudgetSource
import Fault66SamplerExhaustionBudget

set_option autoImplicit false

/-! Join the ideal fault-trial and bounded scalar-sampler allocations. The
uniform raw-table laws are explicit; correspondence between the ideal fault
table and any particular host entropy source is a separate obligation. -/
namespace Cryptopals.Fault66CombinedFailureBudget

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree

private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem ideal_plus_sampler_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (law : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P) :
    (↑((123 : ℚ) *
      Cryptopals.Fault66VariableChoiceComposition.failureMass
        (choiceCount (sourceTrials frames))
        (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage []) : ℝ) +
      P.real (⋃ index : Fin requests,
        {ω | Cryptopals.Rsa39FirstPrimeLaw.firstGood
          (fun raw => decide
            (raw.val % (2 * 2 ^ 124) <
              Cryptopals.Fault66UniformScalarSampler.scalarBound))
          (List.ofFn (draws index ω)) = none}) ≤
        (1 : ℝ) / 2 ^ 128 := by
  have idealQ := Cryptopals.Fault66HalfBudgetSource.full_length_source_ideal_budget_129
    frames
  have idealR :
      (↑((123 : ℚ) *
        Cryptopals.Fault66VariableChoiceComposition.failureMass
          (choiceCount (sourceTrials frames))
          (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
          Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage []) : ℝ) ≤
        (1 : ℝ) / 2 ^ 129 := by
    simpa using (Rat.cast_le (K := ℝ)).mpr idealQ
  have samplerR :=
    Cryptopals.Fault66SamplerExhaustionBudget.all_uniform_raw_requests_exhaustion_at_most_half
      P draws law
  have halves : (1 : ℝ) / 2 ^ 129 + (1 : ℝ) / 2 ^ 129 =
      (1 : ℝ) / 2 ^ 128 := by norm_num [pow_succ]
  linarith

end Cryptopals.Fault66CombinedFailureBudget

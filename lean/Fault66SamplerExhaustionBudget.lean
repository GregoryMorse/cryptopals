import Fault66UniformScalarSampler
import Fault66AdaptiveHazardBudget

set_option autoImplicit false

/-! A union bound for every scalar request in the configured full-width
execution. Dependence between requests is allowed; each marginal bound is
an explicit source-law premise. -/
namespace Cryptopals.Fault66SamplerExhaustionBudget

open MeasureTheory ProbabilityTheory

private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem all_requests_exhaustion_at_most_half
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (rejected : Fin requests → Set Ω)
    (each : ∀ index, P.real (rejected index) ≤ (1 : ℝ) / 2 ^ 256) :
    P.real (⋃ index, rejected index) ≤ (1 : ℝ) / 2 ^ 129 := by
  have numeric : (requests : ℝ) / 2 ^ 256 ≤ (1 : ℝ) / 2 ^ 129 := by
    norm_num [requests, Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials,
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage]
  calc
    P.real (⋃ index, rejected index) ≤
        ∑ index : Fin requests, P.real (rejected index) :=
          measureReal_iUnion_fintype_le _
    _ ≤ ∑ _index : Fin requests, (1 : ℝ) / 2 ^ 256 := by
      apply Finset.sum_le_sum
      intro index _
      exact each index
    _ = (requests : ℝ) / 2 ^ 256 := by simp [div_eq_mul_inv]
    _ ≤ (1 : ℝ) / 2 ^ 129 := numeric

theorem all_uniform_raw_requests_exhaustion_at_most_half
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (draws : Fin requests → Ω → RawTable)
    (law : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P) :
    P.real (⋃ index : Fin requests,
      {ω | Cryptopals.Rsa39FirstPrimeLaw.firstGood
        (fun raw => decide
          (raw.val % (2 * 2 ^ 124) <
            Cryptopals.Fault66UniformScalarSampler.scalarBound))
        (List.ofFn (draws index ω)) = none}) ≤
          (1 : ℝ) / 2 ^ 129 := by
  apply all_requests_exhaustion_at_most_half P
  intro index
  exact Cryptopals.Fault66UniformScalarSampler.capped_sampler_source_exhaustion
    P (draws index) (law index)

end Cryptopals.Fault66SamplerExhaustionBudget

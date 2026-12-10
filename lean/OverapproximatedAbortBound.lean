import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! A synthetic model may declare failure on more reserved random-source
slots than an on-demand implementation ever visits. Agreement is needed only
outside the synthetic abort event to transfer an upper failure bound. -/
namespace Cryptopals.OverapproximatedAbortBound

open MeasureTheory

theorem actual_bad_subset_model_bad {Ω : Type*} {Answer : Type*}
    (abort : Set Ω) (actual model : Ω → Option Answer)
    (expected : Answer)
    (modelMissingOnAbort : ∀ run ∈ abort,
      model run ≠ some expected)
    (cleanAgreement : ∀ run ∉ abort,
      actual run = model run) :
    {run | actual run ≠ some expected} ⊆
      {run | model run ≠ some expected} := by
  intro run actualBad
  change actual run ≠ some expected at actualBad
  change model run ≠ some expected
  by_cases aborted : run ∈ abort
  · exact modelMissingOnAbort run aborted
  · rw [cleanAgreement run aborted] at actualBad
    exact actualBad

theorem actual_bad_mass_le_model_bad {Ω : Type*} {Answer : Type*}
    [MeasurableSpace Ω] (P : Measure Ω) [IsFiniteMeasure P]
    (abort : Set Ω) (actual model : Ω → Option Answer)
    (expected : Answer)
    (modelMissingOnAbort : ∀ run ∈ abort,
      model run ≠ some expected)
    (cleanAgreement : ∀ run ∉ abort,
      actual run = model run) :
    P.real {run | actual run ≠ some expected} ≤
      P.real {run | model run ≠ some expected} := by
  exact measureReal_mono
    (actual_bad_subset_model_bad abort actual model expected
      modelMissingOnAbort cleanAgreement)

theorem actual_bad_at_most {Ω : Type*} {Answer : Type*}
    [MeasurableSpace Ω] (P : Measure Ω) [IsFiniteMeasure P]
    (abort : Set Ω) (actual model : Ω → Option Answer)
    (expected : Answer) (limit : ℝ)
    (modelMissingOnAbort : ∀ run ∈ abort,
      model run ≠ some expected)
    (cleanAgreement : ∀ run ∉ abort,
      actual run = model run)
    (modelBound : P.real {run | model run ≠ some expected} ≤ limit) :
    P.real {run | actual run ≠ some expected} ≤ limit := by
  exact (actual_bad_mass_le_model_bad P abort actual model expected
    modelMissingOnAbort cleanAgreement).trans modelBound

end Cryptopals.OverapproximatedAbortBound

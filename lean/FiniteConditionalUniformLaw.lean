import Fault66FiniteProductMeasure
import Mathlib.Probability.ConditionalProbability

set_option autoImplicit false
set_option Elab.async false

/-! A conditional uniform law for the entire next finite source implies the
exact mass of every counted subevent. The law concerns the source after a
reached history; it is not inferred from a marginal uniform distribution. -/
namespace Cryptopals.FiniteConditionalUniformLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure

theorem conditional_uniform_count
    {Ω X : Type*} [MeasurableSpace Ω]
    [MeasurableSpace X] [MeasurableSingletonClass X]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (state : Set Ω) (stateMeasurable : MeasurableSet state)
    (sample : Ω → X) (sampleMeasurable : Measurable sample)
    (base good : Finset X) (included : good ⊆ base)
    (sourceLaw : (P[|state]).map sample =
      uniformOn (base : Set X)) :
    P.real (state ∩ {run | sample run ∈ good}) =
      P.real state * ((good.card : ℝ) / base.card) := by
  classical
  let event : Set Ω := {run | sample run ∈ good}
  have goodMeasurable : MeasurableSet (good : Set X) :=
    Finset.measurableSet _
  have conditional : (P[|state]) event =
      (uniformOn (base : Set X)) (good : Set X) := by
    have mapped := congrArg
      (fun law : Measure X => law (good : Set X)) sourceLaw
    change (P[|state]) (sample ⁻¹' (good : Set X)) = _
    simpa only [Measure.map_apply sampleMeasurable goodMeasurable]
      using mapped
  have counted :
      ((P[|state]) event).toReal =
        (good.card : ℝ) / base.card := by
    rw [conditional]
    exact uniform_finset_subset base good included
  change (P (state ∩ event)).toReal =
    (P state).toReal * ((good.card : ℝ) / base.card)
  rw [← cond_mul_eq_inter stateMeasurable event P,
    ENNReal.toReal_mul, counted]
  ring

end Cryptopals.FiniteConditionalUniformLaw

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

/-- Conditioning a uniform finite product on one fixed prior value and an
    admitted next-source fiber leaves the next source uniform on that fiber.
    This is a joint conditional law, not merely a marginal law. -/
theorem fixed_prior_uniform_next
    {Past X : Type*} [Fintype Past] [Fintype X]
    [MeasurableSpace (Past × X)]
    [MeasurableSingletonClass (Past × X)]
    [MeasurableSpace X] [MeasurableSingletonClass X]
    (past : Past) (base : Finset X) :
    let fiber : Finset (Past × X) := ({past} : Finset Past).product base
    ((uniformOn (Set.univ : Set (Past × X)))[|(fiber : Set (Past × X))]).map
      Prod.snd = uniformOn (base : Set X) := by
  classical
  intro fiber
  have fiberMeasurable : MeasurableSet (fiber : Set (Past × X)) :=
    Finset.measurableSet _
  have condEq :
      (uniformOn (Set.univ : Set (Past × X)))[|(fiber : Set (Past × X))] =
        uniformOn (fiber : Set (Past × X)) := by
    change (Measure.count[|Set.univ])[|(fiber : Set (Past × X))] =
      Measure.count[|(fiber : Set (Past × X))]
    rw [cond_cond_eq_cond_inter MeasurableSet.univ fiberMeasurable Measure.count]
    simp
  rw [condEq]
  apply Measure.ext_of_singleton
  intro x
  rw [Measure.map_apply (measurable_of_countable (Prod.snd : Past × X → X))
    (measurableSet_singleton x)]
  by_cases hx : x ∈ base
  · have intersection :
        (fiber : Set (Past × X)) ∩
          (Prod.snd ⁻¹' ({x} : Set X)) = {(past, x)} := by
      ext ⟨prior, value⟩
      change ((prior, value) ∈ ({past} : Finset Past).product base ∧
        value = x) ↔ (prior, value) = (past, x)
      constructor
      · intro member
        exact Prod.ext
          (Finset.mem_singleton.mp (Finset.mem_product.mp member.1).1)
          member.2
      · intro same
        have priorEq := congrArg Prod.fst same
        have valueEq := congrArg Prod.snd same
        exact ⟨Finset.mem_product.mpr
          ⟨Finset.mem_singleton.mpr priorEq, valueEq ▸ hx⟩, valueEq⟩
    rw [uniformOn, cond_apply fiberMeasurable, intersection,
      Measure.count_singleton]
    have baseMeasurable : MeasurableSet (base : Set X) :=
      Finset.measurableSet _
    rw [uniformOn, cond_apply baseMeasurable]
    have baseIntersection : (base : Set X) ∩ {x} = {x} := by
      ext value
      simp [hx]
    rw [baseIntersection, Measure.count_singleton]
    have fiberCard : fiber.card = base.card := by
      simp [fiber]
    simp [Measure.count_apply_finset, fiberCard]
  · have intersection :
        (fiber : Set (Past × X)) ∩
          (Prod.snd ⁻¹' ({x} : Set X)) = ∅ := by
      ext ⟨prior, value⟩
      change ((prior, value) ∈ ({past} : Finset Past).product base ∧
        value = x) ↔ False
      constructor
      · intro member
        exact hx (member.2 ▸ (Finset.mem_product.mp member.1).2)
      · intro falseValue
        exact False.elim falseValue
    have baseIntersection : (base : Set X) ∩ {x} = ∅ := by
      ext value
      simp [hx]
    rw [uniformOn, cond_apply fiberMeasurable, intersection]
    rw [uniformOn, cond_apply (Finset.measurableSet base), baseIntersection]
    simp

end Cryptopals.FiniteConditionalUniformLaw

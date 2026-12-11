import FiniteAdaptiveNextUniform

set_option autoImplicit false
set_option Elab.async false

/-! Pull back a reached-prior/admitted-next conditioning event from a finite
uniform product along a measurable source map. The source map need not be
injective; its full uniform pushforward law is the explicit premise. -/
namespace Cryptopals.FiniteReachedMapConditional

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteAdaptiveNextUniform

theorem reached_admitted_next_uniform
    {Source Past Next : Type*}
    [MeasurableSpace Source]
    [Fintype Past] [Fintype Next]
    [MeasurableSpace (Past × Next)]
    [MeasurableSingletonClass (Past × Next)]
    [MeasurableSpace Next] [MeasurableSingletonClass Next]
    (P : Measure Source)
    (coordinates : Source → Past × Next)
    (measurableCoordinates : Measurable coordinates)
    (uniformSource : P.map coordinates =
      uniformOn (Set.univ : Set (Past × Next)))
    (reached : Finset Past) (admitted : Finset Next)
    (reachedPositive : 0 < reached.card) :
    (P[|coordinates ⁻¹'
      (reached.product admitted : Set (Past × Next))]).map
        (fun source => (coordinates source).2) =
      uniformOn (admitted : Set Next) := by
  classical
  let fiber : Set (Past × Next) := reached.product admitted
  let event : Set Source := coordinates ⁻¹' fiber
  have fiberMeasurable : MeasurableSet fiber :=
    Finset.measurableSet _
  have eventMeasurable : MeasurableSet event :=
    fiberMeasurable.preimage measurableCoordinates
  have sndMeasurable : Measurable (Prod.snd : Past × Next → Next) :=
    measurable_of_countable _
  have nextMeasurable : Measurable (fun source => (coordinates source).2) :=
    sndMeasurable.comp measurableCoordinates
  have conditionalTransport :
      (P[|event]).map (fun source => (coordinates source).2) =
        ((P.map coordinates)[|fiber]).map Prod.snd := by
    apply Measure.ext_of_singleton
    intro value
    rw [Measure.map_apply nextMeasurable
      (measurableSet_singleton value)]
    rw [Measure.map_apply sndMeasurable
      (measurableSet_singleton value)]
    rw [cond_apply eventMeasurable, cond_apply fiberMeasurable]
    have intersection :
        event ∩ (fun source => (coordinates source).2) ⁻¹'
          ({value} : Set Next) =
          coordinates ⁻¹' (fiber ∩ Prod.snd ⁻¹' {value}) := by
      ext source
      simp [event, fiber]
    rw [intersection]
    rw [Measure.map_apply measurableCoordinates
      (fiberMeasurable.inter
        ((measurableSet_singleton value).preimage sndMeasurable))]
    rw [Measure.map_apply measurableCoordinates fiberMeasurable]
  rw [uniformSource] at conditionalTransport
  simpa only [event, fiber] using
    conditionalTransport.trans
      (reached_prior_uniform_next reached admitted reachedPositive)

end Cryptopals.FiniteReachedMapConditional

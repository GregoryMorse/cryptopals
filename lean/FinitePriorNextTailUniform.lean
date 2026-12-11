import FinitePriorNextTailCoordinates
import FiniteSourceEquivUniform
import FiniteReachedMapConditional

set_option autoImplicit false
set_option Elab.async false

/-! Reorder the prior/current/tail bijection into past/current product form
and transfer the complete finite ideal-source law to it. This permits
conditioning on any positive-mass reached subset of past states. -/
namespace Cryptopals.FinitePriorNextTailUniform

open MeasureTheory ProbabilityTheory
open Cryptopals.FinitePriorNextTailCoordinates
open Cryptopals.FiniteSourceEquivUniform
open Cryptopals.FiniteReachedMapConditional

variable {Index Table World : Type*}
  [DecidableEq Index] (prior : Index → Prop) [DecidablePred prior]
  (next : Index) (fresh : ¬ prior next)

def Past :=
  ((({i : Index // prior i} → Table) × World) ×
    (Tail prior next fresh → Table))

def sourcePastNextCoordinates :
    ((Index → Table) × World) ≃
      (Past (Table := Table) (World := World) prior next fresh × Table) := by
  let split := sourceCoordinates (Table := Table) (World := World)
    prior next fresh
  exact {
    toFun := fun source =>
      (((split source).1, (split source).2.2), (split source).2.1)
    invFun := fun parts =>
      split.symm (parts.1.1, (parts.2, parts.1.2))
    left_inv := by
      intro source
      change split.symm ((split source).1,
        ((split source).2.1, (split source).2.2)) = source
      exact split.symm_apply_apply source
    right_inv := by
      intro parts
      change (((split (split.symm
        (parts.1.1, (parts.2, parts.1.2)))).1,
        (split (split.symm
          (parts.1.1, (parts.2, parts.1.2)))).2.2),
        (split (split.symm
          (parts.1.1, (parts.2, parts.1.2)))).2.1) = parts
      rw [split.apply_symm_apply]
      cases parts with
      | mk pair current => cases pair; rfl
  }

theorem source_past_next_uniform
    [Fintype Index] [Fintype Table] [Fintype World]
    [Fintype (Past (Table := Table) (World := World)
      prior next fresh)]
    [MeasurableSpace ((Index → Table) × World)]
    [MeasurableSingletonClass ((Index → Table) × World)]
    [MeasurableSpace
      (Past (Table := Table) (World := World) prior next fresh × Table)]
    [MeasurableSingletonClass
      (Past (Table := Table) (World := World) prior next fresh × Table)] :
    (uniformOn (Set.univ : Set ((Index → Table) × World))).map
      (sourcePastNextCoordinates (Table := Table) (World := World)
        prior next fresh) =
      uniformOn (Set.univ : Set
        (Past (Table := Table) (World := World)
          prior next fresh × Table)) := by
  classical
  exact uniform_equiv (sourcePastNextCoordinates
    (Table := Table) (World := World) prior next fresh)

theorem source_reached_admitted_next_uniform
    [Fintype Index] [Fintype Table] [Fintype World]
    [Fintype (Past (Table := Table) (World := World)
      prior next fresh)]
    [MeasurableSpace ((Index → Table) × World)]
    [MeasurableSingletonClass ((Index → Table) × World)]
    [MeasurableSpace
      (Past (Table := Table) (World := World) prior next fresh × Table)]
    [MeasurableSingletonClass
      (Past (Table := Table) (World := World) prior next fresh × Table)]
    [MeasurableSpace Table] [MeasurableSingletonClass Table]
    (reached : Finset
      (Past (Table := Table) (World := World) prior next fresh))
    (admitted : Finset Table)
    (reachedPositive : 0 < reached.card) :
    let coordinates := sourcePastNextCoordinates
      (Table := Table) (World := World) prior next fresh
    ((uniformOn (Set.univ : Set ((Index → Table) × World)))[|
      coordinates ⁻¹' (reached.product admitted : Set _)]).map
        (fun source => (coordinates source).2) =
      uniformOn (admitted : Set Table) := by
  intro coordinates
  classical
  have measurableCoordinates : Measurable
      (coordinates : ((Index → Table) × World) → _) :=
    measurable_of_countable _
  exact reached_admitted_next_uniform
    (uniformOn (Set.univ : Set ((Index → Table) × World)))
    coordinates measurableCoordinates
    (source_past_next_uniform (Table := Table) (World := World)
      prior next fresh)
    reached admitted reachedPositive

end Cryptopals.FinitePriorNextTailUniform

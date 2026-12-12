import FinitePriorNextTailUniform
import Mathlib.Probability.HasLaw

set_option autoImplicit false
set_option Elab.async false
set_option linter.style.haveILetI false

/-! A coordinate of a finite uniform indexed table source remains uniform
    after adjoining an arbitrary finite ideal-world coordinate. -/
namespace Cryptopals.FiniteUniformIndexedCoordinate

open MeasureTheory ProbabilityTheory
open Cryptopals.FinitePriorNextTailUniform
open Cryptopals.FinitePriorNextTailCoordinates

theorem uniform_indexed_coordinate_law
    {Index Table World : Type*}
    [Fintype Index] [Fintype Table] [Fintype World]
    [Nonempty Index] [Nonempty Table] [Nonempty World]
    [DecidableEq Index]
    [MeasurableSpace ((Index → Table) × World)]
    [MeasurableSingletonClass ((Index → Table) × World)]
    [MeasurableSpace Table] [MeasurableSingletonClass Table]
    (index : Index) :
    HasLaw (fun source : (Index → Table) × World => source.1 index)
      (uniformOn (Set.univ : Set Table))
      (uniformOn (Set.univ : Set ((Index → Table) × World))) := by
  classical
  let prior : Index → Prop := fun _ => False
  have fresh : ¬ prior index := by simp [prior]
  letI : DecidablePred prior := fun _ => isFalse (by simp [prior])
  letI : Fintype (Remaining prior) := by
    dsimp [Remaining]
    infer_instance
  letI : Fintype (Tail prior index fresh) := by
    dsimp [Tail]
    infer_instance
  letI : Fintype
      (Past (Table := Table) (World := World) prior index fresh) := by
    dsimp [Past]
    infer_instance
  letI : MeasurableSpace
      (Past (Table := Table) (World := World) prior index fresh × Table) := ⊤
  haveI : MeasurableSingletonClass
      (Past (Table := Table) (World := World) prior index fresh × Table) := by
    infer_instance
  let coordinates := sourcePastNextCoordinates
    (Table := Table) (World := World) prior index fresh
  haveI : Nonempty
      (Past (Table := Table) (World := World) prior index fresh) := by
    let source : (Index → Table) × World :=
      (fun _ => Classical.choice ‹Nonempty Table›,
        Classical.choice ‹Nonempty World›)
    exact ⟨(coordinates source).1⟩
  have coordEq (source : (Index → Table) × World) :
      (coordinates source).2 = source.1 index := by
    change (sourceCoordinates (Table := Table) prior index fresh source).2.1 =
      source.1 index
    exact source_next (Table := Table) prior index fresh source
  have law := source_reached_admitted_next_uniform
    (Table := Table) (World := World) prior index fresh
    (Finset.univ : Finset
      (Past (Table := Table) (World := World) prior index fresh))
    (Finset.univ : Finset Table) (by exact Fintype.card_pos)
  dsimp only at law
  have eventUniv :
      coordinates ⁻¹' ((Finset.univ : Finset
        (Past (Table := Table) (World := World) prior index fresh)).product
        (Finset.univ : Finset Table) : Set _) = Set.univ := by
    ext source
    simp
  rw [eventUniv, cond_univ] at law
  simp only [Finset.coe_univ] at law
  have mapEq :
      (uniformOn (Set.univ : Set ((Index → Table) × World))).map
        (fun source => source.1 index) =
          uniformOn (Set.univ : Set Table) := by
    have funEq :
        (fun source : (Index → Table) × World => source.1 index) =
          (fun source => (coordinates source).2) :=
      funext (fun source => (coordEq source).symm)
    rw [funEq]
    exact law
  exact ⟨(measurable_of_countable _).aemeasurable, mapEq⟩

end Cryptopals.FiniteUniformIndexedCoordinate

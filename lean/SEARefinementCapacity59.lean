import SEAResolveCapacity59
import SEARefinementUnvisited
import SEAControllerCollectionCallWork

set_option autoImplicit false
set_option Elab.async false

/-! Bound the accumulated diagnostic counter of the actual refinement loop.
    Before the volume fits in 62 bits all charges are zero. Every reached
    update replaces an ambiguous slot by a singleton, losing at least one
    bit of volume, including on an unsuccessful matching pass. -/
namespace Cryptopals.SEARefinementCapacity59

open SEAResolveCapacity59 SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point resolve)
open SEARefinementLoopMeaning SEARefinementLoopProgram SEARefinementUnvisited
open SEAControllerFallback SEAControllerExactCompletion SEAControllerObservationDomain

variable {p : Nat} [Fact (Nat.Prime p)]

theorem volume_set (xs : List Observation) (index : Nat) (old : Observation) (value : Int)
    (found : xs[index]? = some old) :
    volume xs = old.candidates.length *
      volume (xs.set index (SEARefinementSlotWork.singleton old value)) := by
  induction xs generalizing index with
  | nil => simp at found
  | cons x xs ih =>
      cases index with
      | zero =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at found
          subst x
          simp [volume, SEARefinementSlotWork.singleton]
      | succ i =>
          have tail := ih i (by simpa using found)
          simp only [List.set_cons_succ, volume, List.map_cons, List.prod_cons] at tail ⊢
          rw [tail, Nat.mul_left_comm]

theorem size_drop (state : State) (index : Nat) (old : Observation) (value : Int)
    (found : state.observations[index]? = some old)
    (multiple : 1 < old.candidates.length)
    (positive : 0 < volume state.observations) :
    (volume (SEARefinementState.update state index old value).observations).size <
      (volume state.observations).size := by
  let after := volume (SEARefinementState.update state index old value).observations
  have eq : volume state.observations = old.candidates.length * after :=
    volume_set state.observations index old value found
  have half : 2 * after ≤ volume state.observations :=
    (Nat.mul_le_mul_right after multiple).trans_eq eq.symm
  have under := Nat.lt_size_self (volume state.observations)
  have pos := Nat.size_pos.mpr positive
  have pow : 2 ^ (volume state.observations).size =
      2 ^ ((volume state.observations).size - 1) * 2 := by
    rw [← pow_succ, Nat.sub_add_cancel pos]
  rw [pow] at under
  have small : after.size ≤ (volume state.observations).size - 1 :=
    Nat.size_le.mpr (by omega)
  change after.size < _
  omega

def remaining (state : State) : Nat := min (volume state.observations).size 63

theorem charge_step (config : Configuration p) (root limit : Nat)
    (points : List (Point config)) (before after : State)
    (ready : PrimeReady after.observations 1) (fits : limit ≤ 2147483647)
    (drop : (volume after.observations).size < (volume before.observations).size) :
    (resolve config root limit points after).counter +
        remaining after * (points.length * limit) ≤
      remaining before * (points.length * limit) := by
  have cap := SEAControllerCollectionCallWork.resolve_counter_bound config root limit points after ready
  by_cases positive : 0 < (resolve config root limit points after).counter
  · have size := (positive_guards config.csharp config.verifyObservations false
        (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
        (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
        points after.observations (2 * root + 2) limit ready fits positive).2
    have scaled := Nat.mul_le_mul_right (points.length * limit)
      (show remaining after + 1 ≤ remaining before by unfold remaining; omega)
    rw [Nat.succ_mul] at scaled
    omega
  · have scaled := Nat.mul_le_mul_right (points.length * limit)
      (show remaining after ≤ remaining before by unfold remaining; omega)
    omega

attribute [local irreducible] SEARefinementStepProgram.run resolve

theorem loop_capacity (config : Configuration p) (root limit : Nat)
    (points : List (Point config)) (steps : List (Auxiliary p)) (state : State)
    (spent refinements : Nat) (pending : List Nat)
    (fits : limit ≤ 2147483647) (domain : Domain config steps state)
    (schedule : AmbiguousSchedule config root limit points steps state spent refinements pending) :
    (loop config root limit points steps state spent refinements pending).matchingWork ≤
      spent + remaining state * (points.length * limit) := by
  induction pending generalizing state spent refinements with
  | nil => exact Nat.le_add_right _ _
  | cons index rest ih =>
      obtain ⟨⟨old, found, multiple⟩, tail⟩ := schedule
      have inside := (List.getElem?_eq_some_iff.mp found).1
      obtain ⟨step, previous, selected, atIndex, same⟩ :=
        SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 inside
      have equal := Option.some.inj (atIndex.symm.trans found)
      subst previous
      let first := SEARefinementStepProgram.run config root limit points step state index spent refinements
      have next := (head_preserves config root limit points steps state index spent refinements
        step old domain found same).1
      have shape := SEARefinementStepMeaning.run_shape config root limit points step state
        index spent refinements old domain.1 domain.2.2.2 found same
      have drop : (volume first.state.observations).size < (volume state.observations).size := by
        unfold first
        rw [shape.1]
        exact size_drop state index old (residue config step) found multiple
          (volume_positive _ (sound_nonempty config state domain.1))
      have charge := charge_step config root limit points state first.state next.2.1 fits drop
      have raised : first.matchingWork =
          spent + (resolve config root limit points first.state).counter := by
        unfold first
        rw [shape.1, shape.2.2.2.2]
      have bound : first.matchingWork + remaining first.state * (points.length * limit) ≤
          spent + remaining state * (points.length * limit) := by omega
      simp only [loop, selected]
      split
      · exact le_trans (Nat.le_add_right _ _) bound
      · exact le_trans (Nat.le_add_right _ _) bound
      · rename_i declined
        exact le_trans (ih first.state first.matchingWork first.refinements next
          (tail step selected declined)) bound

theorem start_capacity (config : Configuration p) (root limit : Nat)
    (points : List (Point config)) (steps : List (Auxiliary p)) (state : State)
    (spent refinements : Nat) (fits : limit ≤ 2147483647)
    (domain : Domain config steps state) :
    (start config root limit points steps state spent refinements).matchingWork ≤
      spent + 63 * (points.length * limit) := by
  have bound := loop_capacity config root limit points steps state spent refinements _ fits domain
    (start_schedule config root limit points steps state spent refinements domain)
  exact le_trans bound (Nat.add_le_add_left
    (Nat.mul_le_mul_right _ (min_le_right _ 63)) spent)

end Cryptopals.SEARefinementCapacity59

import SEARefinementEntry

set_option autoImplicit false
set_option Elab.async false

/-! Remaining pending slots retain their original observations. Together
with computed index uniqueness this proves that each reached refinement
really starts from an ambiguous source slot. A declined traversal has
consumed the entire pending list; final certification remains R7.3. -/
namespace Cryptopals.SEARefinementUnvisited

open SEAObservationStepContext SchoofPrimeResidue SEARefinementLoopProgram SEARefinementLoopMeaning
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)

variable {p : Nat} [Fact (Nat.Prime p)]

def Untouched (source : List SEAControllerFallback.Observation) (state : State) (pending : List Nat) : Prop :=
  ∀ index ∈ pending, state.observations[index]? = source[index]?

noncomputable def AmbiguousSchedule (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) : List Nat → Prop
  | [] => True
  | index :: rest =>
      (∃ previous, state.observations[index]? = some previous ∧ 1 < previous.candidates.length) ∧
      ∀ step, steps[index]? = some step →
        (SEARefinementStepProgram.run config root limit points step state index spent refinements).result = .ok none →
        AmbiguousSchedule config root limit points steps
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).state
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).refinements rest

attribute [local irreducible] SEARefinementStepProgram.run

theorem head_untouched (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (source : List SEAControllerFallback.Observation) (state : State) (index spent refinements : Nat)
    (step : Auxiliary p) (previous : SEAControllerFallback.Observation) (rest : List Nat) (domain : Domain config steps state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (distinct : ∀ other ∈ rest, index ≠ other) (untouched : Untouched source state (index :: rest)) :
    Untouched source (SEARefinementStepProgram.run config root limit points step state index spent refinements).state rest := by
  have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous
    domain.1 domain.2.2.2 found same
  intro other member
  rw [shape.1]
  change (state.observations.set index (SEARefinementSlotWork.singleton previous (residue config step)))[other]? = source[other]?
  rw [SEARefinementSlotWork.untouched_slot index other (residue config step) state.observations previous (distinct other member)]
  exact untouched other (List.mem_cons_of_mem _ member)

theorem actual_schedule (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (source : List SEAControllerFallback.Observation) (state : State) (spent refinements : Nat)
    (pending : List Nat) (domain : Domain config steps state) (unique : pending.Nodup)
    (selected : ∀ index ∈ pending, index ∈ SEAPendingIndexProgram.indices config.verifyObservations source)
    (untouched : Untouched source state pending) :
    AmbiguousSchedule config root limit points steps state spent refinements pending := by
  induction pending generalizing state spent refinements with
  | nil => trivial
  | cons index rest ih =>
      obtain ⟨previous, original, multiple⟩ := (SEAPendingIndexMeaning.pending_iff config.verifyObservations source index).mp (selected index List.mem_cons_self)
      have found := (untouched index List.mem_cons_self).trans original
      have within := (List.getElem?_eq_some_iff.mp found).1
      obtain ⟨chosen, old, chosenAt, oldAt, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 within
      have sameOld := Option.some.inj (oldAt.symm.trans found)
      subst old
      refine ⟨⟨previous, found, multiple⟩, ?_⟩
      intro step actual _
      have sameStep := Option.some.inj (chosenAt.symm.trans actual)
      have sameEll : previous.ell = (step.ell : Int) := by simpa only [sameStep] using same
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found sameEll
      have distinct : ∀ other ∈ rest, index ≠ other := by
        intro other member equal
        subst other
        exact (List.nodup_cons.mp unique).1 member
      have tailUntouched := head_untouched config root limit points steps source state index spent refinements step previous rest
        domain found sameEll distinct untouched
      exact ih _ _ _ next.1 (List.nodup_cons.mp unique).2
        (fun other member => selected other (List.mem_cons_of_mem _ member)) tailUntouched

theorem start_schedule (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (domain : Domain config steps state) :
    AmbiguousSchedule config root limit points steps state spent refinements
      (SEAPendingIndexProgram.indices config.verifyObservations state.observations) :=
  actual_schedule config root limit points steps state.observations state spent refinements _ domain
    (SEAPendingIndexMeaning.no_duplicate_indices config.verifyObservations state.observations)
    (fun _ member => member) (fun _ _ => rfl)

theorem none_visits_all (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (returned : (loop config root limit points steps state spent refinements pending).result = .ok none) :
    (loop config root limit points steps state spent refinements pending).visited = pending.length := by
  induction pending generalizing state spent refinements with
  | nil => rfl
  | cons index rest ih =>
      cases selected : steps[index]? with
      | none => simp only [loop, selected, reduceCtorEq] at returned
      | some step =>
          cases first : (SEARefinementStepProgram.run config root limit points step state index spent refinements).result with
          | error failure => cases failure; simp only [loop, selected, first, reduceCtorEq] at returned
          | ok result =>
              cases result with
              | some value => simp only [loop, selected, first, Except.ok.injEq, reduceCtorEq] at returned
              | none =>
                  have laterReturned := returned
                  simp only [loop, selected, first] at laterReturned
                  have later := ih (SEARefinementStepProgram.run config root limit points step state index spent refinements).state
                    (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork
                    (SEARefinementStepProgram.run config root limit points step state index spent refinements).refinements laterReturned
                  simpa only [loop, selected, first, List.length_cons] using congrArg (fun value => value+1) later

end Cryptopals.SEARefinementUnvisited

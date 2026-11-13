import SEARefinementStepMeaning
import SEAPendingIndexWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual pending-index traversal with first return after each in-place
refinement. The selected-auxiliary access supplies the typed representation
of the source integer prime; generated slot alignment is proved separately.
Every abandoned/deferred prefix retains work, exact calls and counters. -/
namespace Cryptopals.SEARefinementLoopProgram

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  result : Except Unit (Option (Int × Nat))
  state : State
  work : Nat
  retained : Nat
  exactCalls : Nat
  matchingWork : Nat
  refinements : Nat
  resolveCalls : Nat
  visited : Nat

noncomputable def loop (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) : List Nat → Report
  | [] => ⟨.ok none, state, 1, 0, 0, spent, refinements, 0, 0⟩
  | index :: rest =>
      let accessed := SEARefinementSlotWork.readCost index steps.length+3
      match steps[index]? with
      | none => ⟨.error (), state, accessed+1, 0, 0, spent, refinements, 0, 1⟩
      | some step =>
          let first := SEARefinementStepProgram.run config root limit points step state index spent refinements
          match first.result with
          | .error () => ⟨.error (), first.state, accessed+first.work+1, first.retained, first.exactCalls,
              first.matchingWork, first.refinements, first.resolveCalls, 1⟩
          | .ok (some value) => ⟨.ok (some value), first.state, accessed+first.work+2, first.retained, first.exactCalls,
              first.matchingWork, first.refinements, first.resolveCalls, 1⟩
          | .ok none =>
              let later := loop config root limit points steps first.state first.matchingWork first.refinements rest
              ⟨later.result, later.state, accessed+first.work+later.work+3, first.retained+later.retained,
                first.exactCalls+later.exactCalls, later.matchingWork, later.refinements,
                first.resolveCalls+later.resolveCalls, later.visited+1⟩

noncomputable def start (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) : Report :=
  let pending := SEAPendingIndexProgram.compute config.verifyObservations state.observations
  let result := loop config root limit points steps state spent refinements (pending.rows.map (fun row => row.ell.toNat))
  { result with work := pending.work+result.work+3 }

theorem empty (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) :
    loop config root limit points steps state spent refinements [] =
      ⟨.ok none, state, 1, 0, 0, spent, refinements, 0, 0⟩ := rfl

end Cryptopals.SEARefinementLoopProgram

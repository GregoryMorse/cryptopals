import SEAControllerPointEntry
import SEAControllerObservationDomain
import SEAControllerFinishWork
import SEAResolveCounterWork

set_option autoImplicit false
set_option Elab.async false

/-! The source's interleaved observation/resolve/finish schedule. This is
the collection phase, before ambiguity refinement. Point entry is paid
once by start; each reached resolve and finish has its actual computed
price. root is the already computed manual square root, wired at R7's
outer entry. Administrative charges conservatively cover loop dispatch,
counter accumulation and packaging, including early terminal branches. -/
namespace Cryptopals.SEAControllerCollectionSchedule

open SEAObservationStepContext SEAObservationCollectionProgram SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

abbrev Point (config : Configuration p) := (SEAControllerPointEntry.groupCurve config).Point

def resolve (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State) :
    SEAResolveProgramWork.Report :=
  SEAResolveProgramWork.compute config.csharp config.verifyObservations false p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
    points state.observations (2*root+2) limit

structure Report where
  result : Except Unit (Option (Int × Nat))
  state : State
  work : Nat
  retained : Nat
  exactCalls : Nat
  matchingWork : Nat
  resolveCalls : Nat
  visited : Nat

def prefixWork (first : SEAObservationCollectionProgram.Report) (resolved : SEAResolveProgramWork.Report)
    (previous : Nat) : Nat :=
  first.work + resolved.work + SchoofCrtStepWork.charge previous resolved.counter + 6

noncomputable def loop (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) : List (Auxiliary p) → Report
  | [] => ⟨.ok none, state, 1, 0, 0, spent, 0, 0⟩
  | step :: rest =>
      let first := advance config step state
      if first.completed then
        let resolved := resolve config root limit points first.state
        let nextSpent := spent + resolved.counter
        let paid := prefixWork first resolved spent
        match resolved.result with
        | .error () => ⟨.error (), first.state, paid+1, first.retained, first.exactCalls, nextSpent, 1, 1⟩
        | .ok (some trace) =>
            let finished := SEAControllerFinishWork.compute config.csharp p root trace first.state.observations
            ⟨finished.result.map some, first.state, paid+finished.work+3,
              first.retained, first.exactCalls, nextSpent, 1, 1⟩
        | .ok none =>
            let later := loop config root limit points first.state nextSpent rest
            ⟨later.result, later.state, paid+later.work+3, first.retained+later.retained,
              first.exactCalls+later.exactCalls, later.matchingWork, later.resolveCalls+1, later.visited+1⟩
      else ⟨.error (), first.state, first.work+1, first.retained, first.exactCalls, spent, 0, 1⟩

noncomputable def start (config : Configuration p) (root limit : Nat) (steps : List (Auxiliary p)) : Report :=
  let entry := SEAPointPreparationEntry.compute config.csharp p config.a config.b limit config.verifyObservations
  let result := loop config root limit (SEAControllerPointEntry.points config limit) initial 0 steps
  { result with work := entry.work+result.work+3 }

attribute [local irreducible] advance resolve SEAControllerFinishWork.compute

theorem empty (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State) (spent : Nat) :
    loop config root limit points state spent [] = ⟨.ok none, state, 1, 0, 0, spent, 0, 0⟩ := rfl

theorem verified_resolve (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State)
    (checked : config.verifyObservations = true) :
    resolve config root limit points state = ⟨.ok none, 0, 5⟩ := by
  unfold resolve
  rw [checked]
  rfl

theorem verified_loop (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p)) (checked : config.verifyObservations = true) :
    (loop config root limit points state spent steps).result = .ok none ∧
      (loop config root limit points state spent steps).state =
        (SEAObservationCollectionProgram.loop config state steps).state ∧
      (loop config root limit points state spent steps).matchingWork = spent := by
  induction steps generalizing state spent with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons step rest ih =>
      have later := ih (advance config step state).state spent
      simp only [loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true,
        verified_resolve config root limit points (advance config step state).state checked, Nat.add_zero]
      rw [SEAObservationCollectionProgram.loop]
      simp only [SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      exact later

theorem state_sound (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p))
    (sound : SEAObservationCollectionMeaning.StateSound config state) :
    SEAObservationCollectionMeaning.StateSound config (loop config root limit points state spent steps).state := by
  induction steps generalizing state spent with
  | nil => exact sound
  | cons step rest ih =>
      have next := SEAObservationCollectionMeaning.advance_sound config step state sound
      rw [loop]
      simp only [SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      split
      · exact next
      · exact next
      · exact ih _ _ next

end Cryptopals.SEAControllerCollectionSchedule

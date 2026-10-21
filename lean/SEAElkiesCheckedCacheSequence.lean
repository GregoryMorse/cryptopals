import SEAElkiesCheckedCacheIndependence

set_option autoImplicit false

/-! The host retains one positive-unit cache for an entire torsion
component. Thread it through a mixed sequence of signed comparisons and
point additions. Erasing that cache preserves every returned decision
and the first source operand requesting a split. -/
namespace Cryptopals.SEAElkiesCheckedCacheSequence

open Polynomial SchoofSplitTermination SchoofIntegerZeroTest
open SchoofIntegerZeroCache SchoofSourceSplitSelection
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesSignedSameFirstSplit SEAElkiesReachedAddCacheFlow

inductive Visit (d : Nat) where
  | compare : Fin d × Bool → Visit d
  | advance : Nat → Visit d

inductive Decision where
  | comparison : Bool → Decision
  | addition : SchoofIntegerZeroCacheAdd.Stage → Decision

noncomputable def cachedVisit (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY)) :
    Visit d → Except Coordinate
      (Decision × Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY))
  | .compare candidate =>
      (cachedSignedSame p component curve arrays model cache
        a python candidate).map fun returned =>
          (Decision.comparison
            (SchoofIntegerZeroCacheSame.result returned.1), returned.2)
  | .advance steps =>
      (cachedAdd p component curve arrays model cache a steps).map
        fun returned => (Decision.addition returned.1, returned.2)

noncomputable def statelessVisit (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat} :
    Visit d → Except Coordinate Decision
  | .compare candidate =>
      (SEAElkiesSourceSamePointCall.sourceSameCall component.modulus curve
        (fun value => SchoofIntegerZeroCacheRun.statelessStep p arrays.initial
          (fun entry => model.norm entry.constant entry.timesY)
          (SEAElkiesSourceSameCacheFlow.coordinate p value))
        (SEAElkiesFrobeniusOperand.hostFrobenius python
          component.modulus curve p
          (SEAElkiesLeafTranscript.componentBase component))
        (SEAElkiesCandidateOperand.signedRaw component.modulus curve a
          (SEAElkiesLeafTranscript.componentBase component) candidate)).map
        Decision.comparison
  | .advance steps =>
      (statelessAdd p component curve arrays model a steps).map
        Decision.addition

theorem cachedVisit_erased (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (visit : Visit d) :
    (cachedVisit p component curve arrays model a python cache visit).map
      Prod.fst =
    statelessVisit p component curve arrays model a python visit := by
  cases visit with
  | compare candidate =>
      have source := cachedSignedSame_sourceCall p component curve arrays
        model cache a python candidate
      calc
        (cachedVisit p component curve arrays model a python cache
          (.compare candidate)).map Prod.fst =
          ((cachedSignedSame p component curve arrays model cache
            a python candidate).map
              (fun returned => SchoofIntegerZeroCacheSame.result
                returned.1)).map Decision.comparison := by
            cases call : cachedSignedSame p component curve arrays model
              cache a python candidate <;>
                simp [cachedVisit, call, Except.map]
        _ = statelessVisit p component curve arrays model a python
          (.compare candidate) := by
            rw [source]
            rfl
  | advance steps =>
      have erased := cachedAdd_erased p component curve arrays model
        cache a steps
      calc
        (cachedVisit p component curve arrays model a python cache
          (.advance steps)).map Prod.fst =
          ((cachedAdd p component curve arrays model cache a steps).map
            Prod.fst).map Decision.addition := by
            cases call : cachedAdd p component curve arrays model cache
              a steps <;> simp [cachedVisit, call, Except.map]
        _ = statelessVisit p component curve arrays model a python
          (.advance steps) := by
            rw [erased]
            rfl

noncomputable def runCached (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY)) :
    List (Visit d) → Except Coordinate
      (List Decision × Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY))
  | [] => .ok ([], cache)
  | visit :: rest =>
      match cachedVisit p component curve arrays model a python cache
          visit with
      | .error failed => .error failed
      | .ok (decision, next) =>
          match runCached p component curve arrays model a python next
              rest with
          | .error failed => .error failed
          | .ok (decisions, finalCache) =>
              .ok (decision :: decisions, finalCache)

noncomputable def runStateless (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat} :
    List (Visit d) → Except Coordinate (List Decision)
  | [] => .ok []
  | visit :: rest =>
      match statelessVisit p component curve arrays model a python visit with
      | .error failed => .error failed
      | .ok decision =>
          match runStateless p component curve arrays model a python rest with
          | .error failed => .error failed
          | .ok decisions => .ok (decision :: decisions)

theorem runCached_erased (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (visits : List (Visit d))
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY)) :
    (runCached p component curve arrays model a python cache visits).map
      Prod.fst =
    runStateless p component curve arrays model a python visits := by
  induction visits generalizing cache with
  | nil => rfl
  | cons visit rest ih =>
      cases call : cachedVisit p component curve arrays model a python
          cache visit with
      | error failed =>
          have stateless : statelessVisit p component curve arrays model
              a python visit = .error failed := by
            simpa [call, Except.map] using
              (cachedVisit_erased p component curve arrays model a python
                cache visit).symm
          simp [runCached, runStateless, call, stateless, Except.map]
      | ok pair =>
          obtain ⟨decision, next⟩ := pair
          have stateless : statelessVisit p component curve arrays model
              a python visit = .ok decision := by
            simpa [call, Except.map] using
              (cachedVisit_erased p component curve arrays model a python
                cache visit).symm
          cases tail : runCached p component curve arrays model a python
              next rest with
          | error failed =>
              have tailStateless : runStateless p component curve arrays
                  model a python rest = .error failed := by
                simpa [tail, Except.map] using (ih next).symm
              simp [runCached, runStateless, call, stateless, tail,
                tailStateless, Except.map]
          | ok pair =>
              obtain ⟨decisions, finalCache⟩ := pair
              have tailStateless : runStateless p component curve arrays
                  model a python rest = .ok decisions := by
                simpa [tail, Except.map] using (ih next).symm
              simp [runCached, runStateless, call, stateless, tail,
                tailStateless, Except.map]

theorem run_observation_independent (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (visits : List (Visit d))
    (first second : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY)) :
    (runCached p component curve arrays model a python first visits).map
      Prod.fst =
    (runCached p component curve arrays model a python second visits).map
      Prod.fst := by
  calc
    _ = runStateless p component curve arrays model a python visits :=
      runCached_erased p component curve arrays model a python visits first
    _ = _ :=
      (runCached_erased p component curve arrays model a python visits
        second).symm

theorem first_failure_independent (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (visits : List (Visit d))
    (first second : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (failed : Coordinate)
    (observed : runCached p component curve arrays model a python
      first visits = .error failed) :
    runCached p component curve arrays model a python second visits =
      .error failed := by
  have same := run_observation_independent p component curve arrays
    model a python visits first second
  rw [observed] at same
  cases other : runCached p component curve arrays model a python
      second visits with
  | error otherFailed =>
      have equal : otherFailed = failed := by
        simpa [other, Except.map] using same.symm
      simp [equal]
  | ok result =>
      simp [other, Except.map] at same

theorem successful_decisions_independent (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (python : Bool) {d : Nat}
    (visits : List (Visit d))
    (first second : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (decisions : List Decision)
    (finalCache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (observed : runCached p component curve arrays model a python
      first visits = .ok (decisions, finalCache)) :
    ∃ otherCache, runCached p component curve arrays model a python
      second visits = .ok (decisions, otherCache) := by
  have same := run_observation_independent p component curve arrays
    model a python visits first second
  rw [observed] at same
  cases other : runCached p component curve arrays model a python
      second visits with
  | error failed =>
      simp [other, Except.map] at same
  | ok result =>
      obtain ⟨otherDecisions, otherCache⟩ := result
      have equal : otherDecisions = decisions := by
        simpa [other, Except.map] using same.symm
      exact ⟨otherCache, by simp [equal]⟩

end Cryptopals.SEAElkiesCheckedCacheSequence

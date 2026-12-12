import SEAResolveCapacity59
import SEAControllerGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! The selected prefix is minimal for the full-modulus test. The loop
    invokes Resolve on every prefix, but only the last invocation can add
    to the matching counter. No hypothesis about the selected length. -/
namespace Cryptopals.SEACollectionCapacity59

open SEAObservationStepContext SchoofPrimeResidue SEAControllerGeneratedEntry
open SEAControllerObservationDomain SEAControllerPrimePartition59 SEAControllerExactCompletion
open SEAObservationCollectionProgram (State advance initial)
open SEAControllerCollectionSchedule (Point resolve)

def beforeCrossing (target : Nat) : Nat → List Nat → Prop
  | _, [] => True
  | m, ell :: rest => m ≤ 2 * target ∧ beforeCrossing target (m * ell) rest

theorem selector_loop (csharp : Bool) (field threshold capacity fuel previous m count : Nat)
    (values : List Nat)
    (returned : (SchoofOddSelectorProgram.loop csharp field threshold capacity
      fuel previous m count).result = .ok values) :
    beforeCrossing threshold m values := by
  induction fuel generalizing previous m count values with
  | zero =>
      rw [SchoofOddSelectorProgram.loop] at returned
      split at returned
      · cases returned
        trivial
      · cases returned
  | succ fuel ih =>
      rw [SchoofOddSelectorProgram.loop] at returned
      split at returned
      · cases returned
        trivial
      rename_i small
      cases next : (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).result with
      | error reason => simp only [next] at returned; cases returned
      | ok prime =>
          simp only [next] at returned
          cases later : (SchoofOddSelectorProgram.loop csharp field threshold capacity
              fuel prime (m * prime) (count + 1)).result with
          | error reason => simp only [later, Except.map] at returned; cases returned
          | ok tail =>
              simp only [later, Except.map] at returned
              cases returned
              exact ⟨Nat.le_of_not_gt small, ih prime (m * prime) (count + 1) tail later⟩

variable {p : Nat} [Fact (Nat.Prime p)]

theorem generated_prefix (config : Configuration p)
    (room : config.csharp = true → 4 * SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    beforeCrossing (target config) 1 ((selected config).map Auxiliary.ell) := by
  obtain ⟨values, steps, done, same⟩ := generated config room
  rw [same, done.indices]
  have returned := done.raw.returned
  unfold SchoofOddSelectorProgram.compute at returned
  split at returned
  · cases returned
  split at returned
  · cases returned
  exact selector_loop config.csharp p (target config) _ _ 2 1 0 values returned

theorem advanced_product (config : Configuration p) (step : Auxiliary p) (state : State) :
    product (advance config step state).state.observations =
      product state.observations * step.ell := by
  obtain ⟨observed, good, appended⟩ := SEAObservationCollectionTotal.advance_appends config step state
  rw [appended]
  simp [product, good.1]

attribute [local irreducible] advance resolve SEAControllerFinishWork.compute

theorem loop_capacity (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (state.observations ++ skeleton steps) 1)
    (short : beforeCrossing (2 * root + 2) (product state.observations) (steps.map Auxiliary.ell))
    (fits : limit ≤ 2147483647) :
    (SEAControllerCollectionSchedule.loop config root limit points state spent steps).matchingWork ≤
      spent + points.length * limit := by
  induction steps generalizing state spent with
  | nil => exact Nat.le_add_right _ _
  | cons step rest ih =>
      let next := (advance config step state).state
      have readyNext := advance_remaining_ready config step state rest ready
      have readyHere := reached_ready next rest readyNext
      have cap := SEAControllerCollectionCallWork.resolve_counter_bound config root limit points next readyHere
      have nextShort : beforeCrossing (2 * root + 2) (product next.observations)
          (rest.map Auxiliary.ell) := by
        unfold next
        rw [advanced_product]
        exact short.2
      have later : (SEAControllerCollectionSchedule.loop config root limit points next
          (spent + (resolve config root limit points next).counter) rest).matchingWork ≤
          spent + points.length * limit := by
        cases rest with
        | nil => exact Nat.add_le_add_left cap spent
        | cons following rest =>
            have zero : (resolve config root limit points next).counter = 0 := by
              by_contra! h
              unfold resolve at h
              have wide := (SEAResolveCapacity59.positive_guards config.csharp
                config.verifyObservations false
                (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
                (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
                points next.observations (2 * root + 2) limit readyHere fits
                (Nat.pos_of_ne_zero h)).1
              exact (Nat.not_lt.mpr nextShort.1) wide
            rw [zero, Nat.add_zero]
            exact ih next spent readyNext nextShort
      simp only [SEAControllerCollectionSchedule.loop,
        SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      split
      · exact Nat.add_le_add_left cap spent
      · exact Nat.add_le_add_left cap spent
      · exact later

theorem collection_capacity (config : Configuration p) (limit : Nat)
    (room : config.csharp = true → 4 * SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647)
    (fits : limit ≤ 2147483647) :
    (SEAControllerCollectionEntry.run config limit (selected config)).matchingWork ≤
      (SEAControllerPointEntry.points config limit).length * limit := by
  have bound := loop_capacity config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) initial 0 (selected config)
    (ready_wide config room).1 (generated_prefix config room) fits
  rw [Nat.zero_add] at bound
  exact bound

end Cryptopals.SEACollectionCapacity59

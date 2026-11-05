import SEAObservationCollectionProgram

set_option autoImplicit false
set_option Elab.async false

/-! State invariants and literal auxiliary order for the computed collector.
The public entry starts with the actual empty state; no observation/cache
transcript is supplied as a premise. Unchecked aborts preserve their last
valid prefix, and verified mode completes the entire selected prefix. -/
namespace Cryptopals.SEAObservationCollectionMeaning

open SEAObservationStepContext SEAObservationCollectionProgram SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAObservationStepProgram.compute SEAObservationStepContext.trace

def ObservationSound (config : Configuration p) (observed : SEAControllerFallback.Observation) : Prop :=
  0 < observed.ell ∧ observed.candidates ≠ [] ∧ observed.candidates.Nodup ∧
    observed.candidates.length ≤ observed.ell.toNat ∧ trace config % observed.ell ∈ observed.candidates ∧
    ∀ value ∈ observed.candidates, 0 ≤ value ∧ value < observed.ell

def StateSound (config : Configuration p) (state : State) : Prop :=
  (∀ observed ∈ state.observations, ObservationSound config observed) ∧
    (∀ item ∈ state.cache, item.1.Prime ∧ item.2 = trace config % (item.1 : Int)) ∧
    (SEAObservationCacheWork.keys state.cache).Nodup ∧
    SEAObservationOrdinaryWork.Sound (trace config) state.ordinary ∧
    state.crossChecks ≤ state.observations.length

theorem observation_of_step (config : Configuration p) (step : Auxiliary p)
    (observed : SEAControllerFallback.Observation) (sound : SEAObservationStepMeaning.Good config step observed) :
    ObservationSound config observed := by
  rcases sound with ⟨same, nonempty, distinct, count, retained, canonical⟩
  unfold ObservationSound
  rw [same]
  refine ⟨by exact_mod_cast auxiliary_positive step, nonempty, distinct, ?_, retained, canonical⟩
  simpa only [Int.toNat_natCast] using count

theorem initial_sound (config : Configuration p) : StateSound config initial := by
  simp [StateSound, initial, SEAObservationCacheWork.keys, SEAObservationOrdinaryWork.Sound]

theorem advance_sound (config : Configuration p) (step : Auxiliary p) (state : State)
    (sound : StateSound config state) : StateSound config (advance config step state).state := by
  rcases sound with ⟨oldObserved, oldCache, oldDistinct, oldOrdinary, oldCount⟩
  unfold advance
  dsimp only
  cases returned : (SEAObservationStepProgram.compute config step state.ordinary.isSome).result with
  | none => exact ⟨oldObserved, oldCache, oldDistinct, oldOrdinary, oldCount⟩
  | some observed =>
      have good := SEAObservationStepMeaning.returned_good config step state.ordinary.isSome observed returned
      have observedSound := observation_of_step config step observed good
      have ordinarySound := SEAObservationOrdinaryWork.sound_preserved (trace config) state.ordinary
        step.ell observed.candidates oldOrdinary step.prime good.2.2.2.2.1
      have appended : ∀ value ∈ state.observations ++ [observed], ObservationSound config value := by
        intro value member
        rcases List.mem_append.mp member with old | new
        · exact oldObserved value old
        · exact (List.mem_singleton.mp new).symm ▸ observedSound
      cases cached : (SEAObservationStepProgram.compute config step state.ordinary.isSome).cached with
      | none =>
          refine ⟨appended, oldCache, oldDistinct, ordinarySound, ?_⟩
          simp only [List.length_append, List.length_singleton]
          change state.crossChecks + 0 ≤ state.observations.length + 1
          omega
      | some value =>
          have exactValue := SEAObservationStepMeaning.returned_cache_exact config step
            state.ordinary.isSome value cached
          refine ⟨appended, ?_, SEAObservationCacheWork.keys_nodup _ _ _ oldDistinct, ordinarySound, ?_⟩
          · exact SEAObservationCacheWork.entries_put
              (fun key residue => key.Prime ∧ residue = trace config % (key : Int))
              step.ell value state.cache oldCache ⟨step.prime, exactValue⟩
          · simp only [List.length_append, List.length_singleton]
            change state.crossChecks + 1 ≤ state.observations.length + 1
            omega

theorem loop_sound (config : Configuration p) (state : State) (steps : List (Auxiliary p))
    (sound : StateSound config state) : StateSound config (loop config state steps).state := by
  induction steps generalizing state with
  | nil => exact sound
  | cons step rest ih =>
      have next := advance_sound config step state sound
      rw [loop]
      dsimp only
      split
      · exact ih _ next
      · exact next

theorem collect_sound (config : Configuration p) (steps : List (Auxiliary p)) :
    StateSound config (collect config steps).state :=
  loop_sound config initial steps (initial_sound config)

theorem advance_moduli (config : Configuration p) (step : Auxiliary p) (state : State)
    (completed : (advance config step state).completed = true) :
    ((advance config step state).state.observations.map (fun observed => observed.ell)) =
      state.observations.map (fun observed => observed.ell) ++ [(step.ell : Int)] := by
  unfold advance at completed ⊢
  dsimp only at completed ⊢
  split at completed
  · cases completed
  · rename_i observed returned
    have good := SEAObservationStepMeaning.returned_good config step state.ordinary.isSome observed returned
    simp only [List.map_append, List.map_cons, List.map_nil, good.1]

theorem completed_moduli (config : Configuration p) (state : State) (steps : List (Auxiliary p))
    (completed : (loop config state steps).completed = true) :
    ((loop config state steps).state.observations.map (fun observed => observed.ell)) =
      state.observations.map (fun observed => observed.ell) ++ steps.map (fun step => (step.ell : Int)) := by
  induction steps generalizing state with
  | nil => simp [loop]
  | cons step rest ih =>
      by_cases first : (advance config step state).completed = true
      · simp only [loop, first, ite_true] at completed ⊢
        rw [ih _ completed, advance_moduli config step state first]
        simp only [List.map_cons, List.append_assoc, List.singleton_append]
      · simp only [loop, first, Bool.false_eq_true, ite_false] at completed

theorem collect_verified_moduli (config : Configuration p) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true) :
    ((collect config steps).state.observations.map (fun observed => observed.ell)) =
      steps.map (fun step => (step.ell : Int)) := by
  have result := completed_moduli config initial steps (loop_verified_complete _ _ _ checked)
  simpa only [collect, initial, List.map_nil, List.nil_append] using result

theorem cache_lookup_sound (actual : Int) (cache : SEAObservationCacheWork.Cache)
    (sound : ∀ item ∈ cache, item.2 = actual % (item.1 : Int)) (key : Nat) (value : Int)
    (found : SEAObservationCacheWork.lookup key cache = some value) : value = actual % (key : Int) := by
  induction cache with
  | nil => cases found
  | cons item rest ih =>
      rcases item with ⟨previous, stored⟩
      by_cases same : previous = key
      · subst previous
        simp only [SEAObservationCacheWork.lookup, ite_true] at found
        exact Option.some.inj found ▸ sound (key, stored) List.mem_cons_self
      · simp only [SEAObservationCacheWork.lookup, same, ite_false] at found
        exact ih (fun item member => sound item (List.mem_cons_of_mem _ member)) found

theorem collect_cache_exact (config : Configuration p) (steps : List (Auxiliary p)) (key : Nat) (value : Int)
    (found : SEAObservationCacheWork.lookup key (collect config steps).state.cache = some value) :
    value = trace config % (key : Int) := by
  apply cache_lookup_sound _ _ _ key value found
  exact fun item member => ((collect_sound config steps).2.1 item member).2

def Covers (state : State) : Prop :=
  ∀ observed ∈ state.observations, observed.ell.toNat ∈ SEAObservationCacheWork.keys state.cache

theorem advance_covers (config : Configuration p) (step : Auxiliary p) (state : State)
    (checked : config.verifyObservations = true) (covers : Covers state) :
    Covers (advance config step state).state := by
  obtain ⟨observed, returned, good, stored, _⟩ :=
    SEAObservationStepMeaning.verified_complete config step state.ordinary.isSome checked
  unfold Covers advance
  dsimp only
  rw [returned]
  dsimp only
  rw [stored]
  dsimp only
  intro value member
  rw [SEAObservationCacheWork.keys_put]
  rcases List.mem_append.mp member with previous | newest
  · have present := covers value previous
    split
    · exact present
    · exact List.mem_append_left _ present
  · have same := List.mem_singleton.mp newest
    subst value
    rw [good.1]
    simp only [Int.toNat_natCast]
    split
    · assumption
    · exact List.mem_append_right _ List.mem_cons_self

theorem loop_covers (config : Configuration p) (state : State) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true) (covers : Covers state) :
    Covers (loop config state steps).state := by
  induction steps generalizing state with
  | nil => exact covers
  | cons step rest ih =>
      simp only [loop, advance_verified_complete config step state checked, ite_true]
      exact ih _ (advance_covers config step state checked covers)

theorem cache_lookup_exists (cache : SEAObservationCacheWork.Cache) (key : Nat)
    (member : key ∈ SEAObservationCacheWork.keys cache) :
    ∃ value, SEAObservationCacheWork.lookup key cache = some value := by
  induction cache with
  | nil => simp [SEAObservationCacheWork.keys] at member
  | cons item rest ih =>
      rcases item with ⟨previous, stored⟩
      by_cases same : previous = key
      · exact ⟨stored, by simp only [SEAObservationCacheWork.lookup, same, ite_true]⟩
      · have present : key ∈ SEAObservationCacheWork.keys rest := by
          change key ∈ previous :: SEAObservationCacheWork.keys rest at member
          rcases List.mem_cons.mp member with equal | present
          · exact False.elim (same equal.symm)
          · exact present
        obtain ⟨value, found⟩ := ih present
        exact ⟨value, by simpa only [SEAObservationCacheWork.lookup, same, ite_false] using found⟩

theorem collect_verified_cached (config : Configuration p) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true)
    (observed : SEAControllerFallback.Observation) (member : observed ∈ (collect config steps).state.observations) :
    SEAObservationCacheWork.lookup observed.ell.toNat (collect config steps).state.cache =
      some (trace config % observed.ell) := by
  have initialCovers : Covers initial := by simp [Covers, initial]
  have covered := loop_covers config initial steps checked initialCovers observed member
  obtain ⟨value, found⟩ := cache_lookup_exists _ observed.ell.toNat covered
  have exactValue := collect_cache_exact config steps observed.ell.toNat value found
  have positive := ((collect_sound config steps).1 observed member).1
  have natural := Int.toNat_of_nonneg (le_of_lt positive)
  rw [natural] at exactValue
  rw [exactValue] at found
  exact found

theorem advance_verified_checks (config : Configuration p) (step : Auxiliary p) (state : State)
    (checked : config.verifyObservations = true) :
    (advance config step state).state.crossChecks = state.crossChecks + 1 := by
  obtain ⟨observed, returned, _, cached, _⟩ :=
    SEAObservationStepMeaning.verified_complete config step state.ordinary.isSome checked
  simp only [advance, returned, cached]
  rfl

theorem loop_verified_checks (config : Configuration p) (state : State) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true) :
    (loop config state steps).state.crossChecks = state.crossChecks + steps.length := by
  induction steps generalizing state with
  | nil => simp [loop]
  | cons step rest ih =>
      simp only [loop, advance_verified_complete config step state checked, ite_true, ih,
        advance_verified_checks config step state checked, List.length_cons]
      omega

theorem verified_complete (config : Configuration p) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true) :
    let report := collect config steps
    report.completed = true ∧ StateSound config report.state ∧
      report.state.observations.length = steps.length ∧ report.state.crossChecks = steps.length ∧
      report.exactCalls = steps.length ∧
      ∀ observed ∈ report.state.observations,
        SEAObservationCacheWork.lookup observed.ell.toNat report.state.cache = some (trace config % observed.ell) := by
  have moduli := congrArg List.length (collect_verified_moduli config steps checked)
  simp only [List.length_map] at moduli
  refine ⟨loop_verified_complete config initial steps checked, collect_sound config steps, moduli,
    ?_, loop_verified_calls config initial steps checked, ?_⟩
  · simpa only [collect, initial, Nat.zero_add] using loop_verified_checks config initial steps checked
  · exact collect_verified_cached config steps checked

end Cryptopals.SEAObservationCollectionMeaning

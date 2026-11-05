import SEAObservationCollectionProgram

set_option autoImplicit false
set_option Elab.async false

/-! Complete collector price in the original curve/configuration and the
actual selected auxiliary list. State bounds are proved from the empty
entry, including failed prefixes, cache collisions, witness updates,
cross-check counters, append copies and retained exact retry work. -/
namespace Cryptopals.SEAObservationCollectionWork

open SEAObservationStepContext SEAObservationCollectionProgram SchoofPrimeResidue SchoofCrtStepWork

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAObservationStepProgram.compute SEAObservationStepWork.budget

def Bounded (maximum : Nat) (state : State) : Prop :=
  state.cache.length ≤ state.observations.length ∧ state.crossChecks ≤ state.observations.length ∧
    ∀ item ∈ state.cache, item.1 ≤ maximum

theorem advance_length (config : Configuration p) (step : Auxiliary p) (state : State) :
    (advance config step state).state.observations.length ≤ state.observations.length + 1 := by
  unfold advance
  dsimp only
  split
  · dsimp only; omega
  · simp only [List.length_append, List.length_singleton, le_refl]

theorem advance_bounded (config : Configuration p) (step : Auxiliary p) (state : State)
    (maximum : Nat) (within : step.ell ≤ maximum) (bounded : Bounded maximum state) :
    Bounded maximum (advance config step state).state := by
  rcases bounded with ⟨oldLength, oldChecks, oldKeys⟩
  unfold advance
  dsimp only
  split
  · exact ⟨oldLength, oldChecks, oldKeys⟩
  · cases cached : (SEAObservationStepProgram.compute config step state.ordinary.isSome).cached with
    | none =>
        refine ⟨?_, ?_, oldKeys⟩
        · simp only [List.length_append, List.length_singleton]; omega
        · simp only [List.length_append, List.length_singleton]
          change state.crossChecks + 0 ≤ state.observations.length + 1
          omega
    | some value =>
        refine ⟨?_, ?_, SEAObservationCacheWork.entries_put (fun key _ => key ≤ maximum)
          step.ell value state.cache oldKeys within⟩
        · have length := SEAObservationCacheWork.put_length step.ell value state.cache
          simp only [List.length_append, List.length_singleton]
          omega
        · simp only [List.length_append, List.length_singleton]
          change state.crossChecks + 1 ≤ state.observations.length + 1
          omega

def overhead (bits limit : Nat) : Nat :=
  SEAObservationCacheWork.budget bits limit + SEAObservationOrdinaryWork.budget bits +
    limit + (2 * bits + 1)^2 + 11

noncomputable def advanceBudget (config : Configuration p) (step : Auxiliary p) (bits limit : Nat) : Nat :=
  SEAObservationStepWork.budget config step + overhead bits limit

theorem advance_complete_cost (config : Configuration p) (step : Auxiliary p) (state : State)
    (bits limit maximum : Nat) (within : step.ell ≤ maximum) (bounded : Bounded maximum state)
    (capacity : state.observations.length ≤ limit) (maxBits : maximum.size ≤ bits)
    (countBits : limit.size ≤ bits) (oneBits : (1 : Nat).size ≤ bits) :
    (advance config step state).work + (advance config step state).retained ≤ advanceBudget config step bits limit := by
  have observed := SEAObservationStepWork.complete_cost config step state.ordinary.isSome
  simp only [Option.isSome] at observed
  have levelBits := (Nat.size_le_size within).trans maxBits
  have checksBits := (Nat.size_le_size (bounded.2.1.trans capacity)).trans countBits
  have compared := charge_bound (state.crossChecks : Int) 1 bits
    (by simpa only [Int.natAbs_natCast] using checksBits)
    (by change (1 : Nat).size ≤ bits; exact oneBits)
  unfold advance
  dsimp only
  split
  · dsimp only
    simp only [Option.isSome]
    unfold advanceBudget overhead
    omega
  · rename_i value returned
    have good := SEAObservationStepMeaning.returned_good config step state.ordinary.isSome value returned
    have ordinary := SEAObservationOrdinaryWork.complete_cost state.ordinary step.ell bits value.candidates
      ((Nat.size_le_size good.2.2.2.1).trans levelBits) oneBits
      (fun candidate member =>
        (SEAObservationStepWork.candidate_bits config step value.candidates good.2 candidate member).trans levelBits)
    cases cached : (SEAObservationStepProgram.compute config step state.ordinary.isSome).cached with
    | none =>
        dsimp only
        simp only [Option.isSome, Bool.false_eq_true, ite_false]
        unfold advanceBudget overhead
        omega
    | some residue =>
        have exactValue := SEAObservationStepMeaning.returned_cache_exact config step
          state.ordinary.isSome residue cached
        have residueBits : residue.natAbs.size ≤ bits := by
          rw [exactValue]
          exact (residue_bits config step).trans levelBits
        have cache := SEAObservationCacheWork.complete_cost bits step.ell residue state.cache levelBits residueBits
          (fun item member => (Nat.size_le_size (bounded.2.2 item member)).trans maxBits)
        have count := bounded.1.trans capacity
        have cacheBudget : SEAObservationCacheWork.budget bits state.cache.length ≤
            SEAObservationCacheWork.budget bits limit := by
          unfold SEAObservationCacheWork.budget
          gcongr
        dsimp only
        simp only [Option.isSome, ite_true]
        unfold advanceBudget overhead
        omega

noncomputable def rowsBudget (config : Configuration p) (bits limit : Nat) (steps : List (Auxiliary p)) : Nat :=
  (steps.map (fun step => advanceBudget config step bits limit + 3)).sum + 1

theorem loop_complete_cost (config : Configuration p) (state : State) (steps : List (Auxiliary p))
    (bits limit maximum : Nat) (selected : ∀ step ∈ steps, step.ell ≤ maximum)
    (bounded : Bounded maximum state) (capacity : state.observations.length + steps.length ≤ limit)
    (maxBits : maximum.size ≤ bits) (countBits : limit.size ≤ bits) (oneBits : (1 : Nat).size ≤ bits) :
    (loop config state steps).work + (loop config state steps).retained ≤ rowsBudget config bits limit steps := by
  induction steps generalizing state with
  | nil => simp [loop, rowsBudget]
  | cons step rest ih =>
      have within := selected step List.mem_cons_self
      have first := advance_complete_cost config step state bits limit maximum within bounded
        (by simp only [List.length_cons] at capacity; omega) maxBits countBits oneBits
      have next := advance_bounded config step state maximum within bounded
      have length := advance_length config step state
      have later := ih (advance config step state).state
        (fun item member => selected item (List.mem_cons_of_mem step member)) next
        (by simp only [List.length_cons] at capacity; omega)
      rw [loop]
      dsimp only
      unfold rowsBudget at later ⊢
      simp only [List.map_cons, List.sum_cons]
      split <;> dsimp only <;> omega

def maximum : List (Auxiliary p) → Nat
  | [] => 1
  | step :: rest => max step.ell (maximum rest)

theorem selected_bound (steps : List (Auxiliary p)) : ∀ step ∈ steps, step.ell ≤ maximum steps := by
  induction steps with
  | nil => simp
  | cons first rest ih =>
      intro step member
      rcases List.mem_cons.mp member with rfl | member
      · exact Nat.le_max_left _ _
      · exact (ih step member).trans (Nat.le_max_right _ _)

def bits (steps : List (Auxiliary p)) : Nat := (maximum steps).size + (steps.length + 1).size + 4

noncomputable def budget (config : Configuration p) (steps : List (Auxiliary p)) : Nat :=
  rowsBudget config (bits steps) steps.length steps

theorem complete_cost (config : Configuration p) (steps : List (Auxiliary p)) :
    (collect config steps).work + (collect config steps).retained ≤ budget config steps := by
  apply loop_complete_cost config initial steps (bits steps) steps.length (maximum steps) (selected_bound steps)
  · simp [Bounded, initial]
  · simp [initial]
  · unfold bits; omega
  · have count := Nat.size_le_size (Nat.le_succ steps.length)
    change steps.length.size ≤ (steps.length + 1).size at count
    unfold bits
    omega
  · change 1 ≤ bits steps
    unfold bits
    omega

theorem prefix_complete_cost (config : Configuration p) (selected reachedSteps : List (Auxiliary p))
    (reached : reachedSteps <+: selected) :
    (collect config reachedSteps).work + (collect config reachedSteps).retained ≤ budget config selected := by
  obtain ⟨tail, same⟩ := reached
  subst selected
  have paid := loop_complete_cost config initial reachedSteps (bits (reachedSteps ++ tail)) (reachedSteps ++ tail).length
    (maximum (reachedSteps ++ tail))
    (fun step member => selected_bound (reachedSteps ++ tail) step (List.mem_append_left tail member))
    (by simp [Bounded, initial]) (by simp [initial])
    (by unfold bits; omega)
    (by
      have count := Nat.size_le_size (Nat.le_succ (reachedSteps ++ tail).length)
      change (reachedSteps ++ tail).length.size ≤ ((reachedSteps ++ tail).length + 1).size at count
      unfold bits
      omega)
    (by change 1 ≤ bits (reachedSteps ++ tail); unfold bits; omega)
  have extended : rowsBudget config (bits (reachedSteps ++ tail)) (reachedSteps ++ tail).length reachedSteps ≤
      rowsBudget config (bits (reachedSteps ++ tail)) (reachedSteps ++ tail).length (reachedSteps ++ tail) := by
    unfold rowsBudget
    rw [List.map_append, List.sum_append]
    omega
  exact paid.trans extended

end Cryptopals.SEAObservationCollectionWork

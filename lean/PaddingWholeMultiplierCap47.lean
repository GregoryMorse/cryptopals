import PaddingMultiplierGrowth47

set_option autoImplicit false

namespace Cryptopals.PaddingWholeMultiplierCap47

open PaddingIntervals PaddingSourceController PaddingOracleSourceTrace
open PaddingMultiplierGrowth47

theorem choiceBound_some_mono (modulus b : Int)
    (fuel totalFuel : Nat) (previous cap : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (fuelLe : fuel ≤ totalFuel) (previousLe : previous ≤ cap) :
    choiceBound modulus b fuel (some previous) ≤
      choiceBound modulus b totalFuel (some cap) := by
  have positiveModulus : 0 ≤ modulus := by omega
  have fuelLeInt : (fuel : Int) ≤ (totalFuel : Int) := by exact_mod_cast fuelLe
  have widthNonnegative : 0 ≤ 3 * b := by omega
  have widthProduct := Int.mul_le_mul_of_nonneg_left fuelLeInt
    widthNonnegative
  have quotientLe :
      2 * previous + 3 * b * (fuel : Int) ≤
        2 * cap + 3 * b * (totalFuel : Int) := by omega
  have quotientProduct := Int.mul_le_mul_of_nonneg_right quotientLe
    positiveModulus
  simp only [choiceBound, Option.getD_some]
  apply max_le_max
  · omega
  · apply max_le_max
    · omega
    · omega

theorem choiceBound_none_eq_zero (modulus b : Int) (fuel : Nat) :
    choiceBound modulus b fuel none =
      choiceBound modulus b fuel (some 0) := by
  simp [choiceBound]

/-- Primitive-recursive input-only cap after a given number of successful
    controller transitions. The recurrence is intentionally explicit even when
    its numeric value is very large. -/
def cap (modulus b : Int) (totalFuel : Nat) : Nat → Int
  | 0 => 0
  | steps + 1 => choiceBound modulus b totalFuel
      (some (cap modulus b totalFuel steps))

theorem cap_step (modulus b : Int) (totalFuel steps : Nat) :
    cap modulus b totalFuel (steps + 1) =
      choiceBound modulus b totalFuel (some (cap modulus b totalFuel steps)) := rfl

theorem cap_le_next (modulus b : Int) (totalFuel steps : Nat) :
    cap modulus b totalFuel steps ≤
      cap modulus b totalFuel (steps + 1) := by
  rw [cap_step, choiceBound]
  simp only [Option.getD_some]
  have middle : cap modulus b totalFuel steps + (totalFuel : Int) ≤
      max (cap modulus b totalFuel steps + (totalFuel : Int))
        (3 * b - 1 +
          (2 * cap modulus b totalFuel steps + 3 * b * (totalFuel : Int)) *
            modulus) := le_max_left _ _
  exact le_trans (by omega) (le_trans middle (le_max_right _ _))

theorem cap_mono (modulus b : Int) (totalFuel first later : Nat)
    (order : first ≤ later) :
    cap modulus b totalFuel first ≤ cap modulus b totalFuel later := by
  induction later with
  | zero =>
    have same : first = 0 := by omega
    subst first
    exact le_refl _
  | succ step ih =>
    by_cases earlier : first ≤ step
    · exact le_trans (ih earlier) (cap_le_next modulus b totalFuel step)
    · have same : first = step + 1 := by omega
      subst first
      exact le_refl _

theorem cap_nonnegative (modulus b : Int) (totalFuel steps : Nat) :
    0 ≤ cap modulus b totalFuel steps := by
  have order : 0 ≤ steps := Nat.zero_le _
  have bound := cap_mono modulus b totalFuel 0 steps order
  simpa only [cap] using bound

/-- A selection made with any remaining budget fits the next cap value. -/
theorem choose_hit_le_next_cap (oracle : Int → Bool)
    (modulus b : Int) (state : State)
    (remaining totalFuel index : Nat) (hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (fuelLe : remaining ≤ totalFuel)
    (previousLe : state.previous.getD 0 ≤ cap modulus b totalFuel index)
    (found : (choose oracle modulus b state remaining).answer = some hit) :
    hit ≤ cap modulus b totalFuel (index + 1) := by
  have selected := choose_hit_le_choiceBound oracle modulus b state
    remaining hit positiveB threeB domain found
  have normalized : choiceBound modulus b remaining state.previous =
      choiceBound modulus b remaining (some (state.previous.getD 0)) := by
    cases state.previous <;> simp [choiceBound]
  rw [normalized] at selected
  have enlarged := choiceBound_some_mono modulus b remaining totalFuel
    (state.previous.getD 0) (cap modulus b totalFuel index)
    positiveB threeB fuelLe previousLe
  exact le_trans selected (by rw [cap_step]; exact enlarged)

/-- All multipliers stored by an executable run, and its final previous
    multiplier, fit an input-only finite cap. The index counts successful
    transitions already taken within the original query budget. -/
theorem run_multipliers_le_cap (oracle : Int → Bool)
    (modulus b : Int) (state : State)
    (remaining totalFuel index : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (previousLe : state.previous.getD 0 ≤ cap modulus b totalFuel index)
    (budgetLe : index + remaining ≤ totalFuel) :
    let result := run oracle modulus b state remaining
    result.state.previous.getD 0 ≤ cap modulus b totalFuel totalFuel ∧
      ∀ step ∈ result.steps,
        step.multiplier ≤ cap modulus b totalFuel totalFuel := by
  induction remaining using Nat.strongRecOn generalizing state index with
  | ind remaining ih =>
    have indexLe : index ≤ totalFuel := by omega
    have stateLe : state.previous.getD 0 ≤
        cap modulus b totalFuel totalFuel :=
      le_trans previousLe (cap_mono modulus b totalFuel index totalFuel indexLe)
    cases read : readout state.intervals with
    | some value =>
      rw [run.eq_def, read]
      exact ⟨stateLe, by intro step member; cases member⟩
    | none =>
      cases remaining with
      | zero =>
        rw [run.eq_def, read]
        exact ⟨stateLe, by intro step member; cases member⟩
      | succ budget =>
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          simpa [stopped] using stateLe
        | some hit =>
          by_cases positive : 0 < hit
          · have selected := choose_spec oracle modulus b state (budget + 1)
            have detail := selected.2.2.2 hit observed
            have hitBound := choose_hit_le_next_cap oracle modulus b state
              (budget + 1) totalFuel index hit positiveB threeB domain
              (by omega) previousLe observed
            have nextDomain := selected_step_domain modulus b state
              (choose oracle modulus b state (budget + 1)) hit domain positive
            have nextBudget : index + 1 +
                (budget + 1 - (choose oracle modulus b state (budget + 1)).calls) ≤
                  totalFuel := by omega
            have nextPrevious :
                (nextState state (selectedStep modulus b state
                  (choose oracle modulus b state (budget + 1)) hit)).previous.getD 0 ≤
                    cap modulus b totalFuel (index + 1) := by
              simpa only [nextState, selectedStep, Option.getD_some] using hitBound
            have later := ih
              (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)
              (by omega)
              (nextState state (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit))
              (index + 1) nextDomain nextPrevious nextBudget
            rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_left positive, dite_eq_left detail.2.2]
            dsimp only [Report.state, Report.steps]
            constructor
            · exact later.1
            · intro step member
              rcases List.mem_cons.mp member with same | tail
              · subst step
                exact le_trans hitBound
                  (cap_mono modulus b totalFuel (index + 1) totalFuel
                    (by omega))
              · exact later.2 step tail
          · rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_right positive]
            simpa [stopped] using stateLe

/-- The standard entry route starts with no previous multiplier, so its
    primitive-recursive cap depends only on public numeric inputs and budget. -/
theorem entry_multipliers_le_cap (oracle : Int → Bool)
    (modulus b : Int) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    let result := enter oracle modulus b fuel
    result.state.previous.getD 0 ≤ cap modulus b fuel fuel ∧
      ∀ step ∈ result.steps,
        step.multiplier ≤ cap modulus b fuel fuel := by
  cases fuel with
  | zero =>
    simp [enter, initialState, cap]
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have initialDomain := initial_state_domain b 1 positiveB
      have initialCap :
          (initialState b 1).previous.getD 0 ≤ cap modulus b
            (budget + 1) 0 := by
        simp [initialState, cap]
      have bounded := run_multipliers_le_cap oracle modulus b
        (initialState b 1) budget (budget + 1) 0
        positiveB threeB initialDomain initialCap (by omega)
      rw [enter, ite_eq_left accepted]
      exact bounded
    · rw [enter, ite_eq_right accepted]
      simp only [initialState, Option.getD_none]
      exact ⟨cap_nonnegative modulus b (budget + 1) (budget + 1),
        by intro step member; cases member⟩

end Cryptopals.PaddingWholeMultiplierCap47

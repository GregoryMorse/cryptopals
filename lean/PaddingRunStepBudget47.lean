import PaddingSingleWindowWork47

set_option autoImplicit false

namespace Cryptopals.PaddingRunStepBudget47

open PaddingOracleSourceTrace PaddingSourceController

/-- Every stored transition consumes at least one oracle query. This applies to
    the executable controller, including its early-stop branches. -/
theorem run_steps_le_calls (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) :
    (run oracle modulus b state fuel).steps.length ≤
      (run oracle modulus b state fuel).calls := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [run.eq_def, read]
      simp
    | none =>
      cases fuel with
      | zero =>
        rw [run.eq_def, read]
        simp
      | succ budget =>
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          simp [stopped]
        | some hit =>
          by_cases positive : 0 < hit
          · have selected := choose_spec oracle modulus b state (budget + 1)
            have detail := selected.2.2.2 hit observed
            have later := ih
              (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)
              (by omega)
              (nextState state (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit))
            rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_left positive, dite_eq_left detail.2.2]
            dsimp only [Report.steps, Report.calls, List.length_cons]
            omega
          · rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_right positive]
            simp [stopped]

/-- The shared query budget is also a bound on the number of controller steps. -/
theorem run_steps_le_fuel (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) :
    (run oracle modulus b state fuel).steps.length ≤ fuel := by
  exact Nat.le_trans (run_steps_le_calls oracle modulus b state fuel)
    (run_spec oracle modulus b state fuel).2.1

/-- The initial probe is included in the entry budget. -/
theorem entry_steps_le_fuel (oracle : Int → Bool) (modulus b : Int)
    (fuel : Nat) :
    (enter oracle modulus b fuel).steps.length ≤ fuel := by
  cases fuel with
  | zero => simp [enter]
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have bound := run_steps_le_fuel oracle modulus b (initialState b 1) budget
      rw [enter, ite_eq_left accepted]
      dsimp only
      omega
    · rw [enter, ite_eq_right accepted]
      simp

end Cryptopals.PaddingRunStepBudget47

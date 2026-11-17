import CurveFamilyReadout59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveTrialBlocks59

structure State where
  candidate : Nat
  value : Nat
  factors : List Nat
  done : Bool
deriving DecidableEq

def advance (limit : Nat) (state : State) : State :=
  if state.done then state
  else if state.candidate ≤ limit ∧ state.candidate * state.candidate ≤ state.value then
    let next := if state.candidate = 2 then 3 else state.candidate + 2
    if state.value % state.candidate = 0 then
      ⟨next, SubgroupPlan57.stripPowers state.value state.candidate, state.factors ++ [state.candidate], false⟩
    else ⟨next, state.value, state.factors, false⟩
  else ⟨state.candidate, state.value,
    state.factors ++ (if 1 < state.value ∧ state.value ≤ limit then [state.value] else []), true⟩

def steps (limit : Nat) : Nat → State → State
  | 0, state => state
  | fuel + 1, state => steps limit fuel (advance limit state)

def finish (limit fuel : Nat) (state : State) : List Nat :=
  state.factors ++ if state.done then [] else SubgroupPlan57.trialFrom limit fuel state.candidate state.value

theorem initial (limit fuel candidate value : Nat) :
    finish limit fuel ⟨candidate, value, [], false⟩ = SubgroupPlan57.trialFrom limit fuel candidate value := by
  rfl

theorem finish_step (limit fuel : Nat) (state : State) :
    finish limit (fuel + 1) state = finish limit fuel (advance limit state) := by
  cases state with
  | mk candidate value factors done =>
      cases done
      · simp only [finish, advance, Bool.false_eq_true, ↓reduceIte]
        rw [SubgroupPlan57.trialFrom]
        by_cases within : candidate ≤ limit ∧ candidate * candidate ≤ value
        · by_cases divides : value % candidate = 0
          · simp [within, divides, List.append_assoc]
          · simp [within, divides]
        · simp [within]
      · simp [finish, advance]

/-- A reusable symbolic continuation theorem. Only small closed blocks are
evaluated by later numerical certificates; the original program is unchanged. -/
theorem finish_steps (limit tail fuel : Nat) (state : State) :
    finish limit (tail + fuel) state = finish limit tail (steps limit fuel state) := by
  induction fuel generalizing state with
  | zero => simp [steps]
  | succ fuel ih =>
      rw [Nat.add_succ, finish_step]
      exact ih (advance limit state)

end Cryptopals.CurveTrialBlocks59

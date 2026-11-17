import CurveTrialBlocks59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistTrialContinuation60
open CurveTrialBlocks59

/-- Once the actual trial program stops, any unused fuel is irrelevant. -/
theorem stopped_steps (limit fuel : Nat) (state : State) (stopped : state.done = true) :
    steps limit fuel state = state := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
      simpa only [steps, advance, stopped, ↓reduceIte] using ih

theorem stopped_finish (limit fuel : Nat) (state : State) (stopped : state.done = true) :
    finish limit fuel state = state.factors := by
  simp only [finish, stopped, ↓reduceIte, List.append_nil]

end Cryptopals.TwistTrialContinuation60

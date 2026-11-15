import LllParameterQuality62
import LllTraceVerification62

set_option autoImplicit false

/-! The full parameter family specializes to the existing manual default
execution exactly, including the returned state and iteration count. -/
namespace Cryptopals.LllParameterDefault62

open LllReductionState62 LllParameterControl62

theorem execution_default_iff {m n : Nat} (state finalState : State m n) (index steps : Nat) :
    LllParameterTermination62.Execution defaultParameter state index finalState steps ↔
      LllTermination62.Execution state index finalState steps := by
  constructor
  · intro execution
    induction execution with
    | done state index ended => exact LllTermination62.Execution.done state index ended
    | step state index lower upper finalState steps tail ih =>
      apply LllTermination62.Execution.step state index lower upper finalState steps
      simpa only [default_iteration] using ih
  · intro execution
    induction execution with
    | done state index ended => exact LllParameterTermination62.Execution.done state index ended
    | step state index lower upper finalState steps tail ih =>
      apply LllParameterTermination62.Execution.step state index lower upper finalState steps
      simpa only [default_iteration] using ih

theorem finish_default {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    LllParameterTermination62.finish defaultParameter state valid index lower upper =
      LllTermination62.finish state valid index lower upper := by
  have actual := (execution_default_iff state _ index _).mp
    (LllParameterTermination62.finish_execution defaultParameter state valid index lower upper)
  have same := LllTraceVerification62.execution_unique actual
    (LllTermination62.finish_execution state valid index lower upper)
  exact congrArg₂ LllTermination62.Result.mk same.1 same.2

theorem reduction_default {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LllParameterTermination62.reduceIndependent defaultParameter basis independent =
      LllCompleteReduction62.reduceIndependent basis independent := by
  by_cases nonempty : 1 ≤ m
  · simp only [LllParameterTermination62.reduceIndependent, LllCompleteReduction62.reduceIndependent,
      dite_eq_left nonempty]
    exact finish_default _ _ _ _ _
  · simp only [LllParameterTermination62.reduceIndependent, LllCompleteReduction62.reduceIndependent,
      dite_eq_right nonempty]

theorem reduced_default_iff {m n : Nat} (state : State m n) :
    LllParameterControl62.IsReduced defaultParameter state ↔ LllReducedPrefix62.IsReduced state :=
  Iff.rfl

theorem default_quality_constant : LllParameterQuality62.alpha defaultParameter = 50 / 37 := by
  norm_num [LllParameterQuality62.alpha, LllParameterQuality62.rho, defaultParameter]

theorem default_halving_block : LllParameterQuantitative62.halvingBlock defaultParameter = 100 := by
  norm_num [LllParameterQuantitative62.halvingBlock, defaultParameter]

end Cryptopals.LllParameterDefault62

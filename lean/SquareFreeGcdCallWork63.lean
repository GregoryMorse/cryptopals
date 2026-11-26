import SquareFreeDegreeBudget63

set_option autoImplicit false

namespace Cryptopals.SquareFreeGcdCallWork63

open SquareFreeSource63

/-- The cached source performs one shared GCD in `step` and one in
    `emitted` for each active Yun round. -/
def loopWithGcdCalls (state : YunSource63.State) :
    YunSource63.Result × Nat := by
  if active : state.algebra.remaining = [1] then
    exact (⟨[], state, 0⟩, 0)
  else
    let tail := loopWithGcdCalls (YunSource63.step state)
    exact (⟨YunSource63.emitted state ++ tail.1.entries,
      tail.1.finalState, tail.1.rounds + 1⟩, tail.2 + 2)
  termination_by YunSource63.measure state
  decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_gcd_calls_result (state : YunSource63.State) :
    (loopWithGcdCalls state).1 = YunSource63.loop state := by
  rw [loopWithGcdCalls, YunSource63.loop]
  split
  · rfl
  · rename_i active
    have later := loop_with_gcd_calls_result (YunSource63.step state)
    dsimp only []
    rw [later]
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_gcd_calls_count (state : YunSource63.State) :
    (loopWithGcdCalls state).2 =
      2 * (loopWithGcdCalls state).1.rounds := by
  rw [loopWithGcdCalls]
  split
  · rfl
  · rename_i active
    have later := loop_with_gcd_calls_count (YunSource63.step state)
    dsimp only []
    omega
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_gcd_calls_eq_rounds (state : YunSource63.State) :
    (loopWithGcdCalls state).2 =
      2 * (YunSource63.loop state).rounds := by
  rw [← loop_with_gcd_calls_result state]
  exact loop_with_gcd_calls_count state

/-- One initial repeated-part GCD per square-free recursion layer, plus
    the counted Yun rounds at that layer. -/
def runGcdCalls (input : Input) : Nat :=
  let initial := YunSource63.initial input.value input.nonempty input.monic
  let here := 1 + (loopWithGcdCalls initial).2
  if remaining input = [1] then here
  else here + runGcdCalls (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_gcd_calls_eq (input : Input) :
    runGcdCalls input =
      2 * (run input).rounds + (run input).roots + 1 := by
  rw [runGcdCalls, run]
  simp only [remaining_check, dite_true]
  split
  · have counted := loop_gcd_calls_eq_rounds
      (YunSource63.initial input.value input.nonempty input.monic)
    dsimp only [SquareFreeSource63.extraction]
    omega
  · rename_i nonunit
    have counted := loop_gcd_calls_eq_rounds
      (YunSource63.initial input.value input.nonempty input.monic)
    have later := run_gcd_calls_eq (rootInput input)
    dsimp only [SquareFreeSource63.extraction]
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_gcd_calls_le_degree (input : Input) :
    runGcdCalls input ≤ 5 * (Cryptopals.GF128WordPolynomial.denote input.value).natDegree + 1 := by
  rw [run_gcd_calls_eq]
  have rounds := run_round_bound input
  have roots := run_root_degree_bound input
  omega

end Cryptopals.SquareFreeGcdCallWork63

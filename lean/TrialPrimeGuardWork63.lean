import TrialPrimeDivisorsWork63

set_option autoImplicit false

/-! Count the failed as well as successful control tests in the source trial
factorization. A guard is charged as one logical call; integer bit cost is
accounted for separately. -/
namespace Cryptopals.TrialPrimeGuardWork63

open TrialPrimeDivisors63 TrialPrimeDivisorsWork63

def stripGuardCalls (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) : Nat :=
  if active : value ≠ 0 ∧ value % divisor = 0 then
    stripGuardCalls divisor two (value / divisor) + 1
  else 1
  termination_by value
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero active.1) (by omega)

theorem strip_guard_calls_eq_divisions_plus_one (divisor : Nat)
    (two : 2 ≤ divisor) (value : Nat) :
    stripGuardCalls divisor two value =
      (countedStrip divisor two value).2 + 1 := by
  rw [stripGuardCalls, countedStrip]
  split
  · have ih := strip_guard_calls_eq_divisions_plus_one divisor two (value / divisor)
    dsimp
    omega
  · rfl
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

def stepStripGuards {original : Nat} (state : State original) : Nat :=
  if state.divisor ∣ state.remaining then
    stripGuardCalls state.divisor state.two state.remaining
  else 0

theorem step_strip_guards_le_divisions_plus_one {original : Nat}
    (state : State original) :
    stepStripGuards state ≤ stepDivisions state + 1 := by
  by_cases divides : state.divisor ∣ state.remaining
  · simp [stepStripGuards, stepDivisions, divides,
      strip_guard_calls_eq_divisions_plus_one]
  · simp [stepStripGuards, stepDivisions, divides]

def stripGuardWork {original : Nat} (state : State original) : Nat :=
  if _active : state.divisor * state.divisor ≤ state.remaining then
    stepStripGuards state + stripGuardWork (next state)
  else 0
  termination_by measure state
  decreasing_by exact next_strict state _active

theorem strip_guard_work_le {original : Nat} (state : State original) :
    stripGuardWork state ≤ divisionWork state + rounds state := by
  rw [stripGuardWork, divisionWork, rounds]
  split
  · have ih := strip_guard_work_le (next state)
    have step := step_strip_guards_le_divisions_plus_one state
    omega
  · omega
  termination_by measure state
  decreasing_by apply next_strict; assumption

def countedLoopGuards {original : Nat} (state : State original) :
    State original × Nat :=
  if _active : state.divisor * state.divisor ≤ state.remaining then
    let tail := countedLoopGuards (next state)
    (tail.1, tail.2 + 1)
  else (state, 1)
  termination_by measure state
  decreasing_by exact next_strict state _active

theorem counted_loop_guard_result {original : Nat} (state : State original) :
    (countedLoopGuards state).1 = loop state := by
  rw [countedLoopGuards, loop]
  split
  · exact counted_loop_guard_result (next state)
  · rfl
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem counted_loop_guard_calls {original : Nat} (state : State original) :
    (countedLoopGuards state).2 = rounds state + 1 := by
  rw [countedLoopGuards, rounds]
  split
  · have ih := counted_loop_guard_calls (next state)
    dsimp
    omega
  · rfl
  termination_by measure state
  decreasing_by apply next_strict; assumption

def allPrimeGuards (degree : Nat) (positive : 0 < degree) : Nat :=
  let state := initial degree positive
  stripGuardWork state + (countedLoopGuards state).2 + 1

theorem all_prime_guards_le (degree : Nat) (positive : 0 < degree) :
    allPrimeGuards degree positive ≤ 3 * degree + 2 := by
  have strips := strip_guard_work_le (initial degree positive)
  have divisions := trial_divisions_le_degree degree positive
  have roundsBound := trial_rounds_le_degree degree positive
  have outer := counted_loop_guard_calls (initial degree positive)
  dsimp only [allPrimeGuards]
  omega

end Cryptopals.TrialPrimeGuardWork63

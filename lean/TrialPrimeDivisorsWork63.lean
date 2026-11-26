import TrialPrimeDivisors63

set_option autoImplicit false

/-! A source-shaped counter for the repeated divisions in trial factorization.
The quotient branch and stopping guard are exactly those of `strip`. -/
namespace Cryptopals.TrialPrimeDivisorsWork63

open TrialPrimeDivisors63

def countedStrip (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) : Nat × Nat :=
  if active : value ≠ 0 ∧ value % divisor = 0 then
    let tail := countedStrip divisor two (value / divisor)
    (tail.1, tail.2 + 1)
  else (value, 0)
  termination_by value
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero active.1) (by omega)

theorem counted_strip_result (divisor : Nat) (two : 2 ≤ divisor)
    (value : Nat) : (countedStrip divisor two value).1 = strip divisor two value := by
  rw [countedStrip, strip]
  split
  · rename_i active
    exact counted_strip_result divisor two (value / divisor)
  · rfl
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem counted_strip_divisions_le_value (divisor : Nat) (two : 2 ≤ divisor)
    (value : Nat) : (countedStrip divisor two value).2 ≤ value := by
  rw [countedStrip]
  split
  · rename_i active
    have ih := counted_strip_divisions_le_value divisor two (value / divisor)
    have decrease : value / divisor < value :=
      Nat.div_lt_self (Nat.pos_of_ne_zero active.1) (by omega)
    simpa only [Prod.snd] using (show (countedStrip divisor two (value / divisor)).2 + 1 ≤ value by omega)
  · exact Nat.zero_le _
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem counted_strip_divisions_le_drop (divisor : Nat) (two : 2 ≤ divisor)
    (value : Nat) :
    (countedStrip divisor two value).2 ≤
      value - (countedStrip divisor two value).1 := by
  rw [countedStrip]
  split
  · rename_i active
    have ih := counted_strip_divisions_le_drop divisor two (value / divisor)
    have resultLe : (countedStrip divisor two (value / divisor)).1 ≤
        value / divisor := by
      rw [counted_strip_result]
      exact strip_le divisor two _
    have decrease : value / divisor < value :=
      Nat.div_lt_self (Nat.pos_of_ne_zero active.1) (by omega)
    simpa only [Prod.fst, Prod.snd] using
      (show (countedStrip divisor two (value / divisor)).2 + 1 ≤
        value - (countedStrip divisor two (value / divisor)).1 by omega)
  · simp
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem trial_rounds_le_degree (degree : Nat) (positive : 0 < degree) :
    rounds (initial degree positive) ≤ degree := by
  have bound := rounds_bound (initial degree positive)
  change rounds (initial degree positive) ≤ degree - 2 at bound
  omega

def stepDivisions {original : Nat} (state : State original) : Nat :=
  if state.divisor ∣ state.remaining then
    (countedStrip state.divisor state.two state.remaining).2
  else 0

theorem step_divisions_le_drop {original : Nat} (state : State original) :
    stepDivisions state ≤ state.remaining - (next state).remaining := by
  by_cases divides : state.divisor ∣ state.remaining
  · have counted := counted_strip_divisions_le_drop
      state.divisor state.two state.remaining
    rw [counted_strip_result] at counted
    have nextEq : (next state).remaining =
        strip state.divisor state.two state.remaining := by
      simp [next, divides]
    simpa [stepDivisions, divides, nextEq] using counted
  · have nextEq : (next state).remaining = state.remaining := by
      simp [next, divides]
    simp [stepDivisions, divides, nextEq]

def divisionWork {original : Nat} (state : State original) : Nat :=
  if _active : state.divisor * state.divisor ≤ state.remaining then
    stepDivisions state + divisionWork (next state)
  else 0
  termination_by measure state
  decreasing_by exact next_strict state _active

theorem loop_remaining_le {original : Nat} (state : State original) :
    (loop state).remaining ≤ state.remaining := by
  rw [loop]
  split
  · exact (loop_remaining_le (next state)).trans (next_remaining_le state)
  · exact Nat.le_refl _
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem division_work_le_drop {original : Nat} (state : State original) :
    divisionWork state ≤ state.remaining - (loop state).remaining := by
  rw [divisionWork, loop]
  split
  · rename_i _active
    have ih := division_work_le_drop (next state)
    have step := step_divisions_le_drop state
    have nextLe := next_remaining_le state
    have terminalLe := loop_remaining_le (next state)
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem trial_divisions_le_degree (degree : Nat) (positive : 0 < degree) :
    divisionWork (initial degree positive) ≤ degree := by
  have bound := division_work_le_drop (initial degree positive)
  change divisionWork (initial degree positive) ≤
    degree - (loop (initial degree positive)).remaining at bound
  omega

theorem trial_rounds_and_divisions_le (degree : Nat) (positive : 0 < degree) :
    rounds (initial degree positive) +
      divisionWork (initial degree positive) ≤ 2 * degree := by
  have roundsBound := trial_rounds_le_degree degree positive
  have divisionBound := trial_divisions_le_degree degree positive
  omega

theorem next_found_length_le {original : Nat} (state : State original) :
    (next state).found.length ≤ state.found.length + 1 := by
  by_cases divides : state.divisor ∣ state.remaining
  · simp [next, divides]
  · simp [next, divides]

theorem loop_found_growth_le_rounds {original : Nat} (state : State original) :
    (loop state).found.length ≤ state.found.length + rounds state := by
  rw [loop, rounds]
  split
  · have ih := loop_found_growth_le_rounds (next state)
    have step := next_found_length_le state
    omega
  · omega
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem primes_length_le_degree (degree : Nat) (positive : 0 < degree) :
    (primes degree positive).length ≤ degree + 1 := by
  have growth := loop_found_growth_le_rounds (initial degree positive)
  have roundBound := trial_rounds_le_degree degree positive
  have foundZero : (initial degree positive).found.length = 0 := rfl
  rw [foundZero, Nat.zero_add] at growth
  change ((loop (initial degree positive)).found ++
    if 1 < (loop (initial degree positive)).remaining then
      [(loop (initial degree positive)).remaining] else []).length ≤ degree + 1
  by_cases h : 1 < (loop (initial degree positive)).remaining
  · simpa [h] using
      (show (loop (initial degree positive)).found.length + 1 ≤ degree + 1 by omega)
  · simpa [h] using
      (show (loop (initial degree positive)).found.length ≤ degree + 1 by omega)

def appendSingletonWithCells {α : Type} : List α → α → List α × Nat
  | [], item => ([item], 1)
  | head :: tail, item =>
      let result := appendSingletonWithCells tail item
      (head :: result.1, result.2 + 1)

theorem append_singleton_result {α : Type} (xs : List α) (item : α) :
    (appendSingletonWithCells xs item).1 = xs ++ [item] := by
  induction xs with
  | nil => rfl
  | cons head tail ih => simp [appendSingletonWithCells, ih]

theorem append_singleton_cells {α : Type} (xs : List α) (item : α) :
    (appendSingletonWithCells xs item).2 = xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons head tail ih => simp [appendSingletonWithCells, ih]

def appendWithCells {α : Type} : List α → List α → List α × Nat
  | [], suffix => (suffix, 1)
  | head :: tail, suffix =>
      let result := appendWithCells tail suffix
      (head :: result.1, result.2 + 1)

theorem append_with_cells_result {α : Type} (xs suffix : List α) :
    (appendWithCells xs suffix).1 = xs ++ suffix := by
  induction xs with
  | nil => rfl
  | cons head tail ih => simp [appendWithCells, ih]

theorem append_with_cells_count {α : Type} (xs suffix : List α) :
    (appendWithCells xs suffix).2 = xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons head tail ih => simp [appendWithCells, ih]

def countedNextFound {original : Nat} (state : State original) : List Nat × Nat :=
  if state.divisor ∣ state.remaining then
    appendSingletonWithCells state.found state.divisor
  else (state.found, 0)

theorem counted_next_found_result {original : Nat} (state : State original) :
    (countedNextFound state).1 = (next state).found := by
  by_cases divides : state.divisor ∣ state.remaining
  · simp [countedNextFound, next, divides, append_singleton_result]
  · simp [countedNextFound, next, divides]

theorem counted_next_found_cells_le {original : Nat} (state : State original) :
    (countedNextFound state).2 ≤ state.found.length + 1 := by
  by_cases divides : state.divisor ∣ state.remaining
  · simp [countedNextFound, divides, append_singleton_cells]
  · simp [countedNextFound, divides]

def foundAppendWork {original : Nat} (state : State original) : Nat :=
  if _active : state.divisor * state.divisor ≤ state.remaining then
    (countedNextFound state).2 + foundAppendWork (next state)
  else 0
  termination_by measure state
  decreasing_by exact next_strict state _active

theorem found_append_work_le {original : Nat} (state : State original) :
    foundAppendWork state ≤
      (state.found.length + rounds state) * rounds state := by
  rw [foundAppendWork, rounds]
  split
  · have ih := found_append_work_le (next state)
    have step := counted_next_found_cells_le state
    have foundGrowth := next_found_length_le state
    have mulGrowth := Nat.mul_le_mul_right (rounds (next state))
      (show (next state).found.length + rounds (next state) ≤
        state.found.length + 1 + rounds (next state) by omega)
    nlinarith
  · simp
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem trial_found_append_cells_le_square (degree : Nat)
    (positive : 0 < degree) :
    foundAppendWork (initial degree positive) ≤ degree * degree := by
  have work := found_append_work_le (initial degree positive)
  have foundZero : (initial degree positive).found.length = 0 := rfl
  rw [foundZero, Nat.zero_add] at work
  have roundsBound := trial_rounds_le_degree degree positive
  calc
    foundAppendWork (initial degree positive) ≤
        rounds (initial degree positive) * rounds (initial degree positive) := work
    _ ≤ rounds (initial degree positive) * degree :=
      Nat.mul_le_mul_left _ roundsBound
    _ ≤ degree * degree := Nat.mul_le_mul_right _ roundsBound

def terminalAppend (degree : Nat) (positive : 0 < degree) : List Nat × Nat :=
  let terminal := loop (initial degree positive)
  appendWithCells terminal.found
    (if 1 < terminal.remaining then [terminal.remaining] else [])

theorem terminal_append_result (degree : Nat) (positive : 0 < degree) :
    (terminalAppend degree positive).1 = primes degree positive := by
  unfold terminalAppend primes
  exact append_with_cells_result _ _

theorem terminal_append_cells_le_degree (degree : Nat) (positive : 0 < degree) :
    (terminalAppend degree positive).2 ≤ degree + 1 := by
  have growth := loop_found_growth_le_rounds (initial degree positive)
  have roundBound := trial_rounds_le_degree degree positive
  have foundZero : (initial degree positive).found.length = 0 := rfl
  rw [foundZero, Nat.zero_add] at growth
  unfold terminalAppend
  rw [append_with_cells_count]
  omega

end Cryptopals.TrialPrimeDivisorsWork63

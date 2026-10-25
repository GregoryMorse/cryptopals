import P256SelectStep

set_option autoImplicit false

/-! The AX-tested loop really takes sixteen iterations and exits, rather
than assuming that an unconditionally unrolled scan is the source loop. -/
namespace Cryptopals.P256SelectLoop

open P256CarryLimb P256SimdLane P256SelectMachine P256SelectProgram P256SelectInvariant P256SelectStep

theorem tested_loop (table : Nat → Nat) (index cursor fuel : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (known : Invariant table index cursor state)
    (remaining : cursor + fuel = 16) :
    Invariant table index 16 (loop table index body fuel state) ∧
      (loop table index body fuel state).output = state.output := by
  induction fuel generalizing cursor state with
  | zero =>
      have cursorEq : cursor = 16 := by omega
      subst cursor
      exact ⟨known, rfl⟩
  | succ fuel ih =>
      have cursorBound : cursor < 16 := by omega
      have running : state.ax ≠ 0 := by rw [known.ax]; omega
      simp only [loop, running, ↓reduceIte]
      obtain ⟨final, output⟩ := ih (cursor + 1) (run table index body state)
        (advance_invariant table index cursor state tableBound known cursorBound) (by omega)
      exact ⟨final, output.trans (row_control table index cursor state known cursorBound).2.2⟩

def rows (table : Nat → Nat) (index : Nat) : Nat → State → State
  | 0, state => state
  | count + 1, state => run table index body (rows table index count state)

theorem rows_invariant (table : Nat → Nat) (index count : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (countBound : count ≤ 16) :
    Invariant table index count (rows table index count (run table index header state)) := by
  induction count with
  | zero => exact P256SelectHeader.initial_invariant table index state
  | succ count ih => exact advance_invariant table index count _ tableBound (ih (by omega)) (by omega)

theorem rows_bounded (table : Nat → Nat) (index count : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) :
    Bounded (rows table index count state) := by
  induction count with
  | zero => exact within
  | succ count ih => exact run_bound table index _ body tableBound ih

theorem row_instruction_prefix (table : Nat → Nat) (index row count : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) :
    Bounded (run table index (body.take count) (rows table index row (run table index header state))) :=
  every_prefix table index _ body tableBound
    (rows_bounded table index row _ tableBound (run_bound table index state header tableBound within)) count

theorem every_row_runs (table : Nat → Nat) (index row : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (rowBound : row < 16) :
    (rows table index row (run table index header state)).ax = 16 - row ∧
      (rows table index row (run table index header state)).ax ≠ 0 ∧
      (rows table index row (run table index header state)).di = 96 * row := by
  have known := rows_invariant table index row state tableBound (by omega)
  exact ⟨known.ax, by rw [known.ax]; omega, known.di⟩

theorem actual_loop_complete (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) :
    Invariant table index 16 (loop table index body 16 (run table index header state)) ∧
      (loop table index body 16 (run table index header state)).ax = 0 ∧
      (loop table index body 16 (run table index header state)).di = 1536 ∧
      (loop table index body 16 (run table index header state)).output = state.output := by
  obtain ⟨known, output⟩ := tested_loop table index 0 16 (run table index header state)
    tableBound (P256SelectHeader.initial_invariant table index state) (by decide)
  exact ⟨known, known.ax, known.di, output.trans (P256SelectHeader.initial_control table index state).2.2⟩

end Cryptopals.P256SelectLoop

import P256SelectHeader

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

/-! One complete 24-instruction row, preserving the other five
accumulators while comparing the old counter before incrementing it. -/
namespace Cryptopals.P256SelectStep

open P256CarryLimb P256SimdLane P256SelectMachine P256SelectProgram P256SelectInvariant

theorem address_linear (cursor offset : Nat) : (96 * cursor + offset) / 8 = 12 * cursor + offset / 8 := by omega

theorem row_masks (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (index cursor half : Nat)
    (cursorBound : cursor < 16) :
    block table cursor half &&& P256SimdLane.compare (shuffle0 (cursor + 1)) (shuffle0 (index % laneRadix)) =
      if cursor + 1 = index % laneRadix then block table cursor half else 0 := by
  unfold block
  rw [P256SelectLane.mask_select _ _ _ (pair_bound table tableBound _)]
  rw [Nat.mod_eq_of_lt (by unfold laneRadix; omega : cursor + 1 < laneRadix), Nat.mod_mod]

theorem row_accumulators (table : Nat → Nat) (index cursor : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (known : Invariant table index cursor state)
    (cursorBound : cursor < 16) (half : Nat) (halfBound : half < 6) :
    (run table index body state).vectors half = selectedPrefix table (index % laneRadix) (cursor + 1) half := by
  have loads : ∀ offset,
      pair table ((96 * cursor + offset) / 8) &&&
        P256SimdLane.compare (shuffle0 (cursor + 1)) (shuffle0 (index % laneRadix)) =
        if cursor + 1 = index % laneRadix then pair table (12 * cursor + offset / 8) else 0 := by
    intro offset
    rw [address_linear, P256SelectLane.mask_select _ _ _ (pair_bound table tableBound _),
      Nat.mod_eq_of_lt (by unfold laneRadix; omega : cursor + 1 < laneRadix), Nat.mod_mod]
  have loadZero : pair table (96 * cursor / 8) &&&
      P256SimdLane.compare (shuffle0 (cursor + 1)) (shuffle0 (index % laneRadix)) =
      if cursor + 1 = index % laneRadix then pair table (12 * cursor) else 0 := by
    simpa only [Nat.add_zero, Nat.zero_div] using loads 0
  have step := prefix_step table (index % laneRadix) cursor half
  interval_cases half
  all_goals
    simpa [body, run, execute, put, known.counter, known.wanted, known.di, loads, loadZero, block,
      known.accumulators 0 (by decide), known.accumulators 1 (by decide),
      known.accumulators 2 (by decide), known.accumulators 3 (by decide),
      known.accumulators 4 (by decide), known.accumulators 5 (by decide)] using
      step

theorem row_counters (table : Nat → Nat) (index cursor : Nat) (state : State)
    (known : Invariant table index cursor state) :
    (run table index body state).vectors 13 = shuffle0 (cursor + 1 + 1) ∧
      (run table index body state).vectors 14 = shuffle0 (index % laneRadix) ∧
      (run table index body state).vectors 15 = shuffle0 1 := by
  simp [body, run, execute, put, known.counter, known.wanted, known.one, P256SelectLane.add_shuffled]

theorem row_control (table : Nat → Nat) (index cursor : Nat) (state : State)
    (known : Invariant table index cursor state) (cursorBound : cursor < 16) :
    (run table index body state).ax = 16 - (cursor + 1) ∧
      (run table index body state).di = 96 * (cursor + 1) ∧
      (run table index body state).output = state.output := by
  simp only [body, run, execute, put]
  rw [known.ax, known.di]
  unfold radix
  constructor
  · omega
  · constructor
    · omega
    · trivial

theorem advance_invariant (table : Nat → Nat) (index cursor : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (known : Invariant table index cursor state)
    (cursorBound : cursor < 16) : Invariant table index (cursor + 1) (run table index body state) := by
  obtain ⟨counter, wanted, one⟩ := row_counters table index cursor state known
  obtain ⟨ax, di, _⟩ := row_control table index cursor state known cursorBound
  exact ⟨row_accumulators table index cursor state tableBound known cursorBound, counter, wanted, one, ax, di⟩

end Cryptopals.P256SelectStep

import P256SelectInvariant

set_option autoImplicit false
set_option maxRecDepth 8192

/-! Literal initialization from arbitrary register/output contents. -/
namespace Cryptopals.P256SelectHeader

open P256CarryLimb P256SimdLane P256SelectMachine P256SelectProgram P256SelectInvariant

theorem index_low (index : Nat) : index % radix % laneRadix = index % laneRadix :=
  Nat.mod_mod_of_dvd index (by decide)

theorem initial_accumulators (table : Nat → Nat) (index : Nat) (state : State) (half : Nat) (within : half < 6) :
    (run table index header state).vectors half = 0 := by
  interval_cases half <;> simp [header, run, execute, put]

theorem initial_counter (table : Nat → Nat) (index : Nat) (state : State) :
    (run table index header state).vectors 13 = shuffle0 1 ∧
      (run table index header state).vectors 14 = shuffle0 (index % laneRadix) ∧
      (run table index header state).vectors 15 = shuffle0 1 := by
  simp [header, run, execute, put, compare_self, P256SelectLane.sub_zero_mask, index_low]

theorem initial_control (table : Nat → Nat) (index : Nat) (state : State) :
    (run table index header state).ax = 16 ∧ (run table index header state).di = 0 ∧
      (run table index header state).output = state.output := by
  simp [header, run, execute, put, radix]

theorem initial_invariant (table : Nat → Nat) (index : Nat) (state : State) :
    Invariant table index 0 (run table index header state) := by
  obtain ⟨counter, wanted, one⟩ := initial_counter table index state
  obtain ⟨ax, di, _⟩ := initial_control table index state
  exact ⟨fun half within => (initial_accumulators table index state half within).trans
    (prefix_zero table (index % laneRadix) half).symm, counter, wanted, one, ax, di⟩

end Cryptopals.P256SelectHeader

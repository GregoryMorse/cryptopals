import P256SelectLoop
import P256TableLayout

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

/-! Six literal 128-bit stores overwrite all twelve output words, while
preserving every word outside that point. -/
namespace Cryptopals.P256SelectStores

open P256CarryLimb P256SimdLane P256SelectMachine P256SelectProgram P256SelectInvariant P256PointAlgebra

def zero : Point Words := ⟨⟨0, 0, 0, 0⟩, ⟨0, 0, 0, 0⟩, ⟨0, 0, 0, 0⟩⟩

def selected (table : Nat → Nat) (index : Nat) : Point Words :=
  if 1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16 then
    P256TableLayout.readPoint table (index % laneRadix - 1) else zero

theorem pair_low (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (address : Nat) :
    pair table address % radix = table address := P256VectorCopy.pair_low _ _ (tableBound address)

theorem pair_high (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (address : Nat) :
    pair table address / radix = table (address + 1) := P256VectorCopy.pair_high _ _ (tableBound address)

theorem footer_result (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (known : Invariant table index 16 state) :
    P256TableLayout.readPoint (run table index footer state).output 0 = selected table index := by
  by_cases valid : 1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16
  all_goals
    simp [footer, run, execute, write, P256TableLayout.readPoint, selected, zero,
      known.accumulators 0 (by decide), known.accumulators 1 (by decide),
      known.accumulators 2 (by decide), known.accumulators 3 (by decide),
      known.accumulators 4 (by decide), known.accumulators 5 (by decide),
      selectedPrefix, valid, block, pair_low table tableBound, pair_high table tableBound]

theorem write_outside (memory : Nat → Nat) (address value other : Nat) (outside : other < address ∨ address + 2 ≤ other) :
    write memory address value other = memory other := by
  simp only [write, Function.update_of_ne (by omega : other ≠ address + 1), Function.update_of_ne (by omega : other ≠ address)]

theorem footer_outside (table : Nat → Nat) (index : Nat) (state : State) (address : Nat) (outside : 12 ≤ address) :
    (run table index footer state).output address = state.output address := by
  simp only [footer, run, execute]
  rw [write_outside _ 10 _ address (by omega), write_outside _ 8 _ address (by omega),
    write_outside _ 6 _ address (by omega), write_outside _ 4 _ address (by omega),
    write_outside _ 2 _ address (by omega), write_outside _ 0 _ address (by omega)]

theorem footer_control (table : Nat → Nat) (index : Nat) (state : State) :
    (run table index footer state).ax = state.ax ∧ (run table index footer state).di = state.di ∧
      (run table index footer state).vectors = state.vectors := by
  simp only [footer, run, execute, and_self]

end Cryptopals.P256SelectStores

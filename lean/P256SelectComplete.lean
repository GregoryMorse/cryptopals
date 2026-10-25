import P256SelectStores

set_option autoImplicit false

/-! Complete arbitrary-table arithmetic endpoint, including actual source
termination, rejected indices, every output word and instruction bounds. -/
namespace Cryptopals.P256SelectComplete

open P256CarryLimb P256SimdLane P256SelectMachine P256SelectProgram P256SelectInvariant P256PointAlgebra

def result (table : Nat → Nat) (index : Nat) (state : State) : Point Words :=
  P256TableLayout.readPoint (select table index state).output 0

theorem complete_lookup (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) : result table index state = P256SelectStores.selected table index :=
  P256SelectStores.footer_result table index _ tableBound (P256SelectLoop.actual_loop_complete table index state tableBound).1

theorem selected_row (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (valid : 1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16) :
    result table index state = P256TableLayout.readPoint table (index % laneRadix - 1) := by
  rw [complete_lookup table index state tableBound]
  simp [P256SelectStores.selected, valid]

theorem rejected_index (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (invalid : index % laneRadix = 0 ∨ 16 < index % laneRadix) :
    result table index state = P256SelectStores.zero := by
  rw [complete_lookup table index state tableBound]
  simp only [P256SelectStores.selected, show ¬ (1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16) by omega, ↓reduceIte]

theorem index_sixteen (table : Nat → Nat) (state : State) (tableBound : ∀ i, table i < radix) :
    result table 16 state = P256TableLayout.readPoint table 15 := selected_row table 16 state tableBound (by decide)

theorem low_index_only (table : Nat → Nat) (index : Nat) (left right : State)
    (tableBound : ∀ i, table i < radix) : result table index left = result table (index % laneRadix) right := by
  rw [complete_lookup table index left tableBound, complete_lookup table (index % laneRadix) right tableBound]
  simp only [P256SelectStores.selected, Nat.mod_mod]

theorem completed_control (table : Nat → Nat) (index : Nat) (state : State) (tableBound : ∀ i, table i < radix) :
    (select table index state).ax = 0 ∧ (select table index state).di = 1536 := by
  obtain ⟨_, ax, di, _⟩ := P256SelectLoop.actual_loop_complete table index state tableBound
  have footer := P256SelectStores.footer_control table index (loop table index body 16 (run table index header state))
  exact ⟨footer.1.trans ax, footer.2.1.trans di⟩

theorem completed_bound (table : Nat → Nat) (index : Nat) (state : State)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) : Bounded (select table index state) :=
  run_bound table index _ footer tableBound
    (loop_bound table index _ body 16 tableBound (run_bound table index state header tableBound within))

theorem outside_output (table : Nat → Nat) (index : Nat) (state : State) (tableBound : ∀ i, table i < radix)
    (address : Nat) (outside : 12 ≤ address) : (select table index state).output address = state.output address :=
  (P256SelectStores.footer_outside table index _ address outside).trans
    (congrFun (P256SelectLoop.actual_loop_complete table index state tableBound).2.2.2 address)

end Cryptopals.P256SelectComplete

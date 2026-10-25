import P256SelectTable

set_option autoImplicit false

/-! All-index relation between the actual source Array lookup and the
independently computed raw-integer table, including invalid-index zeros. -/
namespace Cryptopals.P256ScalarSelection

open P256CarryLimb P256PointAlgebra P256SimdLane

def initial : P256SelectMachine.State := ⟨fun _ => 0, 0, 0, fun _ => 0⟩

def zero : Point Nat := ⟨0, 0, 0⟩

def rawSelect (table : List (Point Nat)) (index : Nat) : Point Nat :=
  if 1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16 then table[index % laneRadix - 1]?.getD zero else zero

theorem read_bound (memory : Nat → Nat) (within : ∀ i, memory i < radix) (slot : Nat) :
    P256TableRaw.WordBound (P256TableLayout.readPoint memory slot) := by
  exact ⟨⟨within _, within _, within _, within _⟩, ⟨within _, within _, within _, within _⟩,
    ⟨within _, within _, within _, within _⟩⟩

theorem lookup_bound (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (index : Nat) :
    P256TableRaw.WordBound (P256SelectComplete.result table index initial) := by
  rw [P256SelectComplete.complete_lookup table index initial tableBound]
  unfold P256SelectStores.selected
  split_ifs
  · exact read_bound table tableBound _
  · unfold P256TableRaw.WordBound P256TableRaw.PointBound bounded P256SelectStores.zero
    decide

theorem lookup_related (input : Point Words) (within : P256TableRaw.WordBound input)
    (array : P256TableArray.State) (arrayBound : P256TableArrayBounds.Bounded array)
    (rows : ∀ slot (small : slot < 16), P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot =
      (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[slot]'
        (by rw [P256TableAlgebra.entries_length]; exact small)) (index : Nat) :
    P256TableRaw.Related (P256SelectComplete.result (P256TableLayout.arrayView array.memory) index initial)
      (rawSelect (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input))) index) := by
  refine ⟨lookup_bound _ arrayBound.2.2 index, ?_⟩
  by_cases valid : 1 ≤ index % laneRadix ∧ index % laneRadix ≤ 16
  · have slotBound : index % laneRadix - 1 < 16 := by omega
    have paired := P256TableComplete.forall2_at P256TableRaw.Related _ _
      (P256TableRaw.complete_raw_table input within) (index % laneRadix - 1)
      (by rw [P256TableAlgebra.entries_length]; exact slotBound)
      (by rw [P256TableAlgebra.entries_length]; exact slotBound)
    rw [P256SelectComplete.selected_row _ index initial arrayBound.2.2 valid, rows _ slotBound]
    have rawBound : index % laneRadix - 1 <
        (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input))).length := by
      rw [P256TableAlgebra.entries_length]
      exact slotBound
    unfold rawSelect
    simp only [valid, and_self, ↓reduceIte, List.getElem?_eq_getElem rawBound, Option.getD_some]
    exact paired.2
  · rw [P256SelectComplete.rejected_index _ index initial arrayBound.2.2 (by omega)]
    simp only [rawSelect, valid, ↓reduceIte]
    rfl

theorem raw_zero (table : List (Point Nat)) : rawSelect table 0 = zero := by simp [rawSelect]

end Cryptopals.P256ScalarSelection

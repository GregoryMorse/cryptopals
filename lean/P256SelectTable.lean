import P256SelectComplete
import P256TableComplete

set_option autoImplicit false

/-! Connect the literal scan to the actual computed 192-word table. -/
namespace Cryptopals.P256SelectTable

open P256CarryLimb P256PointAlgebra P256SimdLane

theorem computed_table_lookup (input : Point Words) (within : P256TableRaw.WordBound input) :
    ∃ array, P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input) = some array ∧
      P256TableArrayBounds.Bounded array ∧ ∀ (index : Nat) (state : P256SelectMachine.State),
        (_positive : 1 ≤ index) → (small : index ≤ 16) →
        P256SelectComplete.result (P256TableLayout.arrayView array.memory) index state =
          (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[index - 1]'
            (by rw [P256TableAlgebra.entries_length]; omega) := by
  obtain ⟨array, done, _, rows⟩ := P256TableArray.complete_array input
  have bounds := P256TableArrayBounds.run_bound _ _ array (P256TableArrayBounds.initial_bound input within) done
  refine ⟨array, done, bounds, ?_⟩
  intro index state positive small
  rw [P256SelectComplete.selected_row _ index state bounds.2.2
    (by rw [Nat.mod_eq_of_lt (by unfold laneRadix; omega : index < laneRadix)]; exact ⟨positive, small⟩),
    Nat.mod_eq_of_lt (by unfold laneRadix; omega : index < laneRadix)]
  exact rows (index - 1) (by omega)

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

omit [CharP F P256CarryFault.prime] in
theorem zero_represents (b : F) :
    JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported (F := F) P256SelectStores.zero) 0 := by
  simp [JacobianGroupArithmetic.Represents, P256AddGroup.imported, P256DoubleGeometry.projective,
    P256DoubleField.decoded, P256RawPointOps.packed, P256SelectStores.zero, pack,
    P256FieldPrimitives.decode, SchoofProjective.affine, AffinePointArithmetic.encode_zero]

omit [CharP F P256CarryFault.prime] in
theorem table_group_lookup (b : F) (table : Nat → Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (tableBound : ∀ i, table i < radix)
    (rows : ∀ slot, slot < 16 → JacobianGroupArithmetic.Represents (-3) b
      (P256AddGroup.imported (P256TableLayout.readPoint table slot)) ((slot + 1) • P))
    (index : Nat) (indexBound : index ≤ 16) (state : P256SelectMachine.State) :
    JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported (P256SelectComplete.result table index state)) (index • P) := by
  by_cases zeroIndex : index = 0
  · subst index
    rw [P256SelectComplete.rejected_index table 0 state tableBound (by decide), zero_nsmul]
    exact zero_represents b
  · rw [P256SelectComplete.selected_row table index state tableBound
      (by rw [Nat.mod_eq_of_lt (by unfold laneRadix; omega : index < laneRadix)]; omega),
      Nat.mod_eq_of_lt (by unfold laneRadix; omega : index < laneRadix)]
    convert rows (index - 1) (by omega) using 1
    congr 1
    omega

theorem complete_computed_group_lookup (b : F) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    ∃ array, P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input) = some array ∧
      P256TableArrayBounds.Bounded array ∧ ∀ index, index ≤ 16 → ∀ state,
        JacobianGroupArithmetic.Represents (-3) b
          (P256AddGroup.imported (P256SelectComplete.result (P256TableLayout.arrayView array.memory) index state)) (index • P) := by
  obtain ⟨array, done, bounds, rows⟩ := P256TableComplete.complete_array_group b input P within order safe represents
  exact ⟨array, done, bounds, fun index small state => table_group_lookup b _ P bounds.2.2 rows index small state⟩

end Cryptopals.P256SelectTable

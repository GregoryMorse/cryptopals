import P256TableGroup
import P256TableArrayBounds

set_option autoImplicit false

/-! Complete source-array return: all 192 words, exact raw values, all
sixteen indexed group multiples and the actual P-256 field instance. -/
namespace Cryptopals.P256TableComplete

open P256PointAlgebra P256CarryLimb

theorem forall2_at {V W : Type*} (R : V → W → Prop) (left : List V) (right : List W)
    (related : List.Forall₂ R left right) (index : Nat) (leftBound : index < left.length) (rightBound : index < right.length) :
    R left[index] right[index] := by
  induction related generalizing index with
  | nil => simp at leftBound
  | cons first rest ih =>
      cases index with
      | zero => exact first
      | succ index => exact ih index (Nat.lt_of_succ_lt_succ leftBound) (Nat.lt_of_succ_lt_succ rightBound)

theorem complete_raw_array (input : Point Words) (within : P256TableRaw.WordBound input) :
    ∃ array, P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input) = some array ∧
      P256TableArrayBounds.Bounded array ∧
      ∀ slot (slotBound : slot < 16),
        P256RawPointOps.packed (P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot) =
          (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input)))[slot]'
            (by rw [P256TableAlgebra.entries_length]; exact slotBound) := by
  obtain ⟨array, done, _, rows⟩ := P256TableArray.complete_array input
  refine ⟨array, done, P256TableArrayBounds.run_bound _ _ array (P256TableArrayBounds.initial_bound input within) done, ?_⟩
  intro slot slotBound
  rw [rows slot slotBound]
  exact (forall2_at P256TableRaw.Related _ _ (P256TableRaw.complete_raw_table input within) slot
    (by rw [P256TableAlgebra.entries_length]; exact slotBound)
    (by rw [P256TableAlgebra.entries_length]; exact slotBound)).2

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

theorem multiple_entries {G : Type*} [AddGroup G] (P : G) :
    P256TableAlgebra.entries (P256TableGroup.multiples P) = (List.range 16).map (fun index => (index + 1) • P) := by rfl

theorem group_entry (b : F) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P)
    (slot : Nat) (slotBound : slot < 16) :
    JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported (F := F)
      ((P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[slot]'
        (by rw [P256TableAlgebra.entries_length]; exact slotBound))) ((slot + 1) • P) := by
  have entry := forall2_at (fun value point => JacobianGroupArithmetic.Represents (-3) b
    (P256AddGroup.imported (F := F) value) point) _ _
    (P256TableGroup.complete_group_table b input P within order safe represents) slot
    (by rw [P256TableAlgebra.entries_length]; exact slotBound)
    (by rw [P256TableAlgebra.entries_length]; exact slotBound)
  simpa only [multiple_entries, List.getElem_map, List.getElem_range] using entry

theorem complete_array_group (b : F) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    ∃ array, P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input) = some array ∧
      P256TableArrayBounds.Bounded array ∧ ∀ slot, slot < 16 →
        JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported
          (P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot)) ((slot + 1) • P) := by
  obtain ⟨array, done, _, rows⟩ := P256TableArray.complete_array input
  refine ⟨array, done, P256TableArrayBounds.run_bound _ _ array (P256TableArrayBounds.initial_bound input within) done, ?_⟩
  intro slot slotBound
  rw [rows slot slotBound]
  exact group_entry b input P within order safe represents slot slotBound

abbrev ConcreteField := ZMod P256CarryFault.prime

theorem concrete_array_group (b : ConcreteField) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    ∃ array, P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input) = some array ∧
      P256TableArrayBounds.Bounded array ∧ ∀ slot, slot < 16 →
        JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported
          (P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot)) ((slot + 1) • P) :=
  complete_array_group b input P within order safe represents

end Cryptopals.P256TableComplete

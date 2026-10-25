import P256ScalarInfinity

set_option autoImplicit false

/-! Infinity through all table and scalar states, with no ordinate or
range/geometric gate beyond the accepted coordinate widths. -/
namespace Cryptopals.P256ScalarInfinityLoop

open P256PointAlgebra (Point)
open P256ScalarInfinity P256CarryFault

def Valid (point : Point Nat) : Prop := P256TableRaw.IntegerBound point ∧ Zero point

theorem zero_valid : Valid P256ScalarSelection.zero :=
  ⟨P256ScalarIntegerBounds.zero_bound, by change 0 % prime = 0; exact Nat.zero_mod _⟩

theorem related_valid (left right : List (Point Nat))
    (related : List.Forall₂ (fun a b => a = b ∧ Valid a) left right) : ∀ value ∈ left, Valid value := by
  induction related with
  | nil => simp
  | cons first rest ih =>
      intro value member
      rcases List.mem_cons.mp member with same | member
      · exact same ▸ first.2
      · exact ih value member

variable {F : Type*} [Field F] [CharP F prime]
include F

theorem table_operations :
    P256TableAlgebra.OpRel (fun a b => a = b ∧ Valid a) P256TableRaw.integers P256TableRaw.integers := by
  constructor
  · intro a b related
    exact ⟨congrArg P256TableRaw.integers.double related.1,
      P256TableRaw.double_integer_bound a related.2.1, double_zero (F := F) a related.2.1 related.2.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256TableRaw.integers.add left.1 right.1,
      P256TableRaw.add_integer_bound a b left.2.1 right.2.1,
      add_zero (F := F) a b left.2.1 right.2.1 (Or.inl left.2.2)⟩

theorem table_valid (input : Point Nat) (within : Valid input) :
    ∀ value ∈ P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers input), Valid value :=
  related_valid _ _ (P256TableAlgebra.entries_related _ _ _
    (P256TableAlgebra.calculate_related _ _ _ (table_operations (F := F)) input input ⟨rfl, within⟩))

theorem scalar_operations (table : List (Point Nat)) (tableValid : ∀ value ∈ table, Valid value) :
    P256ScalarAlgebra.OpRel (fun a b => a = b ∧ Valid a) (P256ScalarRaw.integers table) (P256ScalarRaw.integers table) := by
  constructor
  · exact (table_operations (F := F)).double
  · exact (table_operations (F := F)).add
  · intro index
    refine ⟨rfl, ?_⟩
    change Valid (P256ScalarSelection.rawSelect table index)
    unfold P256ScalarSelection.rawSelect
    split_ifs
    · exact P256ScalarIntegerBounds.get_default Valid table tableValid _ zero_valid _
    · exact zero_valid
  · intro a b sign related
    exact ⟨congrArg (fun point => P256ScalarRaw.signedIntegers point sign) related.1,
      P256ScalarIntegerBounds.signed_bound a sign related.2.1, related.2.2⟩
  · intro a b c d condition left right
    change (if condition % P256SimdLane.laneRadix = 0 then b else a) =
      (if condition % P256SimdLane.laneRadix = 0 then d else c) ∧
        Valid (if condition % P256SimdLane.laneRadix = 0 then b else a)
    split_ifs
    · exact right
    · exact left

theorem complete_infinity (input : Point Nat) (within : P256TableRaw.IntegerBound input)
    (zero : Zero input) (scalar : P256CarryLimb.Words) : Zero (P256ScalarRaw.runIntegers input scalar) :=
  (P256ScalarSource.complete_related _ _ _
    (scalar_operations (F := F) _ (table_valid (F := F) input ⟨within, zero⟩)) scalar).1.2.2

end Cryptopals.P256ScalarInfinityLoop

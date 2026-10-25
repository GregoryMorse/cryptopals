import P256ScalarTableGroup

set_option autoImplicit false

/-! The computed integer table has bounded entries and represents every
selected magnitude, including zero. -/
namespace Cryptopals.P256ScalarTableLookup

open P256PointAlgebra P256ScalarGroupPrimitives P256CarryFault

theorem related_bounds (left right : List (Point Nat))
    (related : List.Forall₂ (fun a b => a = b ∧ P256TableRaw.IntegerBound a) left right) :
    ∀ value ∈ left, P256TableRaw.IntegerBound value := by
  induction related with
  | nil => simp
  | cons first rest ih =>
      intro value member
      rcases List.mem_cons.mp member with same | member
      · exact same ▸ first.2
      · exact ih value member

theorem table_bounds (input : Point Nat) (within : P256TableRaw.IntegerBound input) :
    ∀ value ∈ P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers input),
      P256TableRaw.IntegerBound value :=
  related_bounds _ _ (P256TableAlgebra.entries_related _ _ _ (P256TableRaw.every_raw_value_bounded input within))

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem selection_group (b : F) (table : List (Point Nat))
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (related : List.Forall₂ (Rep b) table (P256TableAlgebra.entries (P256TableGroup.multiples P)))
    (magnitude : Nat) (within : magnitude ≤ 16) :
    Rep b (P256ScalarSelection.rawSelect table magnitude) ((magnitude : Int) • P) := by
  have width : magnitude < P256SimdLane.laneRadix := lt_of_le_of_lt within (by decide)
  by_cases zero : magnitude = 0
  · subst magnitude
    rw [P256ScalarSelection.raw_zero]
    simpa only [Int.natCast_zero, zero_zsmul] using infinity_group b P256ScalarSelection.zero (by decide)
  · have positive : 1 ≤ magnitude := by omega
    have leftLength : table.length = 16 := related.length_eq.trans (P256TableAlgebra.entries_length _)
    have leftBound : magnitude - 1 < table.length := by omega
    have rightBound : magnitude - 1 < (P256TableAlgebra.entries (P256TableGroup.multiples P)).length := by
      rw [P256TableAlgebra.entries_length]; omega
    have row := P256TableComplete.forall2_at (Rep b) _ _ related (magnitude - 1) leftBound rightBound
    simp only [P256TableComplete.multiple_entries, List.getElem_map, List.getElem_range,
      Nat.sub_add_cancel positive, natCast_zsmul] at row ⊢
    unfold P256ScalarSelection.rawSelect
    simp only [Nat.mod_eq_of_lt width, positive, within, and_self, ↓reduceIte,
      List.getElem?_eq_getElem leftBound, Option.getD_some]
    exact row

end Cryptopals.P256ScalarTableLookup

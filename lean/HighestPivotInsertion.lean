import HighestPivotReduction

set_option autoImplicit false

/-! Span-membership decision and insertion correctness of the packed
dictionary. Reduced and original rows have the same extension of the
previous span, but are deliberately not identified with one another. -/
namespace Cryptopals.HighestPivotInsertion

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedMatrixSemantics
open Cryptopals.HighestBitElimination
open Cryptopals.HighestPivotIndependence
open Cryptopals.HighestPivotReduction

def insertRow {width : Nat} (table : Table width) (pivot : Fin width) (row : Nat) : Table width :=
  Function.update table pivot row

theorem empty_valid (width : Nat) : Valid (fun _ : Fin width => 0) := by
  intro pivot nonzero
  exact (nonzero rfl).elim

theorem empty_space (width : Nat) : space (fun _ : Fin width => 0) = ⊥ := by
  apply le_antisymm
  · apply Submodule.span_le.2
    rintro value ⟨pivot, rfl⟩
    exact (pivot.property rfl).elim
  · exact bot_le

theorem insertion_valid {width : Nat} (table : Table width) (valid : Valid table)
    (pivot : Fin width) (row : Nat) (highest : row.log2 = pivot.val) :
    Valid (insertRow table pivot row) := by
  intro key nonzero
  by_cases same : key = pivot
  · subst key
    simpa only [insertRow, Function.update_self] using highest
  · simpa only [insertRow, Function.update_of_ne same] using
      valid key (by simpa only [insertRow, Function.update_of_ne same] using nonzero)

theorem insertion_space {width : Nat} (table : Table width) (pivot : Fin width)
    (absent : table pivot = 0) (row : Nat) :
    space (insertRow table pivot row) =
      space table ⊔ Submodule.span (ZMod 2) {unpackBits width row} := by
  apply le_antisymm
  · apply Submodule.span_le.2
    rintro value ⟨key, rfl⟩
    change unpackBits width (insertRow table pivot row key) ∈ _
    by_cases same : key.val = pivot
    · have atPivot : insertRow table pivot row key = row := by
        simp only [insertRow, same, Function.update_self]
      rw [atPivot]
      exact Submodule.mem_sup_right (Submodule.subset_span (Set.mem_singleton _))
    · have old : insertRow table pivot row key = table key :=
        Function.update_of_ne same _ _
      rw [old]
      exact Submodule.mem_sup_left (member_space table key)
  · apply sup_le
    · apply Submodule.span_le.2
      rintro value ⟨key, rfl⟩
      change unpackBits width (table key) ∈ _
      have different : key.val ≠ pivot := by
        intro same
        exact key.property (same ▸ absent)
      have old : insertRow table pivot row key = table key :=
        Function.update_of_ne different _ _
      rw [← old]
      exact member_space (insertRow table pivot row) key.val
    · apply Submodule.span_le.2
      intro value singleton
      have same : value = unpackBits width row := Set.mem_singleton_iff.1 singleton
      rw [same]
      have atPivot : insertRow table pivot row pivot = row := Function.update_self _ _ _
      have member := member_space (insertRow table pivot row) pivot
      change unpackBits width row ∈ space (insertRow table pivot row)
      simpa only [atPivot] using member

theorem settled_nonzero_outside {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) (nonzero : row ≠ 0)
    (settled : Settled table row) : unpackBits width row ∉ space table := by
  classical
  obtain ⟨inside, absent⟩ := settled.resolve_left nonzero
  let pivot : Fin width := ⟨row.log2, inside⟩
  let values : Option {p : Fin width // table p ≠ 0} → Nat :=
    fun index => match index with | none => row | some key => table key
  have family : LinearIndependent (ZMod 2) (fun index => unpackBits width (values index)) := by
    apply highest_family_independent width values
    · intro index
      cases index with
      | none => exact nonzero
      | some key => exact key.property
    · intro index
      cases index with
      | none => exact bounded
      | some key => exact table_bounded table valid key
    · intro left right same
      cases left with
      | none =>
          cases right with
          | none => rfl
          | some key =>
              have equal : key.val = pivot := by
                apply Fin.ext
                change row.log2 = (table key).log2 at same
                rw [valid key key.property] at same
                exact same.symm
              exact (key.property (equal ▸ absent)).elim
      | some key =>
          cases right with
          | none =>
              have equal : key.val = pivot := by
                apply Fin.ext
                change (table key).log2 = row.log2 at same
                rw [valid key key.property] at same
                exact same
              exact (key.property (equal ▸ absent)).elim
          | some other =>
              congr 1
              apply Subtype.ext
              apply Fin.ext
              change (table key).log2 = (table other).log2 at same
              simpa only [valid key key.property, valid other other.property] using same
  exact (linearIndependent_option.1 family).2

theorem add_mem_iff_of_difference {width : Nat}
    (subspace : Submodule (ZMod 2) (Fin width → ZMod 2))
    (left right : Fin width → ZMod 2) (difference : left + right ∈ subspace) :
    left ∈ subspace ↔ right ∈ subspace := by
  constructor
  · intro member
    have sum := subspace.add_mem member difference
    rw [← add_assoc, binary_add_self, zero_add] at sum
    exact sum
  · intro member
    have sum := subspace.add_mem difference member
    rw [add_assoc, binary_add_self, add_zero] at sum
    exact sum

theorem residue_zero_iff_member {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) :
    residue table row = 0 ↔ unpackBits width row ∈ space table := by
  have equivalence := add_mem_iff_of_difference (space table) _ _
    (residue_difference table valid row bounded)
  constructor
  · intro zero
    apply equivalence.2
    rw [zero, unpack_zero]
    exact (space table).zero_mem
  · intro member
    by_contra nonzero
    exact settled_nonzero_outside table valid _ (residue_bounded table valid row bounded)
      nonzero (residue_settled table valid row bounded) (equivalence.1 member)

theorem same_extension_of_difference {width : Nat}
    (subspace : Submodule (ZMod 2) (Fin width → ZMod 2))
    (left right : Fin width → ZMod 2) (difference : left + right ∈ subspace) :
    subspace ⊔ Submodule.span (ZMod 2) {left} =
      subspace ⊔ Submodule.span (ZMod 2) {right} := by
  have forward (a b : Fin width → ZMod 2) (sum : a + b ∈ subspace) :
      subspace ⊔ Submodule.span (ZMod 2) {a} ≤
        subspace ⊔ Submodule.span (ZMod 2) {b} := by
    apply sup_le le_sup_left
    apply Submodule.span_le.2
    intro value singleton
    have same : value = a := Set.mem_singleton_iff.1 singleton
    rw [same]
    apply (add_mem_iff_of_difference _ a b (Submodule.mem_sup_left sum)).2
    exact Submodule.mem_sup_right (Submodule.subset_span (Set.mem_singleton b))
  exact le_antisymm (forward left right difference)
    (forward right left (by simpa only [add_comm] using difference))

theorem original_residue_same_extension {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) :
    space table ⊔ Submodule.span (ZMod 2) {unpackBits width (residue table row)} =
      space table ⊔ Submodule.span (ZMod 2) {unpackBits width row} :=
  (same_extension_of_difference (space table) _ _
    (residue_difference table valid row bounded)).symm

end Cryptopals.HighestPivotInsertion

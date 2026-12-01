import PackedAffineKernel

set_option autoImplicit false

/-! The packed affine solver's generated nullspace vectors carry the exact
    one-hot free-column minor checked by both source certificates. -/
namespace Cryptopals.PackedAffineBasisFreeMinor

open Cryptopals.PackedAffineKernel
open Cryptopals.BinaryFreeColumns

theorem basis_free_bit {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix
      (Cryptopals.PackedColumnController.view state) columns)
    (left right : Fin (freeList (pivots state valid)).length) :
    (basis state valid left).testBit (freeColumn state valid right).val =
      decide (left = right) := by
  let pivot : Fin state.rank → Fin columns :=
    fun index => Cryptopals.BinaryAffineReadout.pivot _ valid index
  change (Cryptopals.PackedFreeVector.build (activeRows state valid)
    pivot
    (freeColumn state valid left)).testBit (freeColumn state valid right).val =
      decide (left = right)
  rw [Cryptopals.PackedFreeVector.build_bit]
  have noPivot :
      (List.finRange state.rank).any (fun index =>
        (activeRows state valid index).testBit (freeColumn state valid left).val &&
          decide (pivot index =
            freeColumn state valid right)) = false := by
    apply Cryptopals.PackedFreeVector.any_off_pivots
    intro index
    exact (free_nonpivot state valid right index).symm
  rw [noPivot]
  simp only [Bool.or_false]
  by_cases same : left = right
  · subst right
    simp
  · have distinct : freeColumn state valid right ≠
        freeColumn state valid left := by
      intro equal
      exact same ((free_index_injective (pivots state valid) equal).symm)
    simp [same, distinct]

end Cryptopals.PackedAffineBasisFreeMinor

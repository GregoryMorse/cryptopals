import BinaryAffineReadout
import PackedFreeVector

set_option autoImplicit false

/-! The literal conditional pivot-bit OR fold, starting from zero, denotes
the RHS-weighted sum of unit pivot vectors. No candidate solution is given. -/
namespace Cryptopals.PackedAffineParticular

open Cryptopals.GCM64PackedSignatureSpan

def put {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns)
    (value : Nat) (index : Fin rank) : Nat :=
  if (rows index).testBit columns then value ||| (1 <<< (pivot index).val) else value

def build {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns) : Nat :=
  (List.finRange rank).foldl (put rows pivot) 0

theorem put_eq_free_put {rank columns : Nat} (rows : Fin rank → Nat)
    (pivot : Fin rank → Fin columns) :
    put rows pivot = Cryptopals.PackedFreeVector.put rows (fun index => (pivot index).castSucc) (Fin.last columns) := rfl

theorem build_bit {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns)
    (coordinate : Fin columns) :
    (build rows pivot).testBit coordinate.val = (List.finRange rank).any
      (fun index => (rows index).testBit columns && decide (pivot index = coordinate)) := by
  rw [build, put_eq_free_put]
  have bits := Cryptopals.PackedFreeVector.fold_bit rows (fun index => (pivot index).castSucc)
    (Fin.last columns) coordinate.castSucc (List.finRange rank) 0
  simpa only [Fin.val_castSucc, Fin.val_last, Nat.zero_testBit, Bool.false_or, Fin.castSucc_inj] using bits

theorem build_bounded {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns) :
    build rows pivot < 2 ^ columns := by
  have foldBound (items : List (Fin rank)) (value : Nat) (bounded : value < 2 ^ columns) :
      items.foldl (put rows pivot) value < 2 ^ columns := by
    induction items generalizing value with
    | nil => exact bounded
    | cons index rest ih =>
        apply ih
        dsimp only [put]
        split
        · apply Nat.or_lt_two_pow bounded
          rw [Nat.shiftLeft_eq, one_mul]
          exact Nat.pow_lt_pow_right (by decide) (pivot index).isLt
        · exact bounded
  exact foldBound _ 0 (by positivity)

theorem unpack_build {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns)
    (distinct : Function.Injective pivot) :
    unpackBits columns (build rows pivot) =
      ∑ index : Fin rank, (if (rows index).testBit columns then (1 : ZMod 2) else 0) •
        Pi.single (pivot index) 1 := by
  funext coordinate
  simp only [unpackBits, build_bit, Finset.sum_apply, Pi.smul_apply, smul_eq_mul, Pi.single_apply]
  by_cases hit : ∃ index, pivot index = coordinate
  · obtain ⟨chosen, rfl⟩ := hit
    rw [Cryptopals.PackedFreeVector.any_at_pivot _ pivot distinct chosen, Finset.sum_eq_single chosen]
    · simp only [ite_true, mul_one]
    · intro index _ different
      have unequal : pivot chosen ≠ pivot index := fun equal => different (distinct equal.symm)
      simp only [unequal, ite_false, mul_zero]
    · simp
  · have absent : ∀ index, pivot index ≠ coordinate := by simpa using hit
    rw [Cryptopals.PackedFreeVector.any_off_pivots _ pivot coordinate absent]
    simp only [Bool.false_eq_true, ite_false]
    symm
    apply Finset.sum_eq_zero
    intro index _
    simp only [Ne.symm (absent index), ite_false, mul_zero]

def computed {rows columns : Nat} (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) : Nat :=
  build (fun index => state.matrix (Cryptopals.BinaryAffineReadout.activeIndex
    (Cryptopals.PackedColumnController.view state) valid index))
    (Cryptopals.BinaryAffineReadout.pivot (Cryptopals.PackedColumnController.view state) valid)

theorem computed_bounded {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    computed state valid < 2 ^ columns := build_bounded _ _

theorem computed_unpacks {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    unpackBits columns (computed state valid) =
      Cryptopals.BinaryAffineReadout.particular (Cryptopals.PackedColumnController.view state) valid := by
  rw [computed, unpack_build _ _ (Cryptopals.BinaryAffineReadout.pivot_injective _ valid)]
  rfl

theorem build_work {rank columns : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin columns) :
    (List.finRange rank).length = rank ∧ build rows pivot < 2 ^ columns :=
  ⟨List.length_finRange, build_bounded rows pivot⟩

end Cryptopals.PackedAffineParticular

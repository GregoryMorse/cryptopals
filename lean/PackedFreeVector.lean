import PackedMatrixSemantics

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The source starts with the free bit and OR-inserts the pivot bits whose
row coefficients are one. Distinct pivots and a nonpivot free coordinate
turn this exact integer loop into the abstract binary free vector. -/
namespace Cryptopals.PackedFreeVector

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace

def put {rank width : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin width)
    (free : Fin width) (value : Nat) (index : Fin rank) : Nat :=
  if (rows index).testBit free.val then value ||| (1 <<< (pivot index).val) else value

def build {rank width : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin width)
    (free : Fin width) : Nat :=
  (List.finRange rank).foldl (put rows pivot free) (1 <<< free.val)

theorem put_bit {rank width : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin width)
    (free coordinate : Fin width) (value : Nat) (index : Fin rank) :
    (put rows pivot free value index).testBit coordinate.val =
      (value.testBit coordinate.val ||
        ((rows index).testBit free.val && decide (pivot index = coordinate))) := by
  cases bit : (rows index).testBit free.val <;>
    simp [put, bit, Nat.testBit_or, Nat.shiftLeft_eq, Nat.testBit_two_pow, Fin.ext_iff]

theorem fold_bit {rank width : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin width)
    (free coordinate : Fin width) (items : List (Fin rank)) (value : Nat) :
    (items.foldl (put rows pivot free) value).testBit coordinate.val =
      (value.testBit coordinate.val || items.any
        (fun index => (rows index).testBit free.val && decide (pivot index = coordinate))) := by
  induction items generalizing value with
  | nil => simp
  | cons index rest ih =>
      rw [List.foldl_cons, ih, put_bit, List.any_cons]
      ac_rfl

theorem build_bit {rank width : Nat} (rows : Fin rank → Nat) (pivot : Fin rank → Fin width)
    (free coordinate : Fin width) :
    (build rows pivot free).testBit coordinate.val =
      (decide (coordinate = free) || (List.finRange rank).any
        (fun index => (rows index).testBit free.val && decide (pivot index = coordinate))) := by
  rw [build, fold_bit]
  simp only [Nat.shiftLeft_eq, one_mul, Nat.testBit_two_pow, Fin.ext_iff, eq_comm]

theorem build_bounded {rank width : Nat} (rows : Fin rank → Nat)
    (pivot : Fin rank → Fin width) (free : Fin width) : build rows pivot free < 2 ^ width := by
  have loopBound (items : List (Fin rank)) (value : Nat) (small : value < 2 ^ width) :
      items.foldl (put rows pivot free) value < 2 ^ width := by
    induction items generalizing value with
    | nil => exact small
    | cons index rest ih =>
        apply ih
        unfold put
        split
        · apply Nat.or_lt_two_pow small
          rw [Nat.shiftLeft_eq, one_mul]
          exact Nat.pow_lt_pow_right (by decide) (pivot index).isLt
        · exact small
  apply loopBound
  rw [Nat.shiftLeft_eq, one_mul]
  exact Nat.pow_lt_pow_right (by decide) free.isLt

theorem any_at_pivot {rank width : Nat} (coefficients : Fin rank → Bool)
    (pivot : Fin rank → Fin width) (distinct : Function.Injective pivot) (chosen : Fin rank) :
    (List.finRange rank).any (fun index => coefficients index && decide (pivot index = pivot chosen)) =
      coefficients chosen := by
  apply Bool.eq_iff_iff.mpr
  simp only [List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.mem_finRange, true_and]
  constructor
  · rintro ⟨index, selected, same⟩
    exact distinct same ▸ selected
  · intro selected
    exact ⟨chosen, selected, rfl⟩

theorem any_off_pivots {rank width : Nat} (coefficients : Fin rank → Bool)
    (pivot : Fin rank → Fin width) (coordinate : Fin width)
    (absent : ∀ index, pivot index ≠ coordinate) :
    (List.finRange rank).any (fun index => coefficients index && decide (pivot index = coordinate)) = false := by
  apply Bool.eq_false_iff.mpr
  intro yes
  simp only [List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at yes
  obtain ⟨index, _, _, same⟩ := yes
  exact absent index same

theorem unpack_build {rank width : Nat} (rows : Fin rank → Nat)
    (pivot : Fin rank → Fin width) (distinct : Function.Injective pivot)
    (free : Fin width) (nonpivot : ∀ index, free ≠ pivot index) :
    unpackBits width (build rows pivot free) =
      freeVector (fun row => unpackBits width (rows row)) pivot free := by
  funext coordinate
  change (if (build rows pivot free).testBit coordinate.val then (1 : ZMod 2) else 0) = _
  rw [build_bit]
  by_cases hit : ∃ index, pivot index = coordinate
  · obtain ⟨chosen, rfl⟩ := hit
    rw [any_at_pivot _ pivot distinct chosen]
    have different : pivot chosen ≠ free := Ne.symm (nonpivot chosen)
    simp only [different, decide_false, Bool.false_or]
    unfold freeVector
    rw [ite_eq_right different, zero_add, Finset.sum_eq_single chosen]
    · simp only [ite_true, mul_one]
      rfl
    · intro index _ differentIndex
      have differentPivot : pivot chosen ≠ pivot index :=
        fun same => differentIndex (distinct same).symm
      rw [ite_eq_right differentPivot, mul_zero]
    · intro missing
      exact (missing (Finset.mem_univ chosen)).elim
  · have absent : ∀ index, pivot index ≠ coordinate := by
      intro index same
      exact hit ⟨index, same⟩
    rw [any_off_pivots _ pivot coordinate absent]
    have reverse : ∀ index, coordinate ≠ pivot index := fun index => Ne.symm (absent index)
    simp [freeVector, reverse]

theorem build_empty_rank {width : Nat} (rows : Fin 0 → Nat) (pivot : Fin 0 → Fin width)
    (free : Fin width) : build rows pivot free = 1 <<< free.val := rfl

end Cryptopals.PackedFreeVector

import HighestPivotReduction

set_option autoImplicit false

/-! The literal unfuelled highest-pivot loop is total. Its counted
execution equals the bounded reducer for every sufficient budget. -/
namespace Cryptopals.HighestPivotSourceLoop

open Cryptopals.HighestBitElimination
open Cryptopals.HighestPivotIndependence
open Cryptopals.HighestPivotReduction

def loop {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) : Nat × Nat :=
  if nonzero : row ≠ 0 then
    let pivot : Fin width := ⟨row.log2, highest_below row width nonzero bounded⟩
    if absent : table pivot = 0 then (row, 0)
    else
      let next := row ^^^ table pivot
      let nextBound := Nat.xor_lt_two_pow bounded (table_bounded table valid pivot)
      let result := loop table valid next nextBound
      (result.1, result.2 + 1)
  else (row, 0)
termination_by row
decreasing_by
  exact same_highest_xor_decreases row (table pivot) nonzero absent (valid pivot absent)

theorem loop_eq_reduce {width : Nat} (table : Table width) (valid : Valid table)
    (fuel row : Nat) (bounded : row < 2 ^ width) (enough : row < 2 ^ fuel) :
    loop table valid row bounded = reduce table fuel row := by
  induction fuel generalizing row with
  | zero =>
      have zero : row = 0 := by simp only [pow_zero] at enough; omega
      subst row
      rw [loop]
      simp only [ne_eq, not_true_eq_false, dite_false, reduce]
  | succ fuel ih =>
      by_cases zero : row = 0
      · subst row
        rw [loop]
        simp only [ne_eq, not_true_eq_false, dite_false, reduce, ite_true]
      · have inside := highest_below row width zero bounded
        let pivot : Fin width := ⟨row.log2, inside⟩
        rw [loop]
        simp only [dite_eq_left zero, reduce, zero, ite_false, dite_eq_left inside]
        by_cases absent : table pivot = 0
        · simp only [show table ⟨row.log2, inside⟩ = 0 from absent, dite_true, ite_true]
        · simp only [show table ⟨row.log2, inside⟩ ≠ 0 from absent, dite_false, ite_false]
          have nextEnough : row ^^^ table pivot < 2 ^ fuel := by
            have below := highest_below row (fuel + 1) zero enough
            exact (same_highest_xor_bound row (table pivot) zero absent (valid pivot absent)).trans_le
              (Nat.pow_le_pow_right (by decide) (by omega))
          rw [ih (row ^^^ table pivot) _ nextEnough]

theorem source_residue {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) :
    (loop table valid row bounded).1 = residue table row := by
  rw [loop_eq_reduce table valid width row bounded bounded]
  rfl

theorem source_xor_bound {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) : (loop table valid row bounded).2 ≤ width := by
  rw [loop_eq_reduce table valid width row bounded bounded]
  exact xor_count_le_width table valid row bounded

theorem reduce_stable {width : Nat} (table : Table width) (valid : Valid table)
    (leftFuel rightFuel row : Nat) (bounded : row < 2 ^ width)
    (leftEnough : row < 2 ^ leftFuel) (rightEnough : row < 2 ^ rightFuel) :
    reduce table leftFuel row = reduce table rightFuel row :=
  (loop_eq_reduce table valid leftFuel row bounded leftEnough).symm.trans
    (loop_eq_reduce table valid rightFuel row bounded rightEnough)

end Cryptopals.HighestPivotSourceLoop

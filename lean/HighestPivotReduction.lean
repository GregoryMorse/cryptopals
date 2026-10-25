import HighestPivotIndependence

set_option autoImplicit false

/-! A counted, width-bounded implementation of the source's repeated
highest-bit XOR. Enough fuel is derived from the input, not assumed from
successful execution. The mathematical state is the actual packed row. -/
namespace Cryptopals.HighestPivotReduction

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedMatrixSemantics
open Cryptopals.HighestBitElimination
open Cryptopals.HighestPivotIndependence

def reduce {width : Nat} (table : Table width) : Nat → Nat → Nat × Nat
  | 0, row => (row, 0)
  | fuel + 1, row =>
      if row = 0 then (row, 0)
      else if inside : row.log2 < width then
        let existing := table ⟨row.log2, inside⟩
        if existing = 0 then (row, 0)
        else let result := reduce table fuel (row ^^^ existing)
             (result.1, result.2 + 1)
      else (row, 0)

def Settled {width : Nat} (table : Table width) (row : Nat) : Prop :=
  row = 0 ∨ ∃ inside : row.log2 < width, table ⟨row.log2, inside⟩ = 0

theorem binary_add_self {width : Nat} (vector : Fin width → ZMod 2) : vector + vector = 0 := by
  funext bit
  exact CharTwo.add_self_eq_zero (vector bit)

theorem bit_length_le_iff (row fuel : Nat) : bitLength row ≤ fuel ↔ row < 2 ^ fuel := by
  rw [bit_length_eq]
  by_cases zero : row = 0
  · simp [zero]
  · simp only [zero, ite_false]
    exact (Nat.succ_le_iff.trans (Nat.log2_lt zero))

theorem reduce_correct {width : Nat} (table : Table width) (valid : Valid table)
    (fuel row : Nat) (bounded : row < 2 ^ width) (enough : row < 2 ^ fuel) :
    (reduce table fuel row).1 < 2 ^ width ∧
      Settled table (reduce table fuel row).1 ∧
      unpackBits width row + unpackBits width (reduce table fuel row).1 ∈ space table ∧
      (reduce table fuel row).2 + bitLength (reduce table fuel row).1 ≤ bitLength row := by
  induction fuel generalizing row with
  | zero =>
      have zero : row = 0 := by simpa only [pow_zero] using Nat.eq_zero_of_le_zero (by omega : row ≤ 0)
      subst row
      simp only [reduce, Settled, true_or, unpack_zero, add_zero]
      exact ⟨bounded, trivial, (space table).zero_mem, by omega⟩
  | succ fuel ih =>
      by_cases zero : row = 0
      · subst row
        simp only [reduce, ite_true, Settled, true_or, unpack_zero, add_zero]
        exact ⟨bounded, trivial, (space table).zero_mem, by omega⟩
      · have inside := highest_below row width zero bounded
        let pivot : Fin width := ⟨row.log2, inside⟩
        by_cases absent : table pivot = 0
        · simp only [reduce, zero, ite_false, dite_eq_left inside, show table ⟨row.log2, inside⟩ = 0 from absent,
            ite_true]
          exact ⟨bounded, Or.inr ⟨inside, absent⟩,
            by rw [binary_add_self]; exact (space table).zero_mem,
            by omega⟩
        · have same : (table pivot).log2 = row.log2 := valid pivot absent
          have nextBound := same_highest_xor_bound row (table pivot) zero absent same
          have fuelBound : row.log2 ≤ fuel := by
            have := highest_below row (fuel + 1) zero enough
            omega
          have nextFuel : row ^^^ table pivot < 2 ^ fuel :=
            nextBound.trans_le (Nat.pow_le_pow_right (by decide) fuelBound)
          have nextWidth : row ^^^ table pivot < 2 ^ width := Nat.xor_lt_two_pow bounded
            (table_bounded table valid pivot)
          have result := ih (row ^^^ table pivot) nextWidth nextFuel
          have lengthDrop : bitLength (row ^^^ table pivot) < bitLength row := by
            have := (bit_length_le_iff _ _).2 nextBound
            have lengthRow : bitLength row = row.log2 + 1 := by simp only [bit_length_eq, zero, ite_false]
            rw [lengthRow]
            omega
          have difference : unpackBits width row +
              unpackBits width (reduce table fuel (row ^^^ table pivot)).1 ∈ space table := by
            have sum := (space table).add_mem result.2.2.1 (member_space table pivot)
            rw [unpackBits_xor] at sum
            have cancel : unpackBits width row + unpackBits width (table pivot) +
                  unpackBits width (reduce table fuel (row ^^^ table pivot)).1 +
                  unpackBits width (table pivot) =
                unpackBits width row + unpackBits width (reduce table fuel (row ^^^ table pivot)).1 := by
              calc
                _ = (unpackBits width row + unpackBits width (reduce table fuel (row ^^^ table pivot)).1) +
                    (unpackBits width (table pivot) + unpackBits width (table pivot)) := by abel
                _ = _ := by rw [binary_add_self, add_zero]
            exact cancel ▸ sum
          simp only [reduce, zero, ite_false, dite_eq_left inside,
            show table ⟨row.log2, inside⟩ ≠ 0 from absent]
          refine ⟨result.1, result.2.1, difference, ?_⟩
          change (reduce table fuel (row ^^^ table pivot)).2 + 1 +
            bitLength (reduce table fuel (row ^^^ table pivot)).1 ≤ bitLength row
          omega

def residue {width : Nat} (table : Table width) (row : Nat) : Nat := (reduce table width row).1

theorem residue_bounded {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) : residue table row < 2 ^ width :=
  (reduce_correct table valid width row bounded bounded).1

theorem residue_settled {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) : Settled table (residue table row) :=
  (reduce_correct table valid width row bounded bounded).2.1

theorem residue_difference {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) :
    unpackBits width row + unpackBits width (residue table row) ∈ space table :=
  (reduce_correct table valid width row bounded bounded).2.2.1

theorem xor_count_le_width {width : Nat} (table : Table width) (valid : Valid table)
    (row : Nat) (bounded : row < 2 ^ width) : (reduce table width row).2 ≤ width := by
  have count := (reduce_correct table valid width row bounded bounded).2.2.2
  have lengthBound := (bit_length_le_iff row width).2 bounded
  omega

end Cryptopals.HighestPivotReduction

import GCM65SolverBitWork65
import GCM65RankDescent65

set_option autoImplicit false
set_option exponentiation.threshold 2048

/-! Fixed-width bit-work bounds for the residual-signature rank check in
`CertifyProgressWindow`. The C# route calls the complete packed solver on at
most 17 rows of at most 2,048 bits. The Python route reduces those rows by
their highest occupied pivot. Both routes run at most twice in each of the
127 active recovery rounds. These are mathematical bit-position charges, not
claims about managed big-integer allocation or hash-table runtime. -/
namespace Cryptopals.GCM65SignatureRankWork65

open Cryptopals.GCM65SolverBitWork65
open Cryptopals.PackedAffineWork
open Cryptopals.GCM65RankDescent65

theorem csharp_signature_solve_cap {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat) (rowLimit : rows ≤ 17)
    (columnLimit : columns ≤ 2048) :
    sourceShapeBitUnits columns matrix (fun _ => 0) ≤ 43747317930 := by
  have visitBound := complete_visit_bound columns matrix (fun _ => 0)
  have first : (2 * columns + 2) * rows ≤ (2 * 2048 + 2) * 17 :=
    Nat.mul_le_mul (by omega) rowLimit
  have square : columns ^ 2 ≤ 2048 ^ 2 := by
    nlinarith [Nat.mul_le_mul columnLimit columnLimit]
  have visits : visits columns matrix (fun _ => 0) ≤ 4270114 := by
    omega
  have wordWidth : max (columns + 1) rows ≤ 2049 := by
    simp only [max_le_iff]
    omega
  have source := source_shape_bit_units_le columns matrix (fun _ => 0)
  have product := Nat.mul_le_mul wordWidth (Nat.mul_le_mul_left 5 visits)
  omega

theorem python_signature_row_visits (basis : Basis) (row : Nat)
    (bounded : row < 2 ^ 2048) :
    (basis.step row).2 ≤ 2048 := by
  have generic := reduce_row_visit_bound basis.get basis.valid row
  have visit : (basis.step row).2 =
      (reduceRow basis.get basis.valid row).2 := by
    by_cases zero : (reduceRow basis.get basis.valid row).1 = 0
    · simp [Basis.step, zero]
    · simp [Basis.step, zero]
  rw [visit]
  by_cases zero : row = 0
  · subst row
    simp [reduceRow]
  · have logBound : row.log2 < 2048 := (Nat.log2_lt zero).mpr bounded
    simp only [zero, ite_false] at generic
    omega

theorem python_signature_pass_visits (basis : Basis) (rows : List Nat)
    (bounded : ∀ row ∈ rows, row < 2 ^ 2048) :
    (rankCheck basis rows).2 ≤ 2048 * rows.length := by
  induction rows generalizing basis with
  | nil => simp [rankCheck]
  | cons row tail ih =>
      have head : row < 2 ^ 2048 := bounded row (by simp)
      have rest : ∀ item ∈ tail, item < 2 ^ 2048 := by
        intro item member
        exact bounded item (by simp [member])
      have first := python_signature_row_visits basis row head
      have later := ih (basis.step row).1 rest
      simp only [rankCheck, List.length_cons]
      omega

def pythonSignatureBitUnits (rows : List Nat) : Nat :=
  4 * 2048 * (rankCheck emptyBasis rows).2 + 2048 * rows.length

theorem python_signature_rank_cap (rows : List Nat)
    (lengthBound : rows.length ≤ 17)
    (bounded : ∀ row ∈ rows, row < 2 ^ 2048) :
    pythonSignatureBitUnits rows ≤ 285247488 := by
  have visits := python_signature_pass_visits emptyBasis rows bounded
  have visitMax : (rankCheck emptyBasis rows).2 ≤ 34816 := by omega
  unfold pythonSignatureBitUnits
  omega

def csharpTotal {rounds : Nat} (rowCounts columns : Fin rounds → Fin 2 → Nat)
    (matrix : (round : Fin rounds) → (attempt : Fin 2) →
      Fin (rowCounts round attempt) → Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    sourceShapeBitUnits (columns round attempt) (matrix round attempt)
      (fun _ => 0)

theorem csharp_total_cap {rounds : Nat}
    (rowCounts columns : Fin rounds → Fin 2 → Nat)
    (matrix : (round : Fin rounds) → (attempt : Fin 2) →
      Fin (rowCounts round attempt) → Nat)
    (roundBound : rounds ≤ 127)
    (rowBound : ∀ round attempt, rowCounts round attempt ≤ 17)
    (columnBound : ∀ round attempt, columns round attempt ≤ 2048) :
    csharpTotal rowCounts columns matrix ≤ 11111818754220 := by
  unfold csharpTotal
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2,
      sourceShapeBitUnits (columns round attempt) (matrix round attempt)
        (fun _ => 0))
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, 43747317930 := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact csharp_signature_solve_cap _ _
            (rowBound round attempt) (columnBound round attempt)
    _ = rounds * (2 * 43747317930) := by simp
    _ ≤ 11111818754220 := by omega

def pythonTotal {rounds : Nat}
    (signatures : Fin rounds → Fin 2 → List Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    pythonSignatureBitUnits (signatures round attempt)

theorem python_total_cap {rounds : Nat}
    (signatures : Fin rounds → Fin 2 → List Nat)
    (roundBound : rounds ≤ 127)
    (lengthBound : ∀ round attempt, (signatures round attempt).length ≤ 17)
    (bounded : ∀ round attempt, ∀ row ∈ signatures round attempt,
      row < 2 ^ 2048) :
    pythonTotal signatures ≤ 72452861952 := by
  unfold pythonTotal
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2,
      pythonSignatureBitUnits (signatures round attempt))
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, 285247488 := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact python_signature_rank_cap _
            (lengthBound round attempt) (bounded round attempt)
    _ = rounds * (2 * 285247488) := by simp
    _ ≤ 72452861952 := by omega

end Cryptopals.GCM65SignatureRankWork65

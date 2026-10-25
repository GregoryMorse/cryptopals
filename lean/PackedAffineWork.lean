import PackedAffineLength65

set_option autoImplicit false

/-! Count mathematical loop visits in the complete solver. These are not
claims about arbitrary-precision library runtime. Small kernel controls
exercise zero dimensions and contradictory or redundant input equations. -/
namespace Cryptopals.PackedAffineWork

open Cryptopals.BinaryInputPreparation
open Cryptopals.PackedPivotRefinement
open Cryptopals.PackedAffineInput
open Cryptopals.PackedAffineController
open Cryptopals.PackedAffineSolver
open Cryptopals.PackedAffineComplete

def eliminationVisits {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :=
  Cryptopals.BinaryControllerWork.compute (Cryptopals.BinaryColumnController.initial
    (unpackMatrix (columns + 1) (preparedRows columns matrix values))) 0 columns

def visits {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) : Nat :=
  rows + (eliminationVisits columns matrix values).visited +
    (eliminationVisits columns matrix values).searchTests +
    (eliminationVisits columns matrix values).sweepVisits +
    (kept (columns + 1) (source columns matrix values)).length +
    (result columns matrix values).rank + columns +
    (basisList columns matrix values).length * (result columns matrix values).rank

theorem basis_inner_visits {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (basisList columns matrix values).length * (result columns matrix values).rank ≤ columns ^ 2 := by
  have rankBound := (result_rank_bounds columns matrix values).2
  have count := basis_list_count columns matrix values
  have freeBound : (basisList columns matrix values).length ≤ columns := by omega
  have product := Nat.mul_le_mul freeBound rankBound
  simpa only [pow_two] using product

theorem complete_visit_bound {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    visits columns matrix values ≤ (2 * columns + 2) * rows + columns ^ 2 + 3 * columns := by
  have controller := visit_bound columns matrix values
  have retained := kept_length_le (columns + 1) (source columns matrix values)
  have rankBound := (result_rank_bounds columns matrix values).2
  have extraction := basis_inner_visits columns matrix values
  change (eliminationVisits columns matrix values).visited ≤ columns ∧
    (eliminationVisits columns matrix values).searchTests +
      (eliminationVisits columns matrix values).sweepVisits ≤ 2 * columns * rows at controller
  dsimp only [visits]
  nlinarith

theorem preparation_and_rejection_visits {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    rows + (kept (columns + 1) (source columns matrix values)).length ≤ 2 * rows := by
  have := kept_length_le (columns + 1) (source columns matrix values)
  omega

theorem particular_visits {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (List.finRange (result columns matrix values).rank).length ≤ columns := by
  rw [List.length_finRange]
  exact (result_rank_bounds columns matrix values).2

theorem contradictory_constant : solve 0 (fun _ : Fin 1 => 7) (fun _ => 1) = none := by decide

theorem redundant_constant : solve 0 (fun _ : Fin 1 => 7) (fun _ => 2) = some 0 := by decide

theorem empty_equations : solve 3 (fun row : Fin 0 => Fin.elim0 row) (fun row => Fin.elim0 row) = some 0 := by decide

theorem inconsistent_duplicate :
    solve 1 (fun _ : Fin 2 => 1) (fun row => row.val) = none := by decide

theorem masked_affine_equation : solve 1 (fun _ : Fin 1 => 7) (fun _ => 3) = some 1 := by decide

end Cryptopals.PackedAffineWork

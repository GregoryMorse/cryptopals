import GCM65TwoSolveVisitCap65

set_option autoImplicit false

namespace Cryptopals.GCM65SolverBitWork65

open Cryptopals.PackedAffineWork
open Cryptopals.PackedAffineUnique65
open Cryptopals.PackedAffineLength65
open Cryptopals.BinaryInputPreparation
open Cryptopals.PackedAffineInput
open Cryptopals.PackedAffineController
open Cryptopals.PackedAffineSolver
open Cryptopals.PackedAffineComplete

/-- Source-loop accounting for one packed solve. A retained input row receives
five fixed-width primitives (including optional provenance initialization), a
pivot search two, and a sweep four (including the optional provenance XOR).
The rejection pass receives three, particular extraction four, free-column
scan two, and each nullspace inner step three. The column visit itself gets
one. These charges cover both `certifyRows` settings in the host sources.
Provenance masks have `rows` bits, which can exceed the augmented-row width
`columns + 1`; the bit charge below uses the larger of the two. -/
def sourceShapeWordUnits {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) : Nat :=
  5 * rows +
    (eliminationVisits columns matrix values).visited +
    2 * (eliminationVisits columns matrix values).searchTests +
    4 * (eliminationVisits columns matrix values).sweepVisits +
    3 * (kept (columns + 1) (source columns matrix values)).length +
    4 * (result columns matrix values).rank +
    2 * columns +
    3 * ((basisList columns matrix values).length *
      (result columns matrix values).rank)

def sourceShapeBitUnits {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) : Nat :=
  max (columns + 1) rows * sourceShapeWordUnits columns matrix values

theorem source_shape_word_units_le {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) :
    sourceShapeWordUnits columns matrix values ≤
      5 * visits columns matrix values := by
  dsimp only [sourceShapeWordUnits, visits]
  omega

theorem source_shape_bit_units_le {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) :
    sourceShapeBitUnits columns matrix values ≤
      max (columns + 1) rows * (5 * visits columns matrix values) := by
  unfold sourceShapeBitUnits
  exact Nat.mul_le_mul_left _ (source_shape_word_units_le columns matrix values)

theorem two_solve_source_shape_bit_cap :
    sourceShapeBitUnits 2176 matrix (fun _ : Fin 2176 => 0) +
      sourceShapeBitUnits 2176 matrix (values lengthTarget) ≤
        309478140160 := by
  have homogeneous := source_shape_bit_units_le 2176 matrix
    (fun _ : Fin 2176 => 0)
  have affine := source_shape_bit_units_le 2176 matrix (values lengthTarget)
  have visitsBound :=
    Cryptopals.GCM65TwoSolveVisitCap65.two_solves_visit_cap
  have width : max (2176 + 1) 2176 = 2177 := by decide
  rw [width] at homogeneous affine
  omega

end Cryptopals.GCM65SolverBitWork65

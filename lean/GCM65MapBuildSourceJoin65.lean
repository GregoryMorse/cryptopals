import GCM65MapBuildCost65
import GCM64FullMapRows

set_option autoImplicit false

namespace Cryptopals.GCM65MapBuildSourceJoin65

open Cryptopals.GCM65MapBuildCost65
open Cryptopals.GCM65LowbitWork65
open Cryptopals.GCM64FullMapRows
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCMLengthExtension
open Cryptopals.GF128Bit
open Cryptopals.GF128BitWork63

def before (power : Fin 17) (column : Fin 128) : Word :=
  hostFrobenius power.val column

def after (power : Fin 17) (column : Fin 128) : Word :=
  hostFrobenius (power.val + 1) column

theorem source_basis_bit_eq_shift (delta : Fin 128) :
    inputBitWord delta = (1 : Word) <<< delta.val := by
  rfl

theorem counted_square_is_source (power : Fin 17) (column : Fin 128) :
    (multiplyWithWork (before power column) (before power column)).result =
      after power column := by
  rw [multiply_work_result]
  rfl

theorem counted_delta_is_source (power : Fin 17)
    (delta column : Fin 128) :
    (multiplyWithWork ((1 : Word) <<< delta.val)
      (after power column)).result =
      sourceColumn power delta column := by
  rw [← source_basis_bit_eq_shift]
  rw [multiply_work_result]
  rfl

theorem source_map_multiply_units_cap (lengthDelta : Word) :
    squareUnits before + deltaUnits after + lengthMapUnits lengthDelta ≤
      27678801920 :=
  all_map_multiply_units_cap before after lengthDelta

/-- The cached variable maps are built once; the affine length map is built
in the attempt and once again by the independent challenge audit. -/
theorem challenge_map_multiply_units_cap
    (attemptDelta auditDelta : Word) :
    squareUnits before + deltaUnits after +
      lengthMapUnits attemptDelta + lengthMapUnits auditDelta ≤
        27691417600 := by
  have first := source_map_multiply_units_cap attemptDelta
  have second := length_map_units_cap auditDelta
  omega

/-- Python's `while bits` visits one set bit per source column. The C#
version scans all 128 bits, so the same total is an upper bound for both. -/
def pythonTransposeVisits (lengthDelta : Word) : Nat :=
  (∑ power : Fin 17, ∑ delta : Fin 128,
    ∑ column : Fin 128, lowbitSteps (sourceColumn power delta column)) +
  (∑ column : Fin 128,
    lowbitSteps (multiply lengthDelta (inputBitWord column)))

def lengthTransposeVisits (lengthDelta : Word) : Nat :=
  ∑ column : Fin 128,
    lowbitSteps (multiply lengthDelta (inputBitWord column))

theorem length_transpose_visits_cap (lengthDelta : Word) :
    lengthTransposeVisits lengthDelta ≤ 16384 := by
  have bound : lengthTransposeVisits lengthDelta ≤
      ∑ _column : Fin 128, 128 := by
    unfold lengthTransposeVisits
    apply Finset.sum_le_sum
    intro column _
    exact lowbit_steps_le_width _
  norm_num at bound ⊢
  exact bound

theorem python_transpose_visits_cap (lengthDelta : Word) :
    pythonTransposeVisits lengthDelta ≤ 35667968 := by
  have maps : (∑ power : Fin 17, ∑ delta : Fin 128,
      ∑ column : Fin 128, lowbitSteps (sourceColumn power delta column)) ≤
      ∑ _power : Fin 17, ∑ _delta : Fin 128,
        ∑ _column : Fin 128, 128 := by
    apply Finset.sum_le_sum
    intro power _
    apply Finset.sum_le_sum
    intro delta _
    apply Finset.sum_le_sum
    intro column _
    exact lowbit_steps_le_width _
  have length : (∑ column : Fin 128,
      lowbitSteps (multiply lengthDelta (inputBitWord column))) ≤
      ∑ _column : Fin 128, 128 := by
    apply Finset.sum_le_sum
    intro column _
    exact lowbit_steps_le_width _
  norm_num at maps length
  dsimp only [pythonTransposeVisits]
  omega

theorem challenge_python_transpose_visits_cap
    (attemptDelta auditDelta : Word) :
    pythonTransposeVisits attemptDelta +
      lengthTransposeVisits auditDelta ≤ 35684352 := by
  have first := python_transpose_visits_cap attemptDelta
  have second := length_transpose_visits_cap auditDelta
  omega

theorem challenge_csharp_transpose_tests_exact :
    transposeTests + 128 * 128 = 35684352 := by
  rw [transpose_tests_exact]

end Cryptopals.GCM65MapBuildSourceJoin65

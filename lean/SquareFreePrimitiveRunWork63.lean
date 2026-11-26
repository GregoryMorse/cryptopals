import SquareFreeSource63
import GF128WordSquareFreePrimitiveWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreePrimitiveRunWork63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open PolynomialEvenCoefficients63
open SquareFreeSource63 GF128WordSquareFreePrimitiveWork63

theorem input_length_eq_degree (input : Input) :
    input.value.length = (denote input.value).natDegree + 1 := by
  have width := canonical_length_eq_degree_add_one
    input.value input.nonempty
  simpa only [input.canonical] using width

theorem remaining_length_le_input (input : Input) :
    (remaining input).length ≤ input.value.length := by
  have remCanonical :
      trimWords (remaining input) = remaining input :=
    (extraction input).finalState.repeatedCanonical
  have remNonempty : trimWords (remaining input) ≠ [] :=
    (extraction input).finalState.algebra.repeatedNonempty
  have remWidth := canonical_length_eq_degree_add_one
    (remaining input) remNonempty
  rw [remCanonical] at remWidth
  have inputWidth := input_length_eq_degree input
  have degreeBound := remaining_degree_le input
  omega

theorem root_work_result (input : Input) :
    (squareRootTrimWithWork (remaining input)).1 =
      (rootInput input).value := by
  rw [square_root_trim_with_work_result]
  exact (indexed_root_exact (remaining input)).symm

theorem local_primitive_work_le (input : Input) :
    (derivativeWithWork input.value).2 +
      (squareRootTrimWithWork (remaining input)).2 ≤
        136 * ((denote input.value).natDegree + 1) := by
  have derivativeBound := derivative_with_work_le input.value
  have rootBound := square_root_trim_with_work_le (remaining input)
  have width := input_length_eq_degree input
  have remainingWidth := remaining_length_le_input input
  have ceilBound : ((remaining input).length + 1) / 2 ≤
      input.value.length := by omega
  have rootAtInput : (squareRootTrimWithWork (remaining input)).2 ≤
      132 * input.value.length :=
    rootBound.trans (Nat.mul_le_mul_left _ ceilBound)
  rw [width] at derivativeBound rootAtInput
  omega

/-- Charge precisely the derivative at each source recursion level and the
    trimmed square root at every nonterminal level. The branch and recursive
    input are those of `SquareFreeSource63.run`. -/
def primitiveRunWork (input : Input) : Nat :=
  if remaining input = [1] then
    (derivativeWithWork input.value).2
  else
    (derivativeWithWork input.value).2 +
      (squareRootTrimWithWork (remaining input)).2 +
        primitiveRunWork (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

/-- Degree halves at every nonterminal root stage, so the derivative and
    root primitive charges over the complete recursive route are linear in
    the initial degree. Yun extraction and certificate work are separate. -/
theorem primitive_run_work_le (input : Input) :
    primitiveRunWork input ≤
      544 * ((denote input.value).natDegree + 1) := by
  rw [primitiveRunWork]
  split_ifs with unit
  · have derivativeBound := derivative_with_work_le input.value
    have width := input_length_eq_degree input
    rw [width] at derivativeBound
    omega
  · have next := primitive_run_work_le (rootInput input)
    have localBound := local_primitive_work_le input
    have half := root_degree_bound input
    have strict := root_degree_strict input unit
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

end Cryptopals.SquareFreePrimitiveRunWork63

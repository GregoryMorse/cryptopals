import Concrete61OriginalCriterion
import ConcreteKeySelectionEuclidJoin61
import GeneratedKeySelection61ECDSAResult

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the complete admitted-input four-choice ECDSA
selector on the actual Challenge 61 original signature. -/
namespace Cryptopals.Concrete61SelectedECDSA

open ConcreteCurve ConcreteCyclicCoordinate61 ConcreteCyclicAction61
open ConcreteDuplicateECDSA61Arithmetic
open KeySelectionGeometry61 KeySelectionChoice61

theorem fixed_four_choice_manual :
    let h : Scalar := (hash : Scalar)
    let rr : Scalar := (r : Scalar)
    let ss : Scalar := (s : Scalar)
    let publicScalar : Scalar := (secret : Scalar)
    let u : Scalar := h * ss⁻¹
    let v : Scalar := rr * ss⁻¹
    let original := DuplicateSignatureECDSA.verificationPoint h rr ss
      (1 : Scalar) publicScalar
    let target := KeySelectionCases61.verificationPoint challenge60Order u original
    ∃ index,
      let chosen : Scalar := ((index + 1 : Nat) : Scalar)
      let newBase := selectedBase u v target chosen
      let newPublic := selectedPublic u v target chosen
      choose challenge60Order u v target (1 : Scalar) publicScalar = some index ∧
      index < 4 ∧
      Good u v target (1 : Scalar) publicScalar chosen ∧
      KeySelectionEuclid61.manualSelectedBase challenge60Order u v chosen target =
        some newBase ∧
      KeySelectionEuclid61.manualSelectedPublic challenge60Order u v chosen target =
        some newPublic ∧
      u • newBase + v • newPublic = target ∧
      addOrderOf (scalarPoint newBase) = challenge60Order ∧
      addOrderOf (scalarPoint newPublic) = challenge60Order ∧
      scalarPoint newBase ≠ scalarPoint (1 : Scalar) ∧
      scalarPoint newPublic ≠ scalarPoint publicScalar ∧
      ConcreteKeySelectionCriterion61.CoordinateCriterion
        h rr ss newBase newPublic := by
  have publicNonzero : (secret : Scalar) ≠ 0 := by decide
  exact ConcreteKeySelectionEuclidJoin61.selected_curve_manual_euclid
    (hash : Scalar) (r : Scalar) (s : Scalar) (secret : Scalar)
    publicNonzero Concrete61OriginalCriterion.original_criterion

end Cryptopals.Concrete61SelectedECDSA
